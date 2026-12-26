// SPDX-License-Identifier: MPL-2.0
package client

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

// Synthetic A32.60 exchanges, exercising the HTTP client without opening sockets.
type categoryTransport func(*http.Request) *http.Response

func (f categoryTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r), nil
}

func TestDeleteCategoryPreflightAndReadback(t *testing.T) {
	type exchange struct {
		method string
		status int
		body   string
	}
	const (
		matching = `{"categories":{"owned":{"urls":{"service.example.invalid":["2001:db8::1","192.0.2.1"]}},"other":{"urls":{}}}}`
		absent   = `{"categories":{"other":{"urls":{}}}}`
		changed  = "URL/IP membership changed"
	)
	prior := Category{URLs: map[string][]string{"service.example.invalid": {"192.0.2.1", "2001:db8::1"}}}
	get := exchange{"GET", 200, matching}
	gone := exchange{"GET", 200, absent}
	denied := exchange{"GET", 403, ""}
	ack := exchange{"DELETE", 200, absent}

	for _, tc := range []struct {
		name      string
		want      []exchange
		wantError string
	}{
		{"changed IP", []exchange{{"GET", 200, `{"categories":{"owned":{"urls":{"service.example.invalid":["198.51.100.2","2001:db8::1"]}}}}`}}, changed},
		{"changed URL case", []exchange{{"GET", 200, `{"categories":{"owned":{"urls":{"Service.example.invalid":["192.0.2.1","2001:db8::1"]}}}}`}}, changed},
		{"added URL", []exchange{{"GET", 200, `{"categories":{"owned":{"urls":{"service.example.invalid":["192.0.2.1","2001:db8::1"],"extra.invalid":[]}}}}`}}, changed},
		{"removed URL", []exchange{{"GET", 200, `{"categories":{"owned":{"urls":{}}}}`}}, changed},
		{"already absent", []exchange{gone}, ""},
		{"invalid inventory", []exchange{{"GET", 200, `{"categories":null}`}}, ErrContract.Error()},
		{"read denied", []exchange{denied}, "HTTP 403"},
		{"HTTP 404", []exchange{{"GET", 404, ""}}, "HTTP 404"},
		{"reordered IPs", []exchange{get, ack, gone}, ""},
		{"failed write", []exchange{get, {"DELETE", 403, ""}}, "HTTP 403"},
		{"target in acknowledgement", []exchange{get, {"DELETE", 200, matching}}, ErrContract.Error()},
		{"readback denied", []exchange{get, ack, denied}, "HTTP 403"},
		{"still present", []exchange{get, ack, get}, "still present"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := New(Options{URL: "https://example.invalid", SessionID: "synthetic"})
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			c.http.Transport = categoryTransport(func(r *http.Request) *http.Response {
				if r.Body != nil {
					defer r.Body.Close()
				}
				if calls >= len(tc.want) {
					t.Fatalf("unexpected extra %s", r.Method)
				}
				step := tc.want[calls]
				calls++
				if r.Method != step.method || r.URL.RequestURI() != "/afa/api/v1/plugins/panorama/URLCategory/" {
					t.Fatalf("request %d: got %s %s, want %s on category inventory", calls, r.Method, r.URL.RequestURI(), step.method)
				}
				if r.Method == http.MethodDelete {
					raw, err := io.ReadAll(r.Body)
					if err != nil || string(raw) != `["owned"]` {
						t.Errorf("expected just the owned category name, got %q, err=%v", raw, err)
					}
				}
				return &http.Response{StatusCode: step.status, Body: io.NopCloser(strings.NewReader(step.body))}
			})
			err = c.DeleteCategory(context.Background(), "owned", prior)
			if calls != len(tc.want) {
				t.Errorf("got %d requests, want %d", calls, len(tc.want))
			}
			if (err == nil) != (tc.wantError == "") || (err != nil && !strings.Contains(err.Error(), tc.wantError)) {
				t.Errorf("error = %v, want %q", err, tc.wantError)
			}
		})
	}
}

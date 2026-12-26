// SPDX-License-Identifier: MPL-2.0
package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
)

const categoryPath = api + "/plugins/panorama/URLCategory/"

type Category struct {
	URLs map[string][]string `json:"urls"`
}
type Categories struct {
	Categories map[string]Category `json:"categories"`
}

func (c *Client) Categories(ctx context.Context) (map[string]Category, error) {
	var out Categories
	if err := c.do(ctx, "GET", categoryPath, nil, nil, &out); err != nil {
		return nil, err
	}
	return validateCategories(out)
}

func validateCategories(out Categories) (map[string]Category, error) {
	if out.Categories == nil {
		return nil, ErrContract
	}
	for name, v := range out.Categories {
		if _, err := Segment(name); err != nil || v.URLs == nil {
			return nil, ErrContract
		}
		if err := ValidateURLs(v.URLs); err != nil {
			return nil, ErrContract
		}
	}
	return out.Categories, nil
}
func ValidateURLs(urls map[string][]string) error {
	if urls == nil {
		return errors.New("urls must be a non-null map")
	}
	for name, ips := range urls {
		if _, err := Segment(name); err != nil {
			return err
		}
		if ips == nil {
			return errors.New("IP sets must not be null")
		}
		seen := map[string]bool{}
		for _, ip := range ips {
			if _, err := netip.ParseAddr(ip); err != nil {
				return errors.New("IP values must be individual IPv4 or IPv6 addresses")
			}
			if seen[ip] {
				return errors.New("duplicate IP in API response")
			}
			seen[ip] = true
		}
	}
	return nil
}
func (c *Client) Category(ctx context.Context, name string) (Category, error) {
	all, err := c.Categories(ctx)
	if err != nil {
		return Category{}, err
	}
	v, ok := all[name]
	if !ok {
		return Category{}, ErrNotFound
	}
	return v, nil
}
func (c *Client) CreateCategory(ctx context.Context, name string, v Category) error {
	if _, err := Segment(name); err != nil {
		return err
	}
	if err := ValidateURLs(v.URLs); err != nil {
		return err
	}
	var out Categories
	if err := c.do(ctx, "PUT", categoryPath, nil, Categories{map[string]Category{name: v}}, &out); err != nil {
		return err
	}
	all, err := validateCategories(out)
	if err != nil {
		return err
	}
	got, ok := all[name]
	if !ok || !got.SameMembership(v) {
		return ErrContract
	}
	return nil
}
func (c *Client) RenameCategory(ctx context.Context, oldName, newName string, expected Category) error {
	part, err := Segment(oldName)
	if err != nil {
		return err
	}
	if _, err = Segment(newName); err != nil {
		return err
	}
	var out Categories
	if err := c.do(ctx, "PUT", categoryPath+part+"/", nil, newName, &out); err != nil {
		return err
	}
	all, err := validateCategories(out)
	if err != nil {
		return err
	}
	if _, ok := all[oldName]; ok {
		return ErrContract
	}
	if got, ok := all[newName]; !ok || !got.SameMembership(expected) {
		return ErrContract
	}
	return nil
}

// DeleteCategory checks the saved membership immediately before the name-only
// DELETE. The API has no documented conditional write, so this is not atomic.
func (c *Client) DeleteCategory(ctx context.Context, name string, prior Category) error {
	if _, err := Segment(name); err != nil {
		return err
	}
	if err := ValidateURLs(prior.URLs); err != nil {
		return err
	}
	current, err := c.Category(ctx, name)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if !current.SameMembership(prior) {
		return errors.New("category URL/IP membership changed since refresh. No deletion was attempted. Verify ownership and review a fresh plan before retrying")
	}

	// Select the response table's post-deletion categories map, shared with GET.
	// The contradictory nested example is not an alternate contract or retry path.
	var out Categories
	if err := c.do(ctx, "DELETE", categoryPath, nil, []string{name}, &out); err != nil {
		return err
	}
	all, err := validateCategories(out)
	if err != nil {
		return err
	}
	if _, ok := all[name]; ok {
		return ErrContract
	}
	_, err = c.Category(ctx, name)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("cannot verify absence after acknowledged category deletion: %w", err)
	}
	return errors.New("category still present after acknowledged deletion")
}

// SameMembership compares validated URL keys literally and IPs as unordered sets.
func (a Category) SameMembership(b Category) bool {
	if len(a.URLs) != len(b.URLs) {
		return false
	}
	for url, ips := range a.URLs {
		other, ok := b.URLs[url]
		if !ok {
			return false
		}
		x, y := slices.Clone(ips), slices.Clone(other)
		slices.Sort(x)
		slices.Sort(y)
		if !slices.Equal(x, y) {
			return false
		}
	}
	return true
}

// Fixed schema fields use Go JSON case folding; category and URL map keys are
// literal identifiers. Reject ambiguity without conflating those identifiers.
func (c *Categories) UnmarshalJSON(raw []byte) error {
	if err := jsonUniqueKeys(raw, func(depth int) bool { return depth == 0 || depth == 2 }); err != nil {
		return err
	}
	type plain Categories
	var out plain
	if err := json.Unmarshal(raw, &out); err != nil {
		return ErrContract
	}
	*c = Categories(out)
	return nil
}

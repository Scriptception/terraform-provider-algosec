# API coverage: ASMS A32.60 base and experimental A33.20 additions

## Unreleased development candidate 0.3.1-dev

The candidate adds a [pre-delete membership check](#category-acknowledgement-limitations)
for Panorama URL categories. It keeps the [published v0.3.0](release-0.3.0-verification.md)
surface of **12 resources, 12 data sources and 53 selected method/route operations**.
Version 0.3.0 added AppViz SaaS whole-role ownership with explicit
destructive ownership acknowledgement, A33.30 EA ALGOSEC tags and A33.20 singleton
URL/IP assignments, A33.30 [FireFlow direct bindings](fireflow-binding-contract.md),
and experimental rolling ACE configuration. See [role](appviz-role-contract.md),
[tag](tag-contract.md), [URL/IP](url-ip-contract.md) and [ACE](ace-contract.md)
contracts. Published 0.2.0 counts remain historical.

The [reconciled cross-product inventory](inventory-reconciliation.md) preserves
**975 candidate records and 1,048 source observations**: 747 selected REST,
66 unresolved REST and 162 unresolved SOAP catalog names, with zero certified
SOAP operation QNames. Current mappings are separate from source classifications
and discovery counts. No overall coverage percentage or live acceptance is claimed.

The remaining narrowed AppViz nominations remain active implementation work in the [continuation ledger](durable-expansion-ledger.md); ACE's selected subset is implemented with its live and full-drift limits retained.
Tag-hostgroup assignment has a narrow identity mapping blocker described in the
tag contract. This is an intermediate sub-batch, not final durable-family closure.


Published **v0.2.0** contains **3 resources, 12 data sources and 20
method/route operations**. Publication and direct Registry installation are [verified](verification.md);
no live acceptance is claimed.

This provider targets the **public A32.60 REST documentation**, retrieved
2026-09-09. It is not a claim of compatibility with every ASMS version or live
appliance verification. The public catalog links were fetched directly with
Python requests and parsed with HTMLParser. Detailed source excerpts and research
notes are kept outside the deliverable. The fresh publication audit supplies the
version-scoped page classifications and literal resource-label evidence.

Sources: [AFA REST catalog](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/afa-rest-web-services.htm),
[ASMS introduction](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/api_introduction.htm).
The appliance-local Swagger is not publicly downloadable without an appliance;
no appliance was contacted. This inventory covers the linked public AFA REST
catalog, not undiscovered endpoints, FireFlow or AppViz APIs.

## Published v0.2.0 surface and contract choices

Three resources: `algosec_url_category`, `algosec_device_group` (experimental A33.20 EA),
and `algosec_trusted_rule` (separately gated experimental A33.20 public contract).
The trusted-rule addition is part of published v0.2.0; see [its contract](trusted-rule-contract.md).
Twelve data sources: `algosec_url_categories`, `algosec_url_category`,
`algosec_devices`, `algosec_device`, `algosec_risk_profiles`,
`algosec_risk_profile_files`, `algosec_security_zones`, `algosec_device_zones`,
`algosec_network_objects`, `algosec_trusted_traffic`,
`algosec_device_group`, `algosec_device_groups` (both experimental).

These form a narrow administrative core with supporting discovery. Many more
read/report APIs exist. Broad device onboarding, users, roles, risk
mutation and policy workflows are not supported.

- REST paths beginning `/api/v1` are resolved beneath `/afa`, following the
  catalog's base-URL rule and working request examples. The catalog's `https::`
  typo is not reproduced. Credentials are carried in the PHPSESSID cookie,
  never in query strings. Login uses `/fa/server/connection/login`.
- URL-category docs contain capitalization and wrapper inconsistencies. The
  provider uses `/afa/api/v1/plugins/panorama/URLCategory/` as shown in the
  explicit cURL examples and the canonical `{categories:{name:{urls:{...}}}}`
  GET/create example. It **does not** try alternate mutation routes or replay
  payload variants. Unexpected read shapes fail closed. Rename sends a JSON
  string as explicitly defined in the request-body table and uses the example's
  trailing slash. These are documented-contract choices, not live confirmation.
- Only `panorama` is documented. An administrator must prepare the override file
  `/home/afa/.fa/plugins/panorama/url_categories.json` from the product-supplied
  file with permissions 0644, following the linked AlgoSec instructions. This
  provider does not access the appliance filesystem or create that prerequisite.
- Each category owns its complete URL/IP map. Name changes rename in place;
  URL/IP changes replace (delete then create). Do not use create-before-destroy
  for same-name replacement. Granular add-URL examples conflict, and add-IP has
  no removal counterpart in A32.60 (A33.20 adds IP deletion). Existing categories must be imported. No overlapping
  ownership is supported; there is no API ETag/transaction contract, so concurrent
  external modification remains a risk even with preflight checks.
- File-device management is excluded. The [write contract](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/device-add_edit.htm)
  documents `existingFile`, but the [inventory example](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/devices-list.htm)
  only establishes `nodeType`, name and display name for FW_FILE, not file-source
  readback. The [detail page](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/device-details.htm)
  provides no resolving response schema. A post-create diagnostic cannot repair
  this contract gap. Only safe read-only device inventory is retained.
- Only successful, well-formed complete category/device inventories prove absence.
  HTTP 204/400/401/403/404/5xx, malformed JSON and null inventories never remove state.
  This requires stable **administrator visibility**, not a permission-filtered
  account. Revoking visibility could otherwise be indistinguishable from deletion.
- Network-object search uses the documented default IPv4 filter and explicitly
  includes devices beyond the FireFlow-supported subset. IPv6 selection is not
  exposed in this initial schema.
- Data-source pagination has a 1000-page bound and detects duplicate identifiers,
  changing totals and incomplete pages. Trusted traffic is informational: upstream
  warns that zero-hit entries may be omitted. It is not used for resource drift.
- Writes are not retried. Read-back is immediate: delayed consistency returns an
  error with recoverable state, rather than claiming success or blindly replaying.
  After ambiguous transport failures, inspect/import the remote object before retry.

## Complete version-scoped catalog inventory

The machine-readable [inventory](api-inventory.json) includes every linked page:
85 A32.60 pages and 119 A33.20 pages (catalog self-links excluded). These are
**documentation PAGE counts**, not operation counts or compatibility percentages.
There are **20 implemented method/route operations**, including login: 12 baseline
5 experimental group operations and 3 experimental trusted-rule operations. Exact-lookup data sources reuse list routes.
The JSON maps each selected method/route to its client function, Terraform surface,
official evidence URL and version. No A33.20 appliance compatibility is inferred.

| Page classification | A32.60 | A33.20 |
|---|---:|---:|
| Supported in code, documentation only | 12 | 20 |
| Deferred read-only | 37 | 50 |
| Unsupported mutation | 13 | 22 |
| Operational | 21 | 25 |
| Reference | 2 | 2 |
| Total pages | 85 | 119 |

`resource_blocks` preserve literal vendor labels, including U+200B, missing leading
slashes, `*/`, embedded spaces, duplicate slashes and the truncated
`queryTroubleshootin` label. `curl_url_evidence` is separately attributed example
text, never silently normalized. `implemented_operations` records selected routes.
Contract notes explain the 11 audited extraction/missing-route issues. The parent
object page has no documented route; merge-router labels and declared base are
separate because concatenation is ambiguous. Discovery has five POST routes;
vulnerability import has two POSTs and a DELETE. Notification issues POST is a
query, while acknowledge/activate POSTs mutate status; the page is operational.

A33.20 adds individual category IP deletion; the A32.60 missing-counterpart
limitation is version-scoped. New trusted-rules APIs are separate from legacy
trustedTraffic and now have a separately gated single-assignment lifecycle; see
[contract choices and limits](trusted-rule-contract.md). Configuration writes disagree
on `/config/values` versus `/config/value`, lack reset semantics, and proxy writes
carry credentials without a proven dedicated read. These remain unsupported
mutations. New user/role writes also remain excluded. Filename replacements for
device onboarding and trusted traffic are not necessarily new operations.

Run `make coverage-check` to validate counts, evidence, route/surface mapping and
the generated complete page tables below. It performs no network or appliance calls.

## SOAP administration review

[SOAP catalog](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/afa-soap-web-services.htm)
was also inspected to avoid overlooking durable administration:

- [Devices/groups](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/managing-devices-and-groups.htm):
  create group and add member exist, but no documented group deletion/member removal
  in this catalog establishes a complete lifecycle. REST is recommended for devices.
- [Users/roles](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/managing-users-and-roles.htm):
  mutations exist, but REST inventory envelope/field inconsistencies and SOAP
  success-message strings are insufficient for safe implementation without further
  contract evidence. No SOAP paths, namespaces or status formats are invented.
- [Set configuration](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/setting-configuration-parameters.htm)
  and [get configuration](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/getting-a-configuration.htm):
  generic secret-bearing settings with no unset/reset contract; excluded.

All committed fixtures are synthetic. During the API research and synthetic-test
phase, no live appliance, credential manager, external mutation, acceptance
environment, or Registry publication was used. Subsequent signed releases and
Registry installation are recorded separately in [verification](verification.md);
these do not establish live-appliance compatibility.

## A33.20 experimental groups and later authorization APIs

The complete A33.20 catalog was reviewed on 2026-09-09. Its public contracts do not establish A32.60 availability.

`algosec_device_group` and both group data sources require
`experimental_device_groups=true`, default false. AlgoSec marks these APIs
**Early Availability and does not recommend production use**:
[vendor warning](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/managing-devices-and-groups.htm).
No live compatibility is claimed. Paths use `/afa/api/v1`, following the base rule
in the AFA REST catalog linked above; isolated examples omit `/afa` inconsistently.

| Operation | Official contract |
|---|---|
| Inventory | [GET /groups](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/groups_list_dev_get.htm) |
| Create | [POST /groups?displayName=...](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/groups_create_post.htm), nonempty array of device display names |
| Add members | [POST /groups/{displayName}/addDevices](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/groups-add-device-post.htm) |
| Remove members | [DELETE /groups/{displayName}/removeDevices](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/groups-devices-delete.htm), cannot empty group |
| Delete | [DELETE /groups/{displayName}](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/groups-existing-delete.htm), leaves devices intact |

Rename requires replacement. Membership is authoritative and nonempty; additions
precede removals, with complete inventory readback and exact verification at each
step. Partial failure retains confirmed observations. Only validated complete
administrator inventory proves absence. Concurrent changes and filtered inventory
remain limitations. See the [resource contract](resources/device_group.md).

A33.20 documents [user REST creation](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/users_createnew_post.htm)
and [role REST creation](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/roles_create_post.htm),
plus update/delete; these are not universally SOAP-only. Managed users and roles
remain excluded because [user reads](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/retrieving_users.htm)
and [role reads](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/retrieving_roles.htm)
do not establish complete authorization fields or reliable collection envelopes.
The role read is `/users/Roles`, not an invented GET `/roles`; malformed examples
and `EnableGlobalCustomization` do not establish `enableGlobalTrustTraffic` drift.

Group create records Terraform ownership only after a successful POST response with a validated positive acknowledgment, before inventory readback. Unconfirmed creates (HTTP or transport errors, malformed or unsuccessful acknowledgments) leave no managed state and do not adopt a visible group. If the POST outcome is ambiguous, inspect the remote group and verify ownership before importing or retrying. An acknowledged create retains recoverable identity if readback fails; successful readback still verifies exact membership. Existing-owned update/delete partial-state recovery is unchanged.

## Category acknowledgement limitations

The A32.60 [DELETE contract](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/url-categories_delete.htm)
identifies categories by name alone. Before destroy or replacement, the provider
compares the [current inventory](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/url-categories_get.htm)
with the prior state supplied by Terraform. URL keys and IP spellings must match
exactly. IP order is irrelevant. A mismatch stops the write and leaves the prior
state intact. Verify ownership and review a fresh plan before retrying. A refresh
can incorporate external changes into a new plan. The check cannot detect a
same-name replacement with identical contents or changes between GET and DELETE.

Create requires the documented categories map with the exact requested name and
URL/IP membership before recording ownership. A subsequent same-name GET cannot
prove ownership after an unconfirmed write. Inspect and verify ownership before
import or retry. A positively acknowledged create retains identity when GET fails.
Rename requires new-name presence with exact prior URL/IP membership and old-name
absence in the acknowledgement;
GET still checks membership and old absence. Delete selects the response table's
post-deletion categories map (same shape as GET), requiring target absence, then
GET verifies it. The vendor delete example's duplicate wrapper and missing urls
are contradictory and rejected, not retried as an alternate contract. Ambiguous
rename/delete retains owned state for operator recovery. No conditional-create,
transaction or ETag is documented; concurrent writers remain a race limitation.

<!-- BEGIN GENERATED PAGE INVENTORY -->

### A32.60 linked documentation pages

| Page | Literal resource labels | Classification and reason |
|---|---|---|
| [Rules Advanced Search - full](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/advancedsearch_full.htm) | POST /api/v1/rule/advancedsearch/full/{treeName} | **deferred read-only** — Pure analyzed rule/object/report query (including POST searches), not a mutation or durable resource; optional future data-source expansion. |
| [Retrieve parent device](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/afa-ret-parent-obj.htm) | No resource label; see JSON notes | **deferred read-only** — Additional analyzed topology/object/report query outside the initial administrative inventory; no mutation is implemented or implied. |
| [AFA search rule fields](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/afa-search-rule-fields.htm) | No resource label; see JSON notes | **reference** — Shared response types/search field definitions, not a standalone operation. |
| [Import vulnerability data](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/api-import-vuln.htm) | POST /ms-vulnerabilities/v1/api/import/kbs; POST /ms-vulnerabilities/v1/api/import/hosts; DELETE /ms-vulnerabilities/v1/api/import/delete | **operational** — Import vulnerability KBs/host findings and delete imported data; ingestion workflow with dependencies, not current administration resource. |
| [Assign zone types to interfaces](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/assigning-zone-types-to-interfaces.htm) | POST /api/v1/interfaces | **unsupported mutation** — Persistent zone assignment but resource path and cURL disagree; identity and clear/reset contract unresolved. |
| [Bulk update keys of AWS cloud accounts](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/awskeys-bulkchange.htm) | PUT /api/v1/firewallData/bulkUpdateCloudAccounts | **operational** — Analysis, reporting, optimization, bulk credential rotation or workflow action; intentionally not modeled as a durable administration resource. |
| [Run a Risk Check](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/calculate-risk-check_post%20.htm) | POST /api/v1/riskcheck/calculate | **operational** — Analysis, reporting, optimization, bulk credential rotation or workflow action; intentionally not modeled as a durable administration resource. |
| [Export covered rules to a CSV](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/coveredrules_exportcsv.htm) | GET /api/v1/rules/covered/csv/{reportId} | **operational** — Analysis, reporting, optimization, bulk credential rotation or workflow action; intentionally not modeled as a durable administration resource. |
| [EntitiesResponse type](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/data-types_1.htm) | No resource label; see JSON notes | **reference** — Shared response types/search field definitions, not a standalone operation. |
| [Add/Edit a device](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/device-add_edit.htm) | POST/PUT /api/v1/devices/ | **unsupported mutation** — Excluded: no documented existingFile readback for reliable file-device drift/import; other brands need separate typed contracts. |
| [Delete a device](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/device-delete.htm) | DELETE /api/v1/devices/{device-name} | **unsupported mutation** — Excluded: no managed device lifecycle is shipped; device deletion is not exposed. |
| [Get details for a specified device](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/device-details.htm) | GET /api/v1/devices/{deviceName} | **deferred read-only** — Deferred: no example response shape; exact lookup uses documented full device inventory instead. |
| [View device parameter templates](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/device-examples-by-brand.htm) | GET /api/v1/devices/examples/<brandName> | **deferred read-only** — Onboarding parameter-template query, potentially secret-bearing slots; not managed state. |
| [Export list of device changes to XLS file](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/device-exportxls.htm) | GET /api/v1/device/exportChanges/xls | **operational** — Analysis, reporting, optimization, bulk credential rotation or workflow action; intentionally not modeled as a durable administration resource. |
| [Get a list of parents for specified list of child devices](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/device_getparents.htm) | POST /api/v1/device/getParents | **deferred read-only** — Additional analyzed topology/object/report query outside the initial administrative inventory; no mutation is implemented or implied. |
| [Get a list of devices](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/devices-list.htm) | GET /api/v1/devices/ | **supported** — algosec_devices and algosec_device read-only administrator inventory. Password fields discarded. |
| [Get zones data from a device](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/devicezones_data.htm) | GET /api/v1/deviceZones | **supported** — algosec_device_zones; rejects additionalInformation partial failures. |
| [Enable processes after relocation](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/enable-processes.htm) | PUT /api/v1/device/relocation/enableDevices; PUT /api/v1/device/relocation/enableDevicesOnRemoteAgent | **operational** — Analysis, reporting, optimization, bulk credential rotation or workflow action; intentionally not modeled as a durable administration resource. |
| [Retrieve a risk profile list](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/getting_risk_profiles_list.htm) | GET /api/v1/security_zones/get_profiles_list | **supported** — algosec_risk_profile_files; accepts documented bare array or successful status/data envelope. |
| [Retrieve security zones](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/getting_security_zones.htm) | GET /afa/api/v1/security_zones/<risk_profile_excel_filename>/get_zones | **supported** — algosec_security_zones; accepts documented bare array or successful status/data envelope. |
| [Identify missing routers](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/identifying-missing-routers.htm) | POST /ms-mapDiagnostics/v1/api/mapCompleteness/execute*/; GET ms-mapDiagnostics/v1/api/mapCompleteness/missingStubRouters; GET ms-mapDiagnostics/v1/api/mapCompleteness/lastExecution*/; POST ms-mapDiagnostics/v1/api/mapCompleteness/abort*/; GET ms-mapDiagnostics/v1/api/mapCompleteness/defaultValues*/ | **operational** — Topology Advisor execute/results/status/abort/defaults; job workflow, secret-bearing SNMP fields and vendor deprecation warning. |
| [Import risk profile from spreadsheet](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/import-risk-csv.htm) | POST /api/v1/riskcheck/import/{profile} | **unsupported mutation** — Persistent profile import lacks matching documented delete lifecycle; do not claim a full profile resource. |
| [Log in to ASMS](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/logging-in.htm) | POST /fa/server/connection/login | **supported** — Authentication helper; JSON username/password, boolean status and SessionID; PHPSESSID cookie only. |
| [Log out of ASMS](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/logging-out.htm) | POST /fa/server/connection/logout | **operational** — Session termination helper; externally supplied sessions are not owned and Framework lacks reliable instance shutdown. |
| [Get device info about  managed devices](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/management-device-retrieve.htm) | POST Brand URL Cisco Firepower, Cisco Meraki, Palo Alto Panorama, Juniper Space, /api/v1/devices/managedDevices/genericDevices (shows all devices that the user has permissions to view) Fortinet Fortimanager /api/v1/devices/managedDevices/fortimanager (shows all devices that the user has permissions to view) Check Point Smart Center /api/v1/devices/managedDevices/cma Check Point Provider 1 /api/v1/devices/managedDevices/pv1 (shows all devices that the user has permissions to view) Check Point Provider 1/Check Point Smart Center /api/v1/devices/managedDevices/pv1/cma (shows all devices that the user has permissions to view) | **deferred read-only** — Brand-specific credentialed discovery through five POST routes; no durable write but requires secret-safe request handling. Brand is a table header, not a path. |
| [Manage AFA notifications](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/managing-issues.htm) | POST /ms-watchdog/v1/api/issues-center/issues; POST /ms-watchdog/v1/api/issues-center/issues/acknowledge; POST /ms-watchdog/v1/api/issues-center/issues/activate | **operational** — Mixed page: POST issues is a read-only query; POST acknowledge and activate change notification state. The existing blanket Deferred read-only classification is incorrect. |
| [Merge routers](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/merging-routers.htm) | GET /mergeRouters/list; GET /mergeRouters/status; POST /mergeRouters/merge; POST /mergeRouters/unmerge | **operational** — Topology merge/unmerge job workflow plus list/status queries; potentially durable effects but requires explicit merged-object ownership and async lifecycle design. |
| [Get  NAT rules information](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/nat-rules_get.htm) | GET /afa/api/v1/rule/natRulesInfo/[U+200B] | **deferred read-only** — Additional analyzed topology/object/report query outside the initial administrative inventory; no mutation is implemented or implied. |
| [Get network objects by Device](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/network-object_bydevice_get.htm) | GET /api/v1/networkObject/search/{deviceTreeName}/objects | **deferred read-only** — Additional analyzed topology/object/report query outside the initial administrative inventory; no mutation is implemented or implied. |
| [Get a list of network objects](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/networkobject_search_get.htm) | GET /api/v1/networkObject/search/findByOriginalNameContaining | **supported** — algosec_network_objects; typed allowlist, bounded complete pagination, no raw JSON state. |
| [Get a list of permissive rules](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/policyrest-tightenpermissiverules-get.htm) | GET /api/v1/rules/tightenPermissive/{entityTreeName} | **deferred read-only** — Pure analyzed rule/object/report query (including POST searches), not a mutation or durable resource; optional future data-source expansion. |
| [Get a list of consolidated rules](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/policyrest_consolidatedrules.htm) | GET /api/v1/rules/consolidated/{deviceTreeName} | **deferred read-only** — Pure analyzed rule/object/report query (including POST searches), not a mutation or durable resource; optional future data-source expansion. |
| [Get a list of covered rules](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/policyrest_coveredrules.htm) | GET /api/v1/rules/covered/{entityTreeName} | **deferred read-only** — Pure analyzed rule/object/report query (including POST searches), not a mutation or durable resource; optional future data-source expansion. |
| [Get a list of disabled rules](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/policyrest_disabledrules.htm) | GET /afa/api/v1/rule/policy-optimization/{deviceTreeName}/disabledrules | **deferred read-only** — Pure analyzed rule/object/report query (including POST searches), not a mutation or durable resource; optional future data-source expansion. |
| [Get a list of redundant special case rules](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/policyrest_redundantspecialcaserules.htm) | GET /api/v1/rules/specialCase/{deviceTreeName} | **deferred read-only** — Pure analyzed rule/object/report query (including POST searches), not a mutation or durable resource; optional future data-source expansion. |
| [Get a list of rules without logging](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/policyrest_ruleswithoutlogging.htm) | GET /api/v1/rule/policy-optimization/{deviceTreeName}/withoutlogging | **deferred read-only** — Pure analyzed rule/object/report query (including POST searches), not a mutation or durable resource; optional future data-source expansion. |
| [Get a list of unattached objects](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/policyrest_unnattachedrules.htm) | GET /api/v1/objects/unattached/{entityTreeName} | **deferred read-only** — Pure analyzed rule/object/report query (including POST searches), not a mutation or durable resource; optional future data-source expansion. |
| [Get a list of unused rules](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/policyrest_unusedrules.htm) | GET /api/v1/rules/unused/{entityTreeName} | **deferred read-only** — Pure analyzed rule/object/report query (including POST searches), not a mutation or durable resource; optional future data-source expansion. |
| [Get a list of rules with empty comments](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/policyrest_withoutcomment.htm) | GET /afa/api/v1/rule/policy-optimization/{deviceTreeName}/withoutcomment | **deferred read-only** — Pure analyzed rule/object/report query (including POST searches), not a mutation or durable resource; optional future data-source expansion. |
| [Retrieve network objects in device](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/post_byoriginalorcanonizednamesanddevicesmapping.htm) | POST /api/v1/networkObject/search/findByOriginalOrCanonizedNamesAndDevicesMapping | **deferred read-only** — Additional analyzed topology/object/report query outside the initial administrative inventory; no mutation is implemented or implied. |
| [Retrieve Network Objects Containing All FQDNs](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/post_containingfqdn.htm) | POST /api/v1/networkObject/search/containingAllFqdns | **deferred read-only** — Additional analyzed topology/object/report query outside the initial administrative inventory; no mutation is implemented or implied. |
| [Retrieve matching network objects by original or canonized name](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/post_findbyoriginalorcanonizedname.htm) | POST /api/v1/networkObject/search/findByOriginalOrCanonizedName | **deferred read-only** — Additional analyzed topology/object/report query outside the initial administrative inventory; no mutation is implemented or implied. |
| [Retrieve a mapping between FQDNs and network objects](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/post_searchfqdn.htm) | POST /api/v1/networkObject/search/byFqdns | **deferred read-only** — Additional analyzed topology/object/report query outside the initial administrative inventory; no mutation is implemented or implied. |
| [Relocate devices between nodes](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/relocate-devices-between-nodes.htm) | POST /api/v1/device/relocation | **operational** — Analysis, reporting, optimization, bulk credential rotation or workflow action; intentionally not modeled as a durable administration resource. |
| [Cancel device relocation](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/relocate-devices-cancel.htm) | DELETE /api/v1/device/relocation | **operational** — Analysis, reporting, optimization, bulk credential rotation or workflow action; intentionally not modeled as a durable administration resource. |
| [Check device relocation progress](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/relocate-devices-check-progress.htm) | GET /api/v1/device/relocation | **operational** — Analysis, reporting, optimization, bulk credential rotation or workflow action; intentionally not modeled as a durable administration resource. |
| [Get all reports](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/reports_getall.htm) | GET /api/v1/report/findAllReports | **deferred read-only** — Pure analyzed rule/object/report query (including POST searches), not a mutation or durable resource; optional future data-source expansion. |
| [Retrieve last completed report of specified devices](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/reports_getlastcompleted.htm) | POST /api/v1/report/findLastCompletedReport | **deferred read-only** — Pure analyzed rule/object/report query (including POST searches), not a mutation or durable resource; optional future data-source expansion. |
| [Retrieve an analysis status](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/retrieving-an-analysis-status.htm) | GET /api/v1/analyzeTask/status; GET /api/v1/analysis/status | **operational** — Analysis, reporting, optimization, bulk credential rotation or workflow action; intentionally not modeled as a durable administration resource. |
| [Retrieve interfaces](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/retrieving-interfaces.htm) | GET /api/v1/interfaces Resource Group: Network Interfaces Resource Group | **deferred read-only** — Additional analyzed topology/object/report query outside the initial administrative inventory; no mutation is implemented or implied. |
| [Retrieve network objects and IPs](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/retrieving-network-objects.htm) | GET /fa/server/network_objects/read | **deferred read-only** — Additional analyzed topology/object/report query outside the initial administrative inventory; no mutation is implemented or implied. |
| [Get risky rules](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/retrieving-risky-rules.htm) | GET /api/v1/risks/riskyRules | **deferred read-only** — Pure analyzed rule/object/report query (including POST searches), not a mutation or durable resource; optional future data-source expansion. |
| [Retrieves all the rules in a device's or group's policy](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/retrieving-rules.htm) | GET /api/v1/rules | **deferred read-only** — Pure analyzed rule/object/report query (including POST searches), not a mutation or durable resource; optional future data-source expansion. |
| [Retrieve service objects](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/retrieving-service-objects.htm) | GET /api/v1/network_services | **deferred read-only** — Additional analyzed topology/object/report query outside the initial administrative inventory; no mutation is implemented or implied. |
| [Retrieve a baseline compliance report](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/retrieving_a_base_compliance_report.htm) | GET /afa/api/v1/baseline_compliance | **deferred read-only** — Additional analyzed topology/object/report query outside the initial administrative inventory; no mutation is implemented or implied. |
| [Retrieve role data](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/retrieving_roles.htm) | GET /afa/api/v1/users/Roles | **deferred read-only** — Deferred: collection envelope, field spelling and session-in-query authentication are incomplete/inconsistent; no REST mutation. |
| [Retrieve user data](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/retrieving_users.htm) | GET /afa/api/v1/users | **deferred read-only** — Deferred: single-object example for plural user inventory leaves collection envelope unspecified; REST mutations absent. |
| [Download Risk Profile File](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/riskprofile-get_downloadriskprofile.htm) | GET /api/v1/risks/profiles/{profileName}/download | **operational** — File download/export, not Terraform-managed object. |
| [Get Custom Risk Profile Data](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/riskprofile-get_riskprofiledata.htm) | GET /api/v1/risks/profiles/{profileName} | **deferred read-only** — Deferred typed detail expansion: nested rule variants, string/boolean mismatch and optional per-rule structures; profile names are implemented. |
| [Get a list of user defined risk profiles](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/riskprofile_get_list.htm) | GET /api/v1/risks/profiles | **supported** — algosec_risk_profiles; string array. |
| [Get  devices routing information](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/routing-info_get.htm) | GET /afa/api/v1/interfaces/routingInformation/[U+200B] | **deferred read-only** — Additional analyzed topology/object/report query outside the initial administrative inventory; no mutation is implemented or implied. |
| [Add to or edit a rule's documentation](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/rule_editdocumentation.htm) | POST /api/v1/rule/createDocumentation | **unsupported mutation** — Persistent rule annotations; identifier spelling conflicts and clear/delete behavior undefined. |
| [Get a rule's documentation data](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/rule_getdocumentationdata.htm) | GET /api/v1/rule/ruleDocumentation | **deferred read-only** — Deferred: rule-id/page vs ruleId/pageNumber conflicts; documentation mutation lacks clear/delete semantics. |
| [Rules hit count](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/rules-hit-count.htm) | POST /api/v1/rules/hit-count | **deferred read-only** — Pure analyzed rule/object/report query (including POST searches), not a mutation or durable resource; optional future data-source expansion. |
| [Running the Query Troubleshooting Tool](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/running-the-query-troubleshooting.htm) | POST ms-mapDiagnostics/v1/api/queryTroubleshootin/troubleshoot; POST /ms-watchdog/v1/api/issues-center/issues/acknowledge | **operational** — Analysis, reporting, optimization, bulk credential rotation or workflow action; intentionally not modeled as a durable administration resource. |
| [Start an analysis](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/starting-an-analysis.htm) | POST /api/v1/analysis/start | **operational** — Analysis, reporting, optimization, bulk credential rotation or workflow action; intentionally not modeled as a durable administration resource. |
| [Traffic Simulation Query](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/traffic-simulation-query.htm) | POST /api/v1/query/ | **operational** — Analysis, reporting, optimization, bulk credential rotation or workflow action; intentionally not modeled as a durable administration resource. |
| [Add a new trusted traffic request](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/trusted-traffic_addnew.htm) | POST /api/v1/trustedTraffic | **unsupported mutation** — Excluded mutation: no create response identifier contract, service/request type table conflicts with examples, and read may omit zero-hit rows. |
| [Delete trusted traffic data](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/trusted-traffic_deletedata.htm) | DELETE /api/v1/ trustedTraffic/{trustedTrafficId} | **unsupported mutation** — Excluded mutation: standalone deletion of trusted traffic is not a desired-state resource lifecycle. |
| [Edit trusted traffic data](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/trusted-traffic_editdata.htm) | PUT /api/v1/trustedTraffic/{trustedTrafficId} | **unsupported mutation** — Excluded mutation: no reliable complete drift source; same object/request typing conflicts as create. |
| [Export trusted traffic to a CSV or JSON file](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/trusted-traffic_exportdata.htm) | GET /api/v1//trustedTraffic/firewalls/{firewallName} | **operational** — Analysis, reporting, optimization, bulk credential rotation or workflow action; intentionally not modeled as a durable administration resource. |
| [Get trusted traffic data](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/trusted-traffic_getdata.htm) | GET /api/v1/trustedTraffic/firewalls/{firewallName} | **supported** — algosec_trusted_traffic data source only; paginated advertised inventory. Zero-hit omission makes it unsuitable as a resource drift source. |
| [Import trusted traffic rule from XLS](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/trusted-traffic_importfile.htm) | POST /api/v1/trustedTraffic/uploadTrustedTrafficFile | **operational** — Analysis, reporting, optimization, bulk credential rotation or workflow action; intentionally not modeled as a durable administration resource. |
| [Trust an existing rule](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/trusted-traffic_trustrule.htm) | POST /api/v1/trustedTraffic/trustRiskyRule | **operational** — Analysis, reporting, optimization, bulk credential rotation or workflow action; intentionally not modeled as a durable administration resource. |
| [Update Risk Definitions](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/update-risk-definition_post.htm) | POST /api/v1/risks/profiles | **unsupported mutation** — Existing profile definition writes; create/delete/reset lifecycle unspecified, requires explicit adopt/forget model. |
| [Delete URL categories](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/url-categories_delete.htm) | DELETE /api/v1/plugins/{brand}/URLCategory/ | **supported** — algosec_url_category deletion; JSON array of names; complete-list read-back. |
| [Remove URL(s) from a specified URL Category](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/url-categories_delete_url.htm) | DELETE /api/v1/plugins/{brand}/URLcategory/{category}/URL | **unsupported mutation** — Deferred granular mutation: API exists but a complete URL membership/update resource also needs the ambiguous add contract. Full category content changes replace. |
| [Get the list of all URL Categories](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/url-categories_get.htm) | GET /api/v1/plugins/{brand}/URLCategory/ | **supported** — algosec_url_categories, algosec_url_category data sources; complete list is the resource read/drift/import helper. |
| [Get the URL(s) of a specified URL Category](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/url-categories_get_category.htm) | GET /api/v1/plugins/{brand}/urlcategory/{category} | **deferred read-only** — Not used: lowercase urlcategory path and unrelated multi-category response example; exact lookup uses complete list. |
| [Get the IPs of a specified URL](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/url-categories_get_url_url_ip.htm) | GET /api/v1/plugins/{brand}/URLcategory/{category}/URL/{url}/IP | **deferred read-only** — Not needed: documented cURL array shape available through full category inventory; granular path capitalization differs. |
| [Create/add  URL Categories](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/url-categories_put.htm) | PUT /api/v1/plugins/{brand}/URLcategory/ | **supported** — algosec_url_category create, canonical cURL payload {categories:{name:{urls:{URL:[IP]}}}}. Refuses preexisting category. |
| [Rename a specified URL Category](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/url-categories_put_category.htm) | PUT /api/v1/plugins/{brand}/URLcategory/{category} | **supported** — algosec_url_category name update; JSON string body per parameter definition; verifies old absence and new contents. |
| [Add IPs to URL](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/url-categories_put_ip.htm) | PUT /api/v1/plugins/{brand}/URLcategory/{category}/URL/{url}/IP | **unsupported mutation** — Excluded resource: additive IP mutation has no documented individual IP deletion; cannot implement a complete membership lifecycle. |
| [Add URLs to a specified URL Category](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/url-categories_put_url.htm) | PUT /api/v1/plugins/{brand}/URLcategory/{category}/URL | **unsupported mutation** — Excluded mutation: body example has one urls wrapper, cURL has two; cannot establish safe merge/overwrite semantics. |
| [Edit the URL of a specified URL Category](https://techdocs.algosec.com/en/asms/a32.60/asms-help/content/api-guide/url-categories_put_url_url.htm) | PUT /api/v1/plugins/{brand}/URLcategory/{category}/URL/{url} | **unsupported mutation** — Deferred: URL rename alone is insufficient for a safe complete URL resource lifecycle. |

### A33.20 linked documentation pages

| Page | Literal resource labels | Classification and reason |
|---|---|---|
| [Rules Advanced Search - full](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/advancedsearch_full.htm) | POST /api/v1/rule/advancedsearch/full/{treeName} | **deferred read-only** — Pure analyzed rule/object/report query (including POST searches), not a mutation or durable resource; optional future data-source expansion. |
| [Resolve IP address to hostname](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/afa-reversednslookup-get.htm) | GET /api/v1/reversednslookup | **deferred read-only** — Reverse DNS query; plain-text success requires a separate decoder; not a managed object. |
| [AFA search rule fields](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/afa-search-rule-fields.htm) | No resource label; see JSON notes | **reference** — Shared response types/search field definitions, not a standalone operation. |
| [Get a list of devices and policy details](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/alloweddevices-list.htm) | GET /api/v1/allowedDevices/ | **deferred read-only** — Permission-filtered device/policy discovery; mandatory domain=0 and explicit device inclusion filters need typed schema. |
| [Import vulnerability data](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/api-import-vuln.htm) | POST /ms-vulnerabilities/v1/api/import/kbs; POST /ms-vulnerabilities/v1/api/import/hosts; DELETE /ms-vulnerabilities/v1/api/import/delete | **operational** — Import vulnerability KBs/host findings and delete imported data; ingestion workflow with dependencies, not current administration resource. |
| [Assign zone types to interfaces](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/assigning-zone-types-to-interfaces.htm) | POST /api/v1/interfaces | **unsupported mutation** — Persistent zone assignment but resource path and cURL disagree; identity and clear/reset contract unresolved. |
| [Bulk update keys of AWS cloud accounts](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/awskeys-bulkchange.htm) | PUT /api/v1/firewallData/bulkUpdateCloudAccounts | **operational** — Analysis, reporting, optimization, bulk credential rotation or workflow action; intentionally not modeled as a durable administration resource. |
| [Run a Risk Check](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/calculate-risk-check_post%20.htm) | POST /api/v1/riskcheck/calculate | **operational** — Analysis, reporting, optimization, bulk credential rotation or workflow action; intentionally not modeled as a durable administration resource. |
| [Get Changes Made over Specified Period](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/changes_during-period_get.htm) | GET /api/v1/seikan/journal/{deviceName}/interval/{startTime}/{endTime} | **deferred read-only** — Historical change query by device and time interval; not desired-state administration. |
| [Get Changes from report](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/changes_get.htm) | GET / api/v1/seikan/journal/report/{report} | **deferred read-only** — Historical changes for a report; not desired-state administration. |
| [Get AFA Advanced Configuration Parameter Value](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/config_params_value_get.htm) | GET /api/v1/config/{key} | **deferred read-only** — Single advanced-config value; require safe key allowlist and sensitive-value handling before state exposure. |
| [Get a list of AFA Advanced Configuration Parameters & Values](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/config_params_valuesall_get.htm) | GET/GET /api/v1/config | **deferred read-only** — Generic config map may contain secrets; no blanket raw-config state export. |
| [Configure a Proxy Server](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/config_proxy-server_post.htm) | POST /api/v1/config/proxy | **unsupported mutation** — Proxy settings are durable but dedicated complete readback/reset and secret treatment are unproven; do not invent GET /config/proxy. |
| [Set AFA Advanced Configuration Values](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/config_set-values_post.htm) | POST /api/v1/config/values | **unsupported mutation** — Durable configuration values, but resource /config/values conflicts with cURL /config/value; key table incorrectly says path and reset/unset semantics are unspecified. |
| [Export covered rules to a CSV](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/coveredrules_exportcsv.htm) | GET /api/v1/rules/covered/csv/{reportId} | **operational** — Analysis, reporting, optimization, bulk credential rotation or workflow action; intentionally not modeled as a durable administration resource. |
| [EntitiesResponse type](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/data-types_1.htm) | No resource label; see JSON notes | **reference** — Shared response types/search field definitions, not a standalone operation. |
| [Add/Edit a device](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/device-add_edit1.htm) | POST/PUT /api/v1/devices/ | **unsupported mutation** — Brand-specific device mutation; file-source existingFile readback remains unproven. A33.20 adds addAllAvailableChildren=true default and deprecates addChildren. |
| [Delete a device](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/device-delete.htm) | DELETE /api/v1/devices/{device-name} | **unsupported mutation** — Excluded: no managed device lifecycle is shipped; device deletion is not exposed. |
| [Get details for a specified device](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/device-details.htm) | GET /api/v1/devices/{deviceName} | **deferred read-only** — Deferred: no example response shape; exact lookup uses documented full device inventory instead. |
| [View device parameter templates](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/device-examples-by-brand.htm) | GET /api/v1/devices/examples/<brandName> | **deferred read-only** — Onboarding parameter-template query, potentially secret-bearing slots; not managed state. |
| [Export list of device changes to XLS file](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/device-exportxls.htm) | GET /api/v1/device/exportChanges/xls | **operational** — Analysis, reporting, optimization, bulk credential rotation or workflow action; intentionally not modeled as a durable administration resource. |
| [Get a list of parents for specified list of child devices](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/device_getparents.htm) | POST /api/v1/device/getParents | **deferred read-only** — Additional analyzed topology/object/report query outside the initial administrative inventory; no mutation is implemented or implied. |
| [Get a list of devices](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/devices-list.htm) | GET /api/v1/devices/ | **supported** — algosec_devices and algosec_device read-only administrator inventory. Password fields discarded. |
| [Get zones data from a device](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/devicezones_data.htm) | GET /api/v1/deviceZones | **supported** — algosec_device_zones; rejects additionalInformation partial failures. |
| [Enable processes after relocation](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/enable-processes.htm) | PUT /api/v1/device/relocation/enableDevices; PUT /api/v1/device/relocation/enableDevicesOnRemoteAgent | **operational** — Analysis, reporting, optimization, bulk credential rotation or workflow action; intentionally not modeled as a durable administration resource. |
| [Retrieve a risk profile list](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/getting_risk_profiles_list.htm) | GET /api/v1/security_zones/get_profiles_list | **supported** — algosec_risk_profile_files; accepts documented bare array or successful status/data envelope. |
| [Retrieve security zones](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/getting_security_zones.htm) | GET /afa/api/v1/security_zones/<risk_profile_excel_filename>/get_zones | **supported** — algosec_security_zones; accepts documented bare array or successful status/data envelope. |
| [Add Devices to a Group (EA)](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/groups-add-device-post.htm) | POST /api/v1/groups/ {groupDisplayName} /addDevices | **supported** — Requires experimental_device_groups=true; default false. Vendor does not recommend production use. Exact complete inventory verification; no live acceptance. |
| [Remove Devices from Group (EA)](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/groups-devices-delete.htm) | DELETE /api/v1/groups/{groupDisplayName}/removeDevices | **supported** — Requires experimental_device_groups=true; default false. Vendor does not recommend production use. Exact complete inventory verification; no live acceptance. |
| [Delete Group (EA)](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/groups-existing-delete.htm) | DELETE /api/v1/groups/{groupDisplayName} | **supported** — Requires experimental_device_groups=true; default false. Vendor does not recommend production use. Exact complete inventory verification; no live acceptance. |
| [Get Groups by Device Display Name (EA)](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/groups-retrieve-fromdevice-post.htm) | GET /api/v1/groups/devices/{deviceDisplayName} | **deferred read-only** — Despite filename ending post, documented method is GET. EA reverse membership lookup; no registered client call. |
| [Get Group Contents (EA)](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/groups_contents_get.htm) | GET /api/v1/groups/{groupDisplayName} | **deferred read-only** — EA exact group detail route exists; provider instead filters complete GET /groups inventory to establish absence. |
| [Create Device Group (EA)](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/groups_create_post.htm) | POST /api/v1/groups | **supported** — Requires experimental_device_groups=true; default false. Vendor does not recommend production use. Exact complete inventory verification; no live acceptance. |
| [Get List of All Device Groups (EA)](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/groups_list_dev_get.htm) | GET /api/v1/groups | **supported** — Requires experimental_device_groups=true; default false. Vendor does not recommend production use. Exact complete inventory verification; no live acceptance. |
| [Identify missing routers](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/identifying-missing-routers.htm) | POST /ms-mapDiagnostics/v1/api/mapCompleteness/execute*/; GET ms-mapDiagnostics/v1/api/mapCompleteness/missingStubRouters; GET ms-mapDiagnostics/v1/api/mapCompleteness/lastExecution*/; POST ms-mapDiagnostics/v1/api/mapCompleteness/abort*/; GET ms-mapDiagnostics/v1/api/mapCompleteness/defaultValues*/ | **operational** — Topology Advisor execute/results/status/abort/defaults; job workflow, secret-bearing SNMP fields and vendor deprecation warning. |
| [Get Implicit Rules](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/implicit_rules_get.htm) | GET /api/v1/implicit-rules/rules | **deferred read-only** — Analyzed implicit rules; requires completed analysis, no desired-state write. |
| [Import risk profile from spreadsheet](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/import-risk-csv.htm) | POST /api/v1/riskcheck/import/{profile} | **unsupported mutation** — Persistent profile import lacks matching documented delete lifecycle; do not claim a full profile resource. |
| [Get Current License Details](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/license_details_get.htm) | GET/GET /api/v1/license | **deferred read-only** — License metadata query; safe future typed data source, not license management. |
| [Log in to ASMS](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/logging-in.htm) | POST /fa/server/connection/login | **supported** — Authentication helper; JSON username/password, boolean status and SessionID; PHPSESSID cookie only. |
| [Log out of ASMS](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/logging-out.htm) | POST /fa/server/connection/logout | **operational** — Session termination helper; externally supplied sessions are not owned and Framework lacks reliable instance shutdown. |
| [Get device info about  managed devices](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/management-device-retrieve.htm) | POST Brand URL Cisco Secure Firewall, Cisco Meraki, Palo Alto Panorama, Juniper Space, /api/v1/devices/managedDevices/genericDevices (shows all devices that the user has permissions to view) Fortinet Fortimanager /api/v1/devices/managedDevices/fortimanager (shows all devices that the user has permissions to view) Check Point Smart Center /api/v1/devices/managedDevices/cma Check Point Provider 1 /api/v1/devices/managedDevices/pv1 (shows all devices that the user has permissions to view) Check Point Provider 1/Check Point Smart Center /api/v1/devices/managedDevices/pv1/cma (shows all devices that the user has permissions to view) | **deferred read-only** — Brand-specific credentialed discovery through five POST routes; no durable write but requires secret-safe request handling. Brand is a table header, not a path. |
| [Manage AFA notifications](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/managing-issues.htm) | POST /ms-watchdog/v1/api/issues-center/issues; POST /ms-watchdog/v1/api/issues-center/issues/acknowledge; POST /ms-watchdog/v1/api/issues-center/issues/activate; GET /v1/api/issues-center/issues/count; GET /v1/api/issues-center/issues/countAll | **operational** — Mixed page: POST issues is a read-only query; POST acknowledge and activate change notification state. The existing blanket Deferred read-only classification is incorrect. |
| [Merge routers](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/merging-routers.htm) | GET /mergeRouters/list; GET /mergeRouters/status; POST /mergeRouters/merge; POST /mergeRouters/unmerge | **operational** — Topology merge/unmerge job workflow plus list/status queries; potentially durable effects but requires explicit merged-object ownership and async lifecycle design. |
| [Get NAT rules information](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/nat-rules_get.htm) | GET /afa/api/v1/rule/natRulesInfo/[U+200B] | **deferred read-only** — Additional analyzed topology/object/report query outside the initial administrative inventory; no mutation is implemented or implied. |
| [Find Network Objects by Device Name](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/net_objects_by_device.htm) | GET /api/v1/networkObject/search/findByDeviceName | **deferred read-only** — Alternative paginated multi-device object query; existing source uses original-name search route instead. |
| [Get Service Objects by Entity](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/netwk_services_get.htm) | GET /api/v1/network_services | **deferred read-only** — Same GET /network_services route also documented by retrieving-service-objects.htm; distinct page, not a new route. |
| [Get network objects by Device](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/network-object_bydevice_get.htm) | GET /api/v1/networkObject/search/{deviceTreeName}/objects | **deferred read-only** — Additional analyzed topology/object/report query outside the initial administrative inventory; no mutation is implemented or implied. |
| [Get a list of network objects](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/networkobject_search_get.htm) | GET /api/v1/networkObject/search/findByOriginalNameContaining | **supported** — algosec_network_objects; typed allowlist, bounded complete pagination, no raw JSON state. |
| [Get a list of permissive rules](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/policyrest-tightenpermissiverules-get.htm) | GET /api/v1/rules/tightenPermissive/{entityTreeName} | **deferred read-only** — Pure analyzed rule/object/report query (including POST searches), not a mutation or durable resource; optional future data-source expansion. |
| [Get a list of consolidated rules](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/policyrest_consolidatedrules.htm) | GET /api/v1/rules/policy-optimization/consolidated/{deviceTreeName} | **deferred read-only** — Pure analyzed rule/object/report query (including POST searches), not a mutation or durable resource; optional future data-source expansion. |
| [Get a list of covered rules](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/policyrest_coveredrules.htm) | GET /api/v1/rules/covered/{entityTreeName} | **deferred read-only** — Pure analyzed rule/object/report query (including POST searches), not a mutation or durable resource; optional future data-source expansion. |
| [Get a list of disabled rules](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/policyrest_disabledrules.htm) | GET /afa/api/v1/rule/policy-optimization/{deviceTreeName}/disabledrules | **deferred read-only** — Pure analyzed rule/object/report query (including POST searches), not a mutation or durable resource; optional future data-source expansion. |
| [Get a list of redundant special case rules](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/policyrest_redundantspecialcaserules.htm) | GET /api/v1/rules/policy-optimization/specialCase/{deviceTreeName} | **deferred read-only** — Pure analyzed rule/object/report query (including POST searches), not a mutation or durable resource; optional future data-source expansion. |
| [Get a list of rules without logging](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/policyrest_ruleswithoutlogging.htm) | GET /api/v1/rule/policy-optimization/{deviceTreeName}/withoutlogging | **deferred read-only** — Pure analyzed rule/object/report query (including POST searches), not a mutation or durable resource; optional future data-source expansion. |
| [Get a list of unattached objects](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/policyrest_unnattachedrules.htm) | GET /api/v1/objects/unattached/{entityTreeName} | **deferred read-only** — Pure analyzed rule/object/report query (including POST searches), not a mutation or durable resource; optional future data-source expansion. |
| [Get a list of unused rules](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/policyrest_unusedrules.htm) | GET /api/v1/rules/unused/{entityTreeName} | **deferred read-only** — Pure analyzed rule/object/report query (including POST searches), not a mutation or durable resource; optional future data-source expansion. |
| [Get a list of rules with empty comments](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/policyrest_withoutcomment.htm) | GET /afa/api/v1/rule/policy-optimization/{deviceTreeName}/withoutcomment | **deferred read-only** — Pure analyzed rule/object/report query (including POST searches), not a mutation or durable resource; optional future data-source expansion. |
| [Retrieve network objects in device](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/post_byoriginalorcanonizednamesanddevicesmapping.htm) | POST /api/v1/networkObject/search/findByOriginalOrCanonizedNamesAndDevicesMapping | **deferred read-only** — Additional analyzed topology/object/report query outside the initial administrative inventory; no mutation is implemented or implied. |
| [Retrieve Network Objects Containing All FQDNs](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/post_containingfqdn.htm) | POST /api/v1/networkObject/search/containingAllFqdns | **deferred read-only** — Additional analyzed topology/object/report query outside the initial administrative inventory; no mutation is implemented or implied. |
| [Retrieve matching network objects by original or canonized name](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/post_findbyoriginalorcanonizedname.htm) | POST /api/v1/networkObject/search/findByOriginalOrCanonizedName | **deferred read-only** — Additional analyzed topology/object/report query outside the initial administrative inventory; no mutation is implemented or implied. |
| [Retrieve a mapping between FQDNs and network objects](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/post_searchfqdn.htm) | POST /api/v1/networkObject/search/byFqdns | **deferred read-only** — Additional analyzed topology/object/report query outside the initial administrative inventory; no mutation is implemented or implied. |
| [Relocate devices between nodes](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/relocate-devices-between-nodes.htm) | POST /api/v1/device/relocation | **operational** — Analysis, reporting, optimization, bulk credential rotation or workflow action; intentionally not modeled as a durable administration resource. |
| [Cancel device relocation](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/relocate-devices-cancel.htm) | DELETE /api/v1/device/relocation | **operational** — Analysis, reporting, optimization, bulk credential rotation or workflow action; intentionally not modeled as a durable administration resource. |
| [Check device relocation progress](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/relocate-devices-check-progress.htm) | GET /api/v1/device/relocation | **operational** — Analysis, reporting, optimization, bulk credential rotation or workflow action; intentionally not modeled as a durable administration resource. |
| [Get Report Statistics](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/report_stats_get.htm) | GET /api/v1/seikan/report/{report}/statistics | **deferred read-only** — Computed report statistics; additional reporting data source, not required for current lifecycles. |
| [Export a report to PDF](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/reports_exportpdf-post.htm) | POST /api/v1/seikan/report/{id}/export/pdf | **operational** — One-shot PDF export returning URL; not a durable Terraform resource. |
| [Get all reports](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/reports_getall.htm) | GET /api/v1/report/findAllReports | **deferred read-only** — Pure analyzed rule/object/report query (including POST searches), not a mutation or durable resource; optional future data-source expansion. |
| [Retrieve last completed report of specified devices](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/reports_getlastcompleted.htm) | POST /api/v1/report/findLastCompletedReport | **deferred read-only** — Pure analyzed rule/object/report query (including POST searches), not a mutation or durable resource; optional future data-source expansion. |
| [Retrieve an analysis status](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/retrieving-an-analysis-status.htm) | GET /api/v1/analyzeTask/status; GET /api/v1/analysis/status | **operational** — Analysis, reporting, optimization, bulk credential rotation or workflow action; intentionally not modeled as a durable administration resource. |
| [Retrieve interfaces](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/retrieving-interfaces.htm) | GET /api/v1/interfaces Resource Group: Network Interfaces Resource Group | **deferred read-only** — Additional analyzed topology/object/report query outside the initial administrative inventory; no mutation is implemented or implied. |
| [Retrieve network objects and IPs](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/retrieving-network-objects.htm) | GET /fa/server/network_objects/read | **deferred read-only** — Additional analyzed topology/object/report query outside the initial administrative inventory; no mutation is implemented or implied. |
| [Get risky rules](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/retrieving-risky-rules.htm) | GET /api/v1/risks/riskyRules | **deferred read-only** — Pure analyzed rule/object/report query (including POST searches), not a mutation or durable resource; optional future data-source expansion. |
| [Retrieves all the rules in a device's or group's policy](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/retrieving-rules.htm) | GET /api/v1/rules | **deferred read-only** — Pure analyzed rule/object/report query (including POST searches), not a mutation or durable resource; optional future data-source expansion. |
| [Retrieve service objects](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/retrieving-service-objects.htm) | GET /api/v1/network_services | **deferred read-only** — Additional analyzed topology/object/report query outside the initial administrative inventory; no mutation is implemented or implied. |
| [Retrieve a baseline compliance report](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/retrieving_a_base_compliance_report.htm) | GET /afa/api/v1/baseline_compliance | **deferred read-only** — Additional analyzed topology/object/report query outside the initial administrative inventory; no mutation is implemented or implied. |
| [Retrieve role data](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/retrieving_roles.htm) | GET /afa/api/v1/users/Roles | **deferred read-only** — Read authorization fields/collection envelope incomplete or malformed; corresponding REST mutations DO exist in A33.20, unlike this baseline inventory explanation. |
| [Retrieve user data](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/retrieving_users.htm) | GET /afa/api/v1/users | **deferred read-only** — Read authorization fields/collection envelope incomplete or malformed; corresponding REST mutations DO exist in A33.20, unlike this baseline inventory explanation. |
| [Get Risk Profiles for Specified Report](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/risk_profiles_from_report_get.htm) | GET /api/v1/seikan/report/{reportId}/risks_list | **deferred read-only** — Report-associated risk profiles, distinct from implemented user-defined profile-name inventory. |
| [Download Risk Profile File](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/riskprofile-get_downloadriskprofile.htm) | GET /api/v1/risks/profiles/{profileName}/download | **operational** — File download/export, not Terraform-managed object. |
| [Get Custom Risk Profile Data](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/riskprofile-get_riskprofiledata.htm) | GET /api/v1/risks/profiles/{profileName} | **deferred read-only** — Deferred typed detail expansion: nested rule variants, string/boolean mismatch and optional per-rule structures; profile names are implemented. |
| [Get a list of user defined risk profiles](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/riskprofile_get_list.htm) | GET /api/v1/risks/profiles | **supported** — algosec_risk_profiles; string array. |
| [Create Roles](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/roles_create_post.htm) | POST /api/v1/roles | **unsupported mutation** — Role write exists in A33.20; role read has malformed/incomplete authorization envelope, no safe full permission drift/import. |
| [Delete Roles](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/roles_delete_delete.htm) | DELETE /api/v1/roles | **unsupported mutation** — Role deletion has partial success/failure response; no owned role resource or verified assignment impact. |
| [Edit Roles](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/roles_edit_put.htm) | PUT /api/v1/roles | **unsupported mutation** — Role permissions update exists; read completeness and omitted-field/default permission behavior unproven. |
| [Get  devices routing information](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/routing-info_get.htm) | GET /afa/api/v1/interfaces/routingInformation/[U+200B] | **deferred read-only** — Additional analyzed topology/object/report query outside the initial administrative inventory; no mutation is implemented or implied. |
| [Add to or edit a rule's documentation](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/rule_editdocumentation.htm) | POST /api/v1/rule/createDocumentation | **unsupported mutation** — Persistent rule annotations; identifier spelling conflicts and clear/delete behavior undefined. |
| [Get a rule's documentation data](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/rule_getdocumentationdata.htm) | GET /api/v1/rule/ruleDocumentation | **deferred read-only** — Deferred: rule-id/page vs ruleId/pageNumber conflicts; documentation mutation lacks clear/delete semantics. |
| [Rules hit count](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/rules-hit-count.htm) | POST /api/v1/rules/hit-count | **deferred read-only** — Pure analyzed rule/object/report query (including POST searches), not a mutation or durable resource; optional future data-source expansion. |
| [Running the Query Troubleshooting Tool](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/running-the-query-troubleshooting.htm) | POST ms-mapDiagnostics/v1/api/queryTroubleshootin/troubleshoot; POST /ms-watchdog/v1/api/issues-center/issues/acknowledge | **operational** — Analysis, reporting, optimization, bulk credential rotation or workflow action; intentionally not modeled as a durable administration resource. |
| [Start an analysis](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/starting-an-analysis.htm) | POST /api/v1/analysis/start | **operational** — Analysis, reporting, optimization, bulk credential rotation or workflow action; intentionally not modeled as a durable administration resource. |
| [Sync ACE Resources with ASMS](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/sync-aws_post.htm) | POST /api/v1/cloudflow-accounts/sync | **operational** — Manually trigger ACE/ASMS resource synchronization; one-shot job writes a status file, not owned desired state. |
| [Perform Traffic Simulation Query](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/traffic-simulation-query.htm) | POST /api/v1/query/ | **operational** — Analysis, reporting, optimization, bulk credential rotation or workflow action; intentionally not modeled as a durable administration resource. |
| [Find Route Between Source and Destination](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/traffic-simulation-query1.htm) | POST /api/v1/query/routing | **operational** — Routing simulation computation; access to all path firewalls required, not durable state. |
| [Add Trusted Rules to a Device](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/trusted-rules-add-post.htm) | POST /api/v1/trusted-rules/rules | **supported** — Experimental single trusted-rule assignment lifecycle; public contract and synthetic tests only. Separate opt-in, no live acceptance. |
| [Delete Trusted Rules](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/trusted-rules-delete.htm) | DELETE /api/v1/trusted-rules/rules | **supported** — Experimental single trusted-rule assignment lifecycle; public contract and synthetic tests only. Separate opt-in, no live acceptance. |
| [Get a list of all Trusted Rules](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/trusted-rules-get.htm) | GET /api/v1/trusted-rules/rules | **supported** — Experimental single trusted-rule assignment lifecycle; public contract and synthetic tests only. Separate opt-in, no live acceptance. |
| [Delete trusted traffic data](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/trusted-traffic_deletedata.htm) | DELETE /api/v1/ trustedTraffic/{trustedTrafficId} | **unsupported mutation** — Excluded mutation: standalone deletion of trusted traffic is not a desired-state resource lifecycle. |
| [Edit trusted traffic data](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/trusted-traffic_editdata.htm) | PUT /api/v1/trustedTraffic/{trustedTrafficId} | **unsupported mutation** — Excluded mutation: no reliable complete drift source; same object/request typing conflicts as create. |
| [Export trusted traffic to a CSV or JSON file](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/trusted-traffic_exportdata.htm) | GET /api/v1//trustedTraffic/firewalls/{firewallName} | **operational** — Analysis, reporting, optimization, bulk credential rotation or workflow action; intentionally not modeled as a durable administration resource. |
| [Get trusted traffic data](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/trusted-traffic_getdata.htm) | GET /api/v1/trustedTraffic/firewalls/{firewallName} | **supported** — algosec_trusted_traffic data source only; paginated advertised inventory. Zero-hit omission makes it unsuitable as a resource drift source. |
| [Import trusted traffic rule from XLS](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/trusted-traffic_importfile.htm) | POST /api/v1/trustedTraffic/uploadTrustedTrafficFile | **operational** — Analysis, reporting, optimization, bulk credential rotation or workflow action; intentionally not modeled as a durable administration resource. |
| [Trust an existing rule](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/trusted-traffic_trustrule.htm) | POST /api/v1/trustedTraffic/trustRiskyRule | **operational** — Analysis, reporting, optimization, bulk credential rotation or workflow action; intentionally not modeled as a durable administration resource. |
| [Add a New Trusted Traffic](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/trustedtraffic-add_post.htm) | POST /api/v1/trustedTraffic | **unsupported mutation** — Legacy trustedTraffic create: complete drift remains unproven because GET may omit zero-hit records; no owned resource. |
| [Update Risk Definitions](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/update-risk-definition_post.htm) | POST /api/v1/risks/profiles | **unsupported mutation** — Existing profile definition writes; create/delete/reset lifecycle unspecified, requires explicit adopt/forget model. |
| [Delete URL categories](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/url-categories_delete.htm) | DELETE /api/v1/plugins/{brand}/URLCategory/ | **supported** — algosec_url_category deletion; JSON array of names; complete-list read-back. |
| [Delete IPs from URL](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/url-categories_delete_ip.htm) | DELETE /api/v1/plugins/{brand}/URLcategory/{category}/URL/{url}/IP | **unsupported mutation** — A33.20 documents individual IP removal. Old no-removal rationale is A32.60-only; defer version-gated granular lifecycle rather than claim product-wide absence. |
| [Remove URL(s) from a specified URL Category](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/url-categories_delete_url.htm) | DELETE /api/v1/plugins/{brand}/URLcategory/{category}/URL | **unsupported mutation** — Deferred granular mutation: API exists but a complete URL membership/update resource also needs the ambiguous add contract. Full category content changes replace. |
| [Get the list of all URL Categories](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/url-categories_get.htm) | GET /api/v1/plugins/{brand}/URLCategory/ | **supported** — algosec_url_categories, algosec_url_category data sources; complete list is the resource read/drift/import helper. |
| [Get the URL(s) of a specified URL Category](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/url-categories_get_category.htm) | GET /api/v1/plugins/{brand}/urlcategory/{category} | **deferred read-only** — Not used: lowercase urlcategory path and unrelated multi-category response example; exact lookup uses complete list. |
| [Get the IPs of a specified URL](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/url-categories_get_url_url_ip.htm) | GET /api/v1/plugins/{brand}/URLcategory/{category}/URL/{url}/IP | **deferred read-only** — Not needed: documented cURL array shape available through full category inventory; granular path capitalization differs. |
| [Create/add  URL Categories](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/url-categories_put.htm) | PUT /api/v1/plugins/{brand}/URLcategory/ | **supported** — algosec_url_category create, canonical cURL payload {categories:{name:{urls:{URL:[IP]}}}}. Refuses preexisting category. |
| [Rename a specified URL Category](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/url-categories_put_category.htm) | PUT /api/v1/plugins/{brand}/URLcategory/{category} | **supported** — algosec_url_category name update; JSON string body per parameter definition; verifies old absence and new contents. |
| [Add IPs to URL](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/url-categories_put_ip.htm) | PUT /api/v1/plugins/{brand}/URLcategory/{category}/URL/{url}/IP | **unsupported mutation** — Additive IP mutation not implemented; A33.20 DOES document corresponding IP deletion. Defer version-gated granular lifecycle, not because product lacks removal. |
| [Add URLs to a specified URL Category](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/url-categories_put_url.htm) | PUT /api/v1/plugins/{brand}/URLcategory/{category}/URL | **unsupported mutation** — Excluded mutation: body example has one urls wrapper, cURL has two; cannot establish safe merge/overwrite semantics. |
| [Edit the URL of a specified URL Category](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/url-categories_put_url_url.htm) | PUT /api/v1/plugins/{brand}/URLcategory/{category}/URL/{url} | **unsupported mutation** — Deferred: URL rename alone is insufficient for a safe complete URL resource lifecycle. |
| [Change User Password](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/users_changepswd_put.htm) | PUT /api/v1/users/changePassword | **operational** — Credential rotation action; cannot read password for drift; requires administrator secret, not conventional resource. |
| [Create New User](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/users_createnew_post.htm) | POST /api/v1/users | **unsupported mutation** — Durable user creation exists in A33.20 but complete authorization readback and secret lifecycle are unverified. |
| [Delete User](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/users_delete_delete.htm) | DELETE /api/v1/users | **unsupported mutation** — Bulk user deletion returns mixed success/failure; no safe owned user lifecycle in provider. |
| [Edit User Details](https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/api-guide/users_editdetails_put.htm) | PUT /api/v1/users | **unsupported mutation** — User permission updates exist; GET /users does not establish complete authorization readback. |

# Resources and resource groups

Resources give grants and agent-token restrictions a shared vocabulary for
Confluence, Jira, GitLab REST, GitLab Git HTTP, CloudBees CI, and Teams. They describe
selectable scopes rather than a synchronized inventory of upstream objects. A
repository can be used by both GitLab surfaces without duplicating its catalog
entry.

## Resource entries

Each entry has a stable ID, a resource type, a selector, allowed execution
contexts, and an enabled state. The display name is optional. The UI derives a
label from the selector when no name is supplied and shows coverage alongside
custom labels. Resource and group IDs cannot be `.` or `..`, because each ID
must be addressable as an HTTP path segment.

Confluence content entries can also store an optional `browserUrl` for
navigation. It must identify the same site, content kind and ID as the selector,
and it does not participate in grant matching or resource uniqueness. The portal
saves it with content URL entry and lets administrators add, correct or clear
it in the editor. An old title or space path can be retained after a move;
access follows the immutable identity. See
[saved browser links](confluence-content-access.md#resources-and-url-entry).
Saved browser links are administrative navigation metadata. Agent resource
discovery and personal or administrative token options omit them; token choices
retain the configured display name, selector and eligibility fields.

Resource types are registered, not hard-coded in policy. Each registered type
defines its canonical target grammar, the selector forms it supports, and the
labels clients show. Scalar service scopes bind one registered type; typed
containment scopes declare their supported content and container types. The broker publishes the registry, in registration order,
at `GET /v1/resource-types` (any authenticated caller, no execution context) and
as `resourceTypes` in the runtime catalog (`/v1/spec/catalog`);
`agent-access admin policy resources types` prints it. Each type exposes
`supportsExclusions`, which defaults to `true`. A type with `false` permits
inclusion but cannot be used as an excluded group member. This build registers:

- `git_repository` supports `exact`, `namespace`, and `all` selectors.
- `jira_project` supports `exact` and `all` selectors.
- `confluence_space` supports `exact` and `all` selectors.
- `confluence_content` supports exact pages/blogs and page/folder `subtree`
  selectors; it does not support `all` or `namespace`. See
  [Confluence content access](confluence-content-access.md).
- `cloudbees_ci_job` supports `exact`, `namespace`, and `all` selectors.
- `teams_notification_destination` supports `exact` and `all` selectors; an
  exact entry binds its alias to one encrypted Workflow URL in managed storage.
- `sonarqube_project` supports `exact` and `all` selectors. Exact selectors use
  case-sensitive SonarQube project keys.
- `fake_project` supports `exact` and `all` selectors; it belongs to the
  development `fake` service.
- `oauth_collection` supports `exact` and `all` selectors; it belongs to the
  development `oauth_stub` service.

Command imports add the resource types their accepted manifests declare, after
the build's types, with `exact` and `all` selectors. Their selector grammar,
labels and private attributes come from the accepted declaration, which alone
validates attribute values; they stay registered while the import is disabled or
retired. Listings name the type's `importedService`. A type the command no
longer declares stays registered for its remaining resources, listed with
`removed: true`, but accepts no new ones, until a later acceptance drops it.
See [Imported resource types](imported-services.md#imported-resource-types).

A resource whose type is not registered, or whose selector form or value the
type rejects, fails TOML validation, managed mutations, and managed startup with
an error naming the resource and type. Removing a backend from a build therefore
requires deleting its resources (and their group memberships and grant
references) first.

An exact selector has the shape `{"kind":"exact","value":"engineering/payments"}`.
Repository names are canonical paths shared across integrations: at least two
segments, not all digits, used identically by GitLab REST authorization and Git
HTTP gateway classification. An entry names a path, not a project: when a
GitLab project is renamed, moved or transferred, update its entries to the new
path, as described for [GitLab REST](providers-gitlab-rest.md#moved-or-renamed-projects)
and the [Git gateway](git-http-gateway.md#moved-or-renamed-repositories). Jira project
and Confluence space selectors use their canonical keys. A Confluence personal
space is an ordinary exact selection, such as
`{"kind":"exact","value":"~alice"}`; keep the actual upstream key, including its
case and leading tilde. Its label implies no ownership or caller-relative home
behavior. See [personal-space setup](providers-confluence.md#personal-spaces).
Backend ID resolution belongs to the integration, not the resource catalog.

A repository namespace selector such as
`{"kind":"namespace","value":"engineering/platform"}` matches complete path
segments, including nested subgroups. It covers `engineering/platform/api`, but
not `engineering/platform-tools/api`. CloudBees CI job namespaces work the
same way: `team-ci/payments` covers `team-ci/payments/build-api`, and `team-ci`
covers all jobs on that controller. A namespace does not match its own path:
`team-ci/payments` does not grant the folder item at that exact value. An
`exact` CloudBees CI job requires the alias and at least one job segment;
`team-ci` alone is valid only as a `namespace`. Arbitrary globs are not
supported.

An all selector is `{"kind":"all"}` with no value. It deliberately covers
matching upstream objects that have never been individually registered,
including objects created later. An administrator can therefore provide broad
internal access without entering every project, space, or repository. For
Confluence this includes personal spaces, subject to upstream permissions and
the effective grant and token restrictions. Review existing Confluence `all`
resources in grants, groups, and token restrictions before upgrading, especially
service-mode grants using shared credentials. Use exact team-space resources
when access must remain limited to team spaces. Exact personal-space exclusions
cover only the listed keys; future personal spaces remain within `all` coverage.

Teams destinations additionally require configured exact entries. An all selector
can authorize those entries but cannot invent an endpoint for an unknown alias.

There is one entry per resource type and selector, regardless of label,
contexts, or enabled state. Overlapping selectors are valid: an exact repository,
its namespace, and all repositories can each have a catalog entry.
When a managed create or edit would duplicate a selector, the error identifies
the existing entry and the portal offers **Open existing resource**. Edit that
entry's contexts or enabled state and reuse it in groups and grants.

Jira issues use their containing project as the authorization boundary.
Confluence pages and blogs can use exact content resources, and page/folder
subtrees cover current descendants. Content selector values identify site, kind
and immutable ID, such as `https://example.atlassian.net/wiki/content/page/12345`;
exact/subtree coverage is separate. They follow an external cross-space move,
while actual space and ancestry determine space grants and subtree membership.
They are policy identities, not action browser URLs. Use the action's documented
ID input. These are typed containment relations, not string-prefix namespace
matches. See [Confluence content access](confluence-content-access.md) for URL
entry, whole-space key editing and conditional overlap behavior.

### Catalog change history

Resource and resource-group create, edit and delete operations submit an
audit preflight before changing the managed store. A preflight documents an
attempt. A separate success record describes the committed change using
safe names, before/after state and included/excluded member changes
captured in the transaction. No-op edits do not invent membership changes.

The portal shows those recorded names and changes in Audit and Activity. If a
resource has no configured display name, the recorded name stays null and the
portal derives its label from the recorded selector. Names remain as recorded
after subsequent renames or deletion. Links available to
administrators and auditors open the current object at that ID; a deleted ID
can be reused, so the link does not establish historical object identity.
Older records cannot supply details never recorded. Delivery is deferred
and either phase can be missing. Check [audit operations](operator-guide.md#audit-operations)
for investigation and [management audit](http-api.md#resource-and-resource-group-change-records)
for the record contract and separate-store durability limits.

## Private resource attributes

Registered types may declare private string attributes on exact managed entries.
The type metadata supplies labels, requiredness, and sensitivity to the resource
editor. Teams requires `webhookUrl`; admins enter it on creation and can explicitly
reveal, copy, or replace it later. Normal reads expose configured attribute names
only. The editor keeps revealed values out of shared caches and clears them when
the target changes, the value is hidden/replaced, or the view closes.

The URL is encrypted with the existing credential key ring and participates in
readiness and rewrap, even while the resource is disabled. Writes use the resource's
expected version and commit metadata and encrypted attributes together. Omitting
an attribute on PATCH preserves it; blank/null replacements fail. A populated
resource cannot change type or selector kind. Delete/recreate requires the ordinary
reference checks; aliases may be renamed on the same resource.

For `teams.notification.send`, callers pass only a destination alias and message
content. The broker first authorizes the alias, then resolves the configured exact
binding and rechecks it at dispatch. That entry must remain enabled and eligible
for the execution context, even when permission comes from an all/group grant.
This is endpoint availability, separate from the ordinary selector rules below.
Groups grant access and do not send to multiple destinations. See
[Teams setup and payloads](providers-teams.md) and
[the attribute management API](http-api.md#admin-policy-management).

## Caller discovery

`agent-access resource-access describe --service SERVICE`, MCP
`resource_access_describe`, and `GET /v1/services/{service}/resource-access`
describe the caller's effective local access by action and resource type. Optional
`action` selects one exact canonical action name; optional `resourceType`
(`--resource-type`) filters the type. Without that filter, the response covers
all action-bound types and explicitly marks actions without resource scoping.
The same discovery contract applies to native services, imported services, and
command-backed services. `executionContext` identifies the admitted context.
`availability` has the same credential readiness and remediation shape as the
service list, explaining an empty `access` array when credentials are unavailable.
An unknown or unavailable exact action filter returns `action is not available`;
invalid action syntax returns `action name is invalid`. Supplying an `action`
with a `resourceType` it does not use is an error.

```json
{"service":"cloudbees_ci","executionContext":"default","availability":{"state":"available","requirements":[],"message":"Required credentials are locally available; upstream access has not been verified."},"coverageSemantics":"single_target","access":[{"action":"job.view","scope":"resource","enforcement":"request","resourceType":"cloudbees_ci_job","coverage":[{"selector":{"kind":"namespace","value":"team-ci"},"inputs":{"controller":"team-ci"},"restricted":true}]}],"registeredResources":{"source":"broker_configuration","items":[],"nextCursor":null}}
```

`access` contains one entry per visible action. A resource-scoped entry has
`scope: "resource"`, `resourceType`, `enforcement`, and a `coverage` array.
`enforcement` states who applies resource containment:

- `request`: the Broker checks the complete request's resolved targets.
- `results`: a native collection action constrains the upstream query or filters
  returned results using admitted authority.
- `command`: the Broker hands grants to the approved command, which must check
  targets and filter its results. Coverage describes those supplied grants, not
  a Broker check of the command's output.

An action without
resource scoping has only its `action` and `scope: "unscoped"`; it does not claim
access to every resource. MCP and OpenAPI imports currently use this unscoped
form. Coverage uses the caller's effective clauses after grant precedence,
group exclusions, token restrictions, execution context, and current usable
execution and lookup credentials. Discovery neither contacts the backend nor
refreshes OAuth, and it does not verify upstream existence or permission.
Native searches and listings select credentials for the collection as a whole;
ordinary reads can select the winning grant per resource. Their coverage can
therefore differ even when grants name the same resources.

- A scalar coverage selector is `exact`, `namespace`, or `all`; `exact` and
  `namespace` carry `value`. Location coverage also supports typed `subtree`
  selectors and conditional relations; see [content discovery](confluence-content-access.md#search-and-discovery). Optional `inputs` address that selector, such as
  `{"controller":"team-ci","job":"payments/build-api"}` for a CloudBees job.
- A type whose provider declares roots, such as CloudBees CI controller aliases,
  reports `all` as reachable `namespace` entries. Unreachable roots and denied
  identities are never exposed. Other types can report `{"kind":"all"}`.
- `restricted: true` means the entry contains withheld values. A false value
  means full single-target coverage within that selector. Neither result
  authorizes a request combining several targets: invocation checks the complete
  request against one effective clause. `coverageSemantics: "single_target"`
  makes this limitation explicit. A compound-only action may have empty
  singleton coverage while a complete multi-resource request is allowed.
- A restricted broad entry retains useful granted exact or narrower entries
  within it. Contained entries are omitted only when an unrestricted entry
  already describes their full reach.

`registeredResources` is a separate, paginated collection with
`source: "broker_configuration"`. Its `items` contain only registered exact
entries that are enabled, context-eligible, and covered by a selected action.
Rows carry `id`, `type`, `value`, optional `displayName`, and optional action
`inputs`; no private attributes are returned. These references are not a live
inventory or a complete enumeration of coverage. Empty items can accompany broad
access or a prefix filter that excludes registered values. Teams execution still requires
a configured exact destination, whose URL is never disclosed.

Optional `liveListings` identifies explicitly declared enumeration actions as
`{service,action,resourceType}`. Several listings can be advertised, including
several for the same type; each `service` is the described service. Describe and
invoke the selected action to fetch live resources. Each listing has its own
coverage and enforcement entry. When filtering by another action, describe the
listing action itself to inspect its coverage. Each listing has independent
grants and credentials; even combining their results does not establish another
action's complete inventory. A hint is present only when the
listing action is available to the caller. The Broker never guesses listing
capabilities from action names. Native providers declare them with SDK
`listing_of`, and command imports use accepted `listingOf` metadata. MCP and
OpenAPI imports currently declare neither resource scopes nor listing hints.

Use the returned `value` with `actions list --service SERVICE --resource VALUE`
or MCP `actions_list` to check action names for one target. A known unregistered
value is also valid. This uses existing grant precedence, group exclusions,
credential-mode conflict handling, and token restrictions. It is not a
full-request authorization or upstream existence check: multiple request targets
must still fit one effective clause at execution time. A disabled catalog row
is omitted metadata, not a new global deny over a separate broad grant.

Registered-reference pages default to 50 and cap at 100. `prefix` is a literal,
case-sensitive filter on registered values only; it never narrows `access` or
`liveListings`. Repeat the original service, action, resource type, prefix, and
limit with `registeredResources.nextCursor`. Every page repeats the full access
summary and listing hints. Changed identity, context, policy, effective credential
availability, resource labels or filters require restarting.
A cursor belongs to the Broker runtime that issued it and becomes invalid after
reload or restart. Multi-instance deployments need session affinity so every
page reaches the issuing instance; otherwise restart without the cursor.

The access summary is complete and unpaginated on every page. The reference
`limit` does not bound the whole response. Action and resource-type filters can
reduce its size, but even a single action is not guaranteed to fit. MCP and CLI
transport size limits fail closed rather than return partial access. If one
action/type still exceeds those limits, use the HTTP resource-access route with
a client that accepts the response size, or use `actions list --resource` / MCP
`actions_list` for checks of known locators. An oversized-response error is never
evidence of no access.
See [CLI discovery](cli.md#resource-access) and
[HTTP discovery](http-api.md#resource-and-action-discovery).

## Groups and exclusions

A resource group has a stable ID, name, included resources, and excluded
resources. A group can mix types. It has no execution contexts or disabled state
and cannot contain other groups. Grants and tokens can select several groups
for reuse. Resource groups are separate from principal groups used as grant
subjects. A newly created empty group remains visible to delegated policy
managers and can be selected before its members are added.

For example, an `External collaboration` group can include all repositories and
exclude the `private` namespace. A grant selecting this group and an
`Engineering` group combines all their positive selections, then subtracts all
their exclusions. Duplicated membership has no additional effect. An exclusion
from any selected group wins within that grant, even over a direct resource
selection. A separate eligible grant can still authorize the repository; these
are not global deny rules. An entry may appear in both membership lists; its
exclusion wins, including when that leaves the selection empty.

A resource whose type declares `supportsExclusions: false` cannot appear in a
group's exclusions, regardless of selector kind, enabled state, execution
context, or whether any grant or token uses the group. It remains available for
inclusion. A mixed-type group can exclude resources of other types that support
exclusions. The portal hides unsupported exclusion choices; an invalid selection
already in an open editor remains visible so it can be removed. Backend
validation rejects invalid memberships instead of ignoring them.

An exclusion uses its resource's selector even when that entry is disabled or
does not allow the request context. Disabling an entry must not accidentally
expose an excluded repository through a wildcard. Remove the exclusion from the
group to stop applying it.

Confluence personal-space exclusions must use the key exactly as Confluence
reports it, including case. Excluding `~Alice` does not exclude `~alice`. Copy
the key from a Broker content result's `space` field and confirm the exclusion
with a page-ID read, such as `agent-access confluence page view 123456`, as well
as search.

## Contexts and grants

Trusted ingress establishes the execution context. Resource entries and grants
both carry nonempty context lists. Contexts on a resource entry describe where
that entry contributes positive permission; they are not a universal
classification of the upstream object. An internal-only exact entry cannot
restrict a separate all-spaces entry that permits external access.

A grant references resources, groups, or both:

```json
{
  "resources": {
    "resourceIds": ["payments"],
    "resourceGroupIds": ["external-collaboration"]
  }
}
```

Within an otherwise eligible grant, the broker keeps enabled inclusions of the
applicable resource type that permit the attested context, then subtracts the
selected groups' exclusions. The service's actions and credential mode remain
independent grant decisions. A Confluence grant referencing a mixed group uses
its space entries; repository entries do not become Confluence permissions.

Every target of an operation must fit the selected grant. For example, a
cross-project GitLab operation must have coherent authority for both
repositories. Partial grants are not stitched together to obtain that authority.
Existing subject precedence, priority, and credential ambiguity rules remain.

Groups and selections may currently contribute no access. They can be saved
in that state. Empty effective access always means no access, never unrestricted
access.

## Token restrictions

Agent tokens remain bounded by current principal grants and their own service,
action, execution-context and required `readOnly` caveats. True allows only
current reviewed reads, even without service restrictions and when later grants
add writes. False adds no read-only ceiling. Issuance permission affects only
new tokens, not this ongoing intersection. Within a service restriction:

- Omitted `resources` means no additional resource restriction: follow grants.
- Present `resources` means a restriction, including when both lists are empty.
- References to groups retain live membership, not an issuance-time expansion.

For example:

```json
{
  "name": "collaboration-reader",
  "readOnly": true,
  "allowedExecutionContexts": ["external"],
  "allowedServices": ["confluence"],
  "serviceRestrictions": {
    "confluence": {
      "actions": ["page.view", "search"],
      "resources": {
        "resourceIds": [],
        "resourceGroupIds": ["external-collaboration"]
      }
    }
  }
}
```

The broker resolves the token selection with the same inclusion/exclusion rules
and intersects it with current grant authorization. An exclusion in the token
boundary cannot be overridden by another grant. A selected group becoming empty
leaves the token with no access through that group. It does not revert to
following grants.

Issued token selections are immutable, but the referenced resources and group
membership remain live. Removing grants, disabling a positive entry, or changing
contexts affects subsequent requests using existing tokens. Issue a replacement
token to change the token's stored selections.

## Management and effective access

Global administrators manage the catalog. Delegated service-policy managers
can select existing entries through their service authority, but cannot broaden
shared definitions or change resource contexts.

The portal lists resources and resource groups under **Admin > Catalog**.
Resource rows, grouped by type, show the name, ID, selector, execution contexts,
and status, with an Enable/Disable control; selecting one opens a drawer with
its details, private attributes, group memberships, and **Used by** references,
plus Edit, Enable/Disable, and Delete. Search matches names, identifiers, and
resource types, with separate type and status filters kept in the page URL.
Group rows show inclusion/exclusion counts; a group's drawer lists its included
and excluded members and its references. Type labels, the coverage
choices offered for each type (namespace only where the type supports it), and
example placeholders come from `GET /v1/resource-types`; the portal hard-codes
no resource type, and a new resource defaults to the first registered type.

Resources and groups show a `Used by` section in their drawer. It shows
visible direct group, grant, and restricted-token references, plus indirect use
through a group. Tokens that only follow grants are not direct references.

Deletion is blocked while references remain. Remove them manually; the broker
does not cascade changes through grants or tokens. Revoke an issued token to
retire its immutable reference. Revoked or expired tokens do not block deletion;
paused, unexpired, unrevoked tokens do. Historical token records can retain IDs
without retaining live authority.

Disabling a resource is reversible and preserves references and exclusions.
Changing its selector or contexts deliberately changes downstream authority.
Changing its display name only changes presentation.

Grant and token editors show selected names. A grant selection preview resolves
that selection's resource coverage by service, action, and context. A token
preview additionally applies the principal's current grants, credential
precedence, and the token caveats. Both report the policy generation used.

Grant and token editors list **Supplemental permissions** separately.
Select them explicitly. **All** and **None** affect only their own action
column. Confluence's **Resolve mentions** is read-only. It can apply across
both page and blog locations. Only selectors applicable to a read's owner
contribute to that binding. A separate grant can narrow lookup to a subset
of the reader's resources. See [granting mention resolution](providers-confluence.md#granting-mention-resolution).

The [management preview](http-api.md#admin-policy-management) pairs each
permission with eligible reads, by execution context, domain and credential
mode. **Not usable with this read** means no usable overlap. **Verified at
invocation** requires checking the actual owner and gives no assurance of an
upstream directory result. A token preview can show this state while
withholding coverage details that would reveal private selectors. **Unknown**
means the projection exceeded its complexity limits. A permission-only grant
has no independent read to show.

Gateway supplemental permissions expose `supplementalTo` in management and token
options. For Git, the write-capable **Create tags** choice names
`repo.tag.create`, which requires `repo.push` with the same independently winning
credential mode. A grant selection preview shows only that grant's constituent
coverage; separate grants may provide the two permissions. Tag-only grants and
staged tag-only token selections remain valid. Token options keep each action's
own resources and groups and never select a primary permission automatically.

Token effective previews and My Access show the intersection of the two actions'
actual single-repository reach within each credential mode, then union those
modes. Higher-priority and conflicting-mode blockers remain effective. Different
winning modes give no tag access, even when both actions individually cover a
repository. A compound scalar entry with `projectionStatus: "too_complex"` omits
`clauses` and displays **Access coverage too complex to display**. This means
unknown coverage, never empty or unrestricted access; unrelated actions and
explicit selections remain usable. Usable modes share one compound-entry budget
of at most 4,096 boundary operations, 1,048,576 selector/comparison work units and
4,096 retained boundaries, including registered-resource disclosure work. At most
two modes are evaluated within the remaining limits; work discarded for an
unavailable mode does not reduce the usable coverage budget. When a mode's clauses
contain only exact selectors and have no exclusions or precedence blockers,
bounded set union and sorted intersection let independent grants cover hundreds
of repositories without a boundary cross product. Effective previews skip the
additional disclosure work. Resource-access proofs for broad coverage can exhaust
their budget even when the corresponding effective preview completes. Coverage
names only positive constituent selectors or their intersections that
reach a target in the same locally usable credential mode; precedence-blocker
exclusions never become disclosed identities. Unrestricted
broad selectors suppress contained narrower coverage entries. Known-service
resource-access inspection uses the same status with `coverage` omitted and does not infer registered resources
from that unknown entry. See [Git permissions](git-http-gateway.md#actions-and-authentication).

The grant editor offers direct resources of the selected service's resource
types. It offers groups with matching included or excluded members, including
mixed-type groups, and keeps empty groups available for future membership.
Group details show visible included and excluded members separately. Delegated
policy managers see only members within their service authority, so a group
with no visible members is not necessarily empty. Existing selections remain
visible and removable when the service changes, with labels
for entries that do not apply. Filtering never removes saved references or
expands groups into a fixed member list. If no configured service is selected,
the picker shows the available catalog without service compatibility labels.

Disabled resources and inclusions that do not allow a selected execution
context remain selectable with informational labels. Contexts do not filter
the picker, and exclusions still apply regardless of their resource's enabled
state or allowed contexts. Picker feedback is non-blocking and describes the
selected catalog entries; use the effective-access preview for the resolved
boundary after exclusions.

Previews resolve selections with the same rules as execution, even when a saved
selection includes disabled entries, empty groups, or types unrelated to the
previewed action. Picker visibility does not change those references' meaning.
Unknown references fail closed for the entire service selection without returning
detailed catalog lookup errors. Issuance still validates all references strictly.

Effective access uses symbolic descriptions for broad selectors, such as `All
repositories except private`, rather than presenting today's catalog entries as
exhaustive coverage. It retains separate clauses when one grant must cover the
whole request. Each clause's coverage must contain every target; several clauses
cannot be combined to authorize different parts of one operation.

Credential precedence can also impose whole-request conditions. A higher-ranked
grant covering only repository A must not suppress a lower-ranked grant covering
both A and B when an operation touches both repositories: the higher grant does
not authorize that complete request. Previews retain such conditions explicitly,
rather than subtracting A globally from the lower grant's displayed scope.

When nothing qualifies, the view shows `No access currently`; saving is still
allowed. The summary describes current policy authority, not upstream permission
or credential validity at the moment of a future operation. Per-user credential
onboarding follows authored active grants even when their resources currently
provide no access.

## Runtime consistency and search

Resources, groups, and grants are published together in an immutable policy
snapshot. Requests that wait for admission or scope resolution use the
current snapshot at the final grant decision. An already authorized operation
can finish under that decision. Independent credential and resource checks
still apply. Effective-access previews use the same policy semantics and
refresh after mutations.

Private endpoint bindings receive a final dispatch check against resource ID,
alias/type, resource/material versions, enabled state, and context. A changed
binding fails the prepared invocation instead of adopting a replacement URL.
Encryption-key rewrap preserves these logical versions. Already dispatched
requests cannot be recalled.

Jira and Confluence searches constrain upstream queries before pagination and
counts. Exclusions remain part of those constraints, and returned objects are
checked against the same boundary. Missing or ambiguous project/space
containment fails closed. An all-except boundary is not treated as unrestricted
all for lookup or audit purposes. Search audit records include
`searchAuthorization` with the complete normalized clause authority, including
credential failures after authorization and before provider dispatch.

A native search or listing requires a grant that names that action. Broker orders
the nonempty grants for the caller, action and execution context by subject rank
(direct user before group), then by descending priority (default 0). Grants
tied on both form a band. The highest band must select one usable credential
mode. Broker combines that band with each successive band in which every grant
uses that mode. The first band containing a different mode ends selection,
even if that credential is unavailable. The search never switches credentials.

For example, a direct `per_user` grant on a subtree and a group `per_user`
grant on all spaces together allow all spaces. A `service` band ranked below
both contributes nothing. A `service` band ranked *between* them stops
selection at the subtree.

Each contributing grant keeps its own inclusions and exclusions, so another
grant may restore an excluded region. Disabled or context-ineligible positive
entries contribute no authority, while exclusions remain effective. The token
restriction intersects the combined coverage. An empty intersection denies
the search. Caller filters only narrow the results. Namespace selectors match
descendants only. Effective-access previews, caller discovery and token pickers
use these same selection rules.

Jira issue search and Confluence page/blog search constrain the upstream query
with their admitted project, space or content predicates. Jira
`project.list` and Confluence `space.list` instead filter live canonical keys inside
the trusted provider through those clauses. CloudBees CI `job.list` similarly
filters canonical job paths and intersects each container namespace with those
clauses before descent. Native providers declare either
`UpstreamConstrained` enforcement or `ResultFiltered` enforcement. The latter may
retrieve unauthorized candidates inside the trusted provider, but must discard
their metadata before results, presentation, audit, object IDs, or traces.
CloudBees continuation payloads may retain necessary ancestor path components,
including denied ancestors, only inside a fixed-length encrypted traversal stack.
Other denied candidate metadata never enters continuations. Imported actions cannot enable either native search mode. Commands keep
per-grant credential modes and their distinct exact-only protocol boundaries.

## Configuration contract

TOML uses `policy.resources`, `policy.resource_groups`, and grant `resources`
references. Managed authority stores the entire graph and rejects inline
catalog/grant definitions. See [configuration.md](configuration.md#policy).

Grant and token boundaries use typed resource references. Services use registered
provider or gateway contracts. Managed stores must use a supported schema;
unsupported databases are rejected without modification. See
[database schema requirements](database.md#schema-model) for initialization and
upgrade procedures.

## Development OAuth collections

The development service `oauth_stub`, configured by `[providers.oauth_stub]`,
uses scope `collection` and resource type `oauth_collection`, with `exact` or
`all` selectors. A build that does not select the `oauth_stub` backend has no
`oauth_collection` type. Exact values contain 1–64
lowercase ASCII letters, digits, `_`, or `-`. The account owner remains credential
identity, not a policy resource. See [oauth.md](oauth.md#typed-reads-and-policy).

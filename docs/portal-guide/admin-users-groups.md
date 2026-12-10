# Administrator: users, groups, and workloads

Create an account, give it a sign-in method, and place it in a group before
configuring its service access. This walkthrough uses the demo's **Jira Users**
group (`jira-users`), which already contains Alice. Morgan and Project Readers
are synthetic examples. Screenshots of creation forms show unsaved drafts.

Start from [Sign in and choose a workflow](index.md). These steps require an
administrator and managed identity. Auditors can inspect account metadata but
cannot create accounts or change membership. Service policy managers manage
grants for assigned services; account and group administration still requires
an administrator. See [account roles](../roles.md).

## Onboard a human user

With Microsoft directory integration enabled, search for the person in **Create
user** or in an existing account’s **Sign-in methods**, then select their
Microsoft identity. Broker verifies the selection and uses the directory name,
email and enabled status. When linking a group, preview its Microsoft members
and confirm the mapping. See [Microsoft onboarding](../administrator-guide.md#microsoft-onboarding).

The email-enrollment walkthrough below applies with directory integration off.

1. Select **Admin > Principals > Users**, then **Create user**. Microsoft
   enrollment is selected by default; leave **Create a local account instead**
   unchecked.
2. Enter **Microsoft email**, such as `morgan@example.test`, and optionally a
   **Display name**, such as `Morgan Demo User`. The Broker generates the
   principal ID. In **Groups**, select **Jira Users** if the account should
   receive that group's invocation grants. Create the group first if needed.
3. Keep **Role** set to **User** for an ordinary user and select
   **Self-service enabled** so they can manage their own credentials, tokens,
   connections, and activity. A role and the self-service setting do not grant
   upstream service access; [grants](admin-grants.md) provide that access. Choose
   **Read-only** under **Agent token issuance** and check **default** and
   **internal** in its execution-context checklist for this demo. At least one
   context is required.
   The default, **Inherit from groups**, permits no issuance until an active
   group contributes permission for a context. An explicit user setting
   replaces every group contribution.
4. Select **Create user**. The portal opens the new account using its generated
   principal ID. Its **Overview > Sign-in methods** shows **Awaiting first
   Microsoft sign-in**, **Pending match email**, **Tenant**, **Enrollment ID**
   and **Revision**.

![Microsoft user creation draft](../images/portal/guide/admin-create-microsoft-user-light.png)

*Unsubmitted Morgan Demo User draft with Jira Users membership and Read-only
token issuance in default and internal contexts. Microsoft enrollment availability
is simulated in the browser; this capture performs no Microsoft sign-in or
account creation.*

The portal initially uses Microsoft email for both profile email and pending
enrollment; subsequent edits are independent. Creating the account is the
approval. Its first matching validated Microsoft sign-in binds that same account
with prepared access intact, without another approval step or an Object ID lookup.
No password, upstream credential or Broker token is distributed by this flow.

For a local account, select **Create a local account instead**. Enter its
**Username**, which becomes its principal ID, and optionally a display name and
profile email. Acknowledge the separate local-password sign-in, then select
**Create user**. Deliver the displayed temporary password securely and have the
user change it at first sign-in. Local creation does not prepare Microsoft
enrollment. Local sign-in creates an independent Broker password and does not
evaluate Microsoft MFA or Conditional Access.

![Local user creation draft](../images/portal/guide/admin-create-local-user-light.png)

*The same unsubmitted draft after explicitly choosing local creation. Username
and local-password acknowledgement replace Microsoft enrollment; no password is
created or shown in this capture.*

If Microsoft enrollment is unavailable, the form explains the limitation and
keeps Microsoft creation disabled. Select **Create a local account instead** only
when a local account is intended. A paused, configured provider can still permit
preparation; the provider must be enabled for the user's actual sign-in.

For an existing user without a Microsoft method, select **Prepare Microsoft
sign-in** and enter **Microsoft match email**. Use **Edit Microsoft enrollment**
or **Cancel Microsoft enrollment** for a pending account. Refresh after a stale
conflict; an earlier edit cannot recreate consumed enrollment. Disabling the
account retains its email reservation and blocks binding. Cancellation releases
the reservation while keeping account setup, and does not ban ordinary JIT.
Preparation remains available with a paused configured provider; actual sign-in
requires it enabled. Cancel pending enrollment before linking by Object ID.

Profile email alone does not authorize a Microsoft match. Matching uses the
validated token's `email`, which may differ from the sign-in name, with no UPN
or preferred-username fallback. Microsoft sign-in also refreshes the display
name and updates the profile email when Microsoft supplies one.
Follow [Microsoft onboarding](../administrator-guide.md#microsoft-onboarding)
for matching, recovery, group assignment and evidence rules. When the operator
has enabled Microsoft membership renewal, the **Microsoft** row under
**Sign-in methods** also shows one renewal status once the user has signed in with Microsoft, such
as **Groups renew automatically**, **Renewal blocked** with its reason, or
**Sign-in required to renew groups**; the
[Microsoft onboarding](../administrator-guide.md#microsoft-onboarding) table
explains each one.

**Expected outcome:** the new user opens on its account page. Confirm the
principal ID, role, self-service setting, token issuance mode and context list,
current saved effective context summaries, sign-in method, and **Groups** tab.
The account is ready for a [resource and grant review](admin-grants.md), followed
by the [user's credential setup](user.md). Creating the account does not provision an
upstream Jira account or credential.

## Add an existing user to a group

1. In **Admin > Principals**, select **Groups**, open **Jira Users**, and open
   its **Members** tab. The demo initially shows Alice as a member.
2. Search **Principal to add** for `bob` and select **Bob Demo User**. Inspect
   the principal ID before proceeding; display names alone are not stable
   identifiers.

![Jira group member picker with Bob Demo User as an available account](../images/portal/guide-annotated/admin-group-member-picker-light.png)

3. Select **Add member** to save the membership. Check that Bob now appears in
   the **Members** table and that the member count increases.

![Bob selected for Jira Users membership, before Add member is submitted](../images/portal/guide-annotated/admin-group-add-member-light.png)

*This screenshot stops before submission: Alice is still the sole member.*

**Expected outcome:** Bob receives invocation access from eligible grants
referencing `group:jira-users`. He still needs the required upstream credentials
and permissions. A group does not confer an administrative role or service
policy-management assignment. Review the user's **Access** tab and the
[grant boundary](admin-grants.md) after changing membership.

## Create another group

1. Select **Admin > Principals > Groups > Create group**.
2. Enter a stable **Group ID**, a **Display name**, and a useful **Description**.
   For example, use `project-readers`, **Project Readers**, and a description
   explaining which project and operations members need. Set **Agent token
   issuance** to **Read-only**, then check **external** for this demo to let
   inheriting members issue read-only tokens there. Its default is Disabled;
   enabling a mode never selects contexts automatically.
   Select **Automatically add new Microsoft users** only if accounts created
   after the enrollment migration should receive persistent local membership
   at their first Microsoft sign-in, including prepared accounts.
3. Select **Create group**, then use **Members** to add existing accounts.
   Create a grant for that group before expecting it to provide service access.

![Unsaved Project Readers group form](../images/portal/guide-annotated/admin-create-group-light.png)

*This draft contributes Read-only issuance in `external`; the other configured
contexts are unchecked.*

**Expected outcome:** the group opens on its own page and appears in the group
list. A new group starts without members or invocation grants unless you add
them. Principal groups are distinct from **Catalog > Resource groups**:
principal groups collect accounts; resource groups collect selectable scopes.

## Review token issuance permission

On a user's **Overview > Account access**, choose **Inherit from groups**,
**Disabled**, **Read-only**, or **Write-capable**. Read-only and Write-capable
require explicit choices from the configured context checklist; Inherit and
Disabled clear it. A managed group's **Overview > Token issuance** offers the
three group modes. An explicit user setting replaces group permission. Otherwise,
the most permissive active effective group wins separately for each context.
A Disabled group does not veto another group. Disabled groups retain their
settings without contributing them; TOML identity groups contribute nothing.

Review the **current saved** effective context summaries and group provenance.
They are read-only results, not an editor or a preview of an unsaved switch to
Inherit. Save and refresh to see that inherited result. Newly configured contexts
remain unchecked; removed selected contexts stay visible as **No longer
configured** until you deselect them. A valid enabled policy always has at least
one context.

If an edited field changed since you opened the form, choose **Discard draft**
or **Keep my draft** before saving. Both preserve your opportunity to review;
neither submits automatically. Unedited fields adopt the latest saved values.
A failed save retains your edits. API and CLI writes replace the submitted
complete object without a version precondition; the portal's final refresh can
detect observed conflicts but cannot prevent a later concurrent write.

Read-only permission allows **Follow current grants**, including future reads
while blocking writes. A token covering a mix of Read-only and Write-capable
contexts must be read-only; a token selecting only Write-capable contexts may
allow writes. Changing permission leaves all existing tokens unchanged.
Administrators can issue either token type for the target's granted contexts from
its Tokens tab under separate administrative authority; service accounts always
use that path.

## Set a person's username

Services behind the gateway know a person by the **username** stored on their
account, and an access key works only while it is usable. The **Username**
section of a person's **Overview** appears whether or not an access key type is
configured. Its badge reads **Working**, **Awaiting confirmation**,
**Reserved**, **Conflict** or **None**, as the Broker reports it.

1. Open **Admin > Principals > the person > Overview** and find **Username**.
2. **From email**, the default, shows the username the Broker gives for the
   saved email, and why it gives none when it does not. The page never works
   out a name for an email that has not been saved.
3. To choose a name instead, select **Set by hand**, type it, and choose
   **Save username**. Leave the field empty to take the name away.
4. Read the confirmation: the change may change the username, and if it does,
   the person's access keys stop working and their usage starts under the new
   username. Choose **Save username** to continue.

![Username section of a person following their email](../images/portal/guide/admin-username-light.png)

*Browser-only fixture. **History** shows when and how the name was set, its
confirmation and the person's live access keys.*

Saving an email for a person whose username follows it, while they hold a
username or access keys, asks first in the same way, naming the current
username and the number of access keys that would stop.

![Confirmation before saving a changed email](../images/portal/guide/admin-username-email-change-light.png)

*Unsubmitted email change from a browser-only fixture.*

Expected result: after either change, the section you saved in (**Username**
for the name, **Profile** for the email) reports what the Broker did: the old
and new username, or that it stayed, and how many access keys ended. A name on the operator's list of existing usernames shows **Awaiting
confirmation** until you choose **Confirm**, after checking that the account is
that person; equal spelling is not proof. **Conflict** names the account that
already holds the name the email gives; it keeps the name, and this account has
none until you set one by hand. A service account's username is its principal
ID.

## Choose who may hold access key types

Access key types are defined in the Broker's configuration and listed,
read-only, under **Admin > Catalog > Access key types**. Who may hold each type
is set on groups and accounts. A new type is on for nobody until an
administrator allows it.

1. On a group's **Overview > Token issuance**, check each type under **Access
   key types this group allows** and choose **Save token issuance**. A group
   allows a type or says nothing about it; it cannot deny one. Local membership always counts. With Microsoft directory integration
   enabled, membership through a Microsoft mapping also counts.

![Group access key types with two types allowed](../images/portal/guide/admin-group-access-key-types-light.png)

*Browser-only fixture of the `ml-team` group.*

2. On a person's **Overview > Account access**, choose **Inherit from groups**,
   **Allow** or **Deny** for each type in **Access key types**, then choose
   **Save access** and confirm. A service account has its own **Access key
   types** section with its own **Save access**.

![Access key types setting with two types allowed on the account, one inherited from its groups and one unsaved Deny](../images/portal/guide/admin-access-key-types-light.png)

*Browser-only fixture with an unsaved Deny. **Result** shows the saved
setting's outcome from the Broker and its source; an edited row applies after
saving.*

Expected result: **Result** shows **Allowed** from a named group or set on the
account, **Denied** set on the account, or **Not allowed** when none of the
account's groups allows the type. Removing permission stops the account's
existing keys giving that access; they keep working for their other access.

A type removed from the configuration while an unsaved edit still names it
stays in the form, marked **No longer configured**; after a reload made
elsewhere, it appears when a save is refused. The section cannot be saved
until you remove it: choose **Remove** on an account's row, or untick it on a
group.

## Automatically add new Microsoft users

Open a group's **Overview** and enable **Automatically add new Microsoft users**.
Repeat on each group users should join at their first Microsoft sign-in. The
setting is also available in **Create group** and is off by default. It takes
effect immediately without a Broker configuration reload.

This setting does not admit users. Prepared and Object-ID-linked accounts use
their explicit approval; unmatched JIT still requires an active Entra group
mapping. At the first successful Microsoft sign-in of an account created after
migration `036_microsoft_enrollments`, Broker adds missing local memberships in
selected active groups, including for prepared or Object-ID-linked users. Even
an established local account qualifies at its first Microsoft sign-in. Existing
memberships retain their attribution. Accounts present at migration receive no
backfill. The one-time assignment is processed even with no selected groups;
later sign-ins, unlink/relink and replacement enrollment never repeat it or
restore removed memberships. Local sign-in and membership renewal do not trigger it.

Local membership persists after Microsoft group evidence expires or is removed.
The **Microsoft** tab calls out this consequence when enrollment is enabled:
users automatically added to a mapped group retain the local contribution when
the Microsoft contribution ends. Such a membership can show both sources.

A disabled group retains the setting and shows enrollment as paused. Re-enabling
the group resumes assignment for future first Microsoft sign-ins, without adding
accounts that already signed in while it was disabled. Turning the setting off
leaves existing local memberships intact. Use **Members** to review or remove
them. See
[Microsoft onboarding](../administrator-guide.md#microsoft-onboarding) for CLI
commands and account-linking details.

## Onboard a workload account

1. Select **Admin > Principals > Service accounts > Create service account**.
2. Enter a stable **Principal ID**, such as `project-reporter`, a **Display
   name**, and the appropriate **Groups**. The illustration selects Jira Users.
3. Select **Create service account**, review its group grants, and issue its
   invocation token from the account's **Tokens** tab as an administrator.

![Unsaved Project Reporting Workload service account with Jira Users selected](../images/portal/guide-annotated/admin-create-service-account-light.png)

**Expected outcome:** the workload has its own principal for grants and audit.
Service accounts are noninteractive: they cannot use passwords, Microsoft
sign-in, browser sessions, setup tokens, or administrator tokens. They have the
User role and self-service disabled. Plan the credential mode in
[resource and grant setup](admin-grants.md) before issuing an invocation token.

## Configure managed identity

In the human's identity controls, **Identity access** pauses both trusted username
and fingerprint invocation, and makes credential resolution inactive at a
resolving service’s next check. It leaves independently issued Broker tokens and
browser sign-in available.

Below it, the **Access paths** table has one row for the built-in identity token,
always first and never deletable, with its configured state, then one row for each
username binding with its exact namespace, name and namespace availability. Each
row has **Read-only** and an **Enabled** toggle, labelled **Broker tools** for
the identity token. Turning Broker tools off stops Broker fingerprint access
and keeps the secret; it does not stop access through resolving services. A read-only row can list and
call only actions classified as reads, within the person's grants. A toggle
change is checked against the row's current version or revision; a conflict
requires refreshing the record before retrying. To create a binding, use the
**Add username binding** form below the table: pick a configured namespace,
enter the exact username, select **Read-only** for a read-only binding, and
choose **Add binding**. Disabling keeps the name reserved; delete/create to
rename or reassign. Auditors see the same table without controls or the form.

The table also has one row for each
[application the person approved](admin-maintenance.md#review-application-access),
after the username bindings.

**Identity token** retains reveal/copy, set, generate and remove controls. Removing
inventory stops fingerprint and resolving-service access but leaves username
bindings, shared pause and the token’s Broker tools and Read-only settings unchanged. Clients must initialize
a fresh MCP session after an identity transition, including any toggle change.
See [managed identity](../managed-identity.md) for lifecycle and CLI commands.
Resolving services ignore the token’s Broker tools and Read-only settings.
Services that authorize independently of Broker resolution have their own controls.

## If the result differs

| Symptom | Check |
| --- | --- |
| Create or membership controls are unavailable | Confirm an administrator session and managed identity authority. TOML-owned identity is changed in configuration and reloaded by the operator. |
| Local sign-in cannot be enabled | Select the independent-sign-in acknowledgement and check the broker's configured login methods. |
| A user cannot sign in | Check account status, its actual sign-in method or pending enrollment, and whether its temporary password must be changed. Profile email alone is not Microsoft enrollment; a pending match uses the token's email. |
| A group does not appear in the picker | Confirm that it exists and is active. Create it before assigning it to a new account. |
| Bob does not appear as an available member | He may already be a local member. Inspect the current Members table before adding another principal. |
| Membership is saved but service access is absent | Review the group's active grants, selected actions, resources, and execution contexts. Then check token restrictions and credential setup. |
| Access through a Microsoft group stopped | Open the user's **Overview** and check the Microsoft renewal status under **Sign-in methods**, and the group's expiry on the **Groups** tab. **Sign-in required** or no status means the user signs in with Microsoft again; **Renewal blocked** needs the reason fixed. |
| My access is absent | Check **Self-service enabled** on the human account. It is always disabled for service accounts. |
| A managed agent connection lacks write actions | Check **Read-only** on the identity token or username binding it uses. A read-only path lists only actions classified as reads; imported actions count as writes until reviewed as reads. |

Continue with [resources and grants](admin-grants.md). Use
[account and grant maintenance](admin-maintenance.md) for later access reviews,
membership removal, and offboarding. The [administrator reference](../administrator-guide.md)
includes CLI equivalents, grant-based OAuth setup and classless credential rights.

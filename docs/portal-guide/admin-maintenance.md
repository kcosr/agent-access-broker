# Administrator maintenance and offboarding

[Portal guide](index.md) · [Users and groups](admin-users-groups.md) ·
[Grants](admin-grants.md)

Use this walkthrough after accounts and grants have been created. An administrator
reviews account authority, delegated policy ownership, tokens, credentials, and
audit, then removes access when its purpose ends. The screenshots use synthetic
local demonstration accounts and policy.

## Review access regularly

1. Open **Admin > Principals** and review users, service accounts, and groups.
   Confirm who owns each workload and which accounts still need access.
2. Open a principal's **Overview** and inspect **Account access**: its **Role**
   and **Self-service enabled** setting, plus the token issuance mode, explicit
   context list and current saved effective permissions. Review sign-in methods
   separately.
3. Inspect **Access**, **Grants**, and **Groups**. Follow grant references to
   **Policies** to review actions, contexts, credential modes, and resources.
4. Review **Tokens**, including expiry, last use, paused/revoked status, and
   resource/action restrictions. Review **Credentials** and **Limits** where
   applicable, and the applications the person approved under
   [**Access paths**](#review-application-access).
5. Open **Admin > Audit** or the principal's **Activity** tab to investigate
   unexpected use or management changes.

![The administrator's principal inventory.](../images/portal/guide-annotated/admin-principals-light.png)

*Synthetic account inventory for reviewing users, roles, and account status.*

![An administrator inspecting a grant and its access boundary.](../images/portal/guide-annotated/admin-grant-light.png)

*Synthetic policy fixture. Review each subject, action, context, and resource
selection rather than relying on the grant's name.*

Expected result: every active account, privileged role, workload token, and grant
has an understood owner and purpose. Include direct service-manager assignments,
resource-group inclusions/exclusions, personal credential rights and expiry, and
nonexpiring tokens in the review. Dormant records for a removed service can
become effective again if that service ID is restored.

## Adjust role and personal self-service

1. Open the target user's **Overview**.
2. In **Account access**, choose the intended **Role** and independently set
   **Self-service enabled**.
3. Select **Save access**, read **Update account access?**, then choose
   **Update access**.

![Role and self-service settings on a principal's Overview page.](../images/portal/guide-annotated/admin-account-access-light.png)

*Synthetic account settings. Administrative role and personal self-service are
independent controls.*

Expected result: the account receives the selected administrative authority and
personal-management setting. Roles do not grant service invocation. A role change
revokes that account's administrative API tokens; leaving the service policy
manager role also removes its direct management assignments. A self-service-only
change does not revoke invocation tokens or stored credentials. To change new
personal token permission, use the independent issuance mode and context checklist
described in [users and groups](admin-users-groups.md#review-token-issuance-permission).
A policy-only edit leaves existing tokens unchanged.

If another administrator changes an edited field, the form retains your draft
and requires **Discard draft** or **Keep my draft** before saving. Unedited fields
follow the latest saved values. Confirm any role-change warning against that
latest value; changing only contexts must not submit an older role.

The portal prevents changing your own role here. The broker protects the last
active human administrator from demotion or disable. See [account roles](../roles.md)
for the full authority contract.

## Delegate service policy ownership

1. Change the intended human account's role to **Service policy manager** and
   save the change.
2. In its **Overview > Managed services**, select the configured services it
   should manage.
3. Choose **Save managed services**.
4. Have the manager sign in and confirm its **Policies** and **Audit** views are
   limited to the assigned services.

Expected result: the manager can read and change all grants for those services,
including grants for themselves. Assignments belong directly to the account;
groups do not confer policy-management authority. The assignment does not grant
invocation or credential access. Personal self-service remains controlled by the
separate account setting.

This assignment editor requires managed identity and managed policy authority.
Review the breadth of the delegation before saving it. Use the
[role reference](../roles.md#assign-service-policy-managers) for CLI equivalents.

## Manage tokens and credentials for an account

1. Open **Admin > Principals > the account > Tokens** to inspect its
   **Agent tokens** and, for eligible human accounts, **Management tokens**.
2. To create an agent token, choose **Issue token**. The creation page shows
   the account as the fixed owner and uses the same action columns, boundary
   summary, and access preview as [personal token creation](user.md#5-issue-a-token-with-the-smallest-useful-boundary).
   The form uses the owner's grants independently of personal issuance mode or
   context limits, with an optional Read-only restriction. Only administrators
   can issue for another account; disabled accounts cannot
   receive new tokens. After issuance, save the one-time secret before closing
   **Token created**.
3. Select an agent token to inspect its ceiling. Use **Pause token** for a
   temporary suspension, **Resume token** to restore a paused token, or **Revoke**
   to retire it. Changing its restrictions requires a replacement token.
4. Open **Credentials** to inspect the account's credential connections that use
   a stored token, and any stored credentials the configuration no longer
   selects (**Not used**), such as a token of a type its connection no longer
   accepts for this kind of account. Replace or delete a token when its purpose
   changes; provision a service account's tokens here. When a connection
   accepts several token types for the account, choose one in **Token type**
   before entering the fields it asks for; a replacement starts on the stored
   token's type, and choosing another replaces the token with one of that type.
   Choose **Unknown** when the expiration isn't known or **No expiration**
   if the provider issued an undated token. Choose **Expires on** to stop use
   at the provider's deadline or earlier. Any change requires all token fields
   and resets verification. The owner sees the cutoff and can replace the
   credential if authorized. Service accounts have no personal reminder banner.
   Delete unused rows by ID.
   A person's OAuth connections show their current status and connected account,
   one row per registration, with the services using it. Administrators can
   select **Disconnect** and confirm the person and affected services, just as
   in the personal Credentials view. Auditors can inspect but cannot disconnect.
   Only the person can connect or reconnect; disconnecting does not change their
   permissions to do so. An administrator can disconnect even when the person's
   self-service is disabled or its last grant has been removed. The drawer
   shows the remote revocation of connections the Broker ended:
   **Revoked at provider**, **Revocation pending**, **Revocation failed** or
   **Revocation unconfirmed**; the row's status also shows the last two, with
   the explanation as a tooltip. If OAuth state cannot be loaded, the tab
   reports it as unavailable.
   A registration whose revocation is pending, failed or unconfirmed stays
   listed after the person lost its grants, and **Needs attention** includes
   every one whose revocation failed or is unconfirmed.
5. Return to **Access** and confirm that current grants still match the intended
   service/action/resource boundary.

Expected result: administrative changes apply to the selected account. Your own
**My access > Credentials** and **Tokens** act on your personal account instead.
An administrator's own OAuth setup needs self-service, a credential connection
with OAuth, a matching `per_user` action grant and browser consent. The import discovery
workflow has a bounded administrator exception. Editing another account's stored
token does not grant it invocation access or complete its OAuth consent; a
person's connection that uses OAuth takes no administrator-stored token.

Deleting a broker credential copy does not revoke the upstream secret. Arrange
upstream revocation or rotation when needed. See
[personal OAuth setup](../administrator-guide.md#enable-personal-oauth-connections),
[classless static credential rights](../administrator-guide.md#grant-personal-credential-rights)
and the [end-user guide](../end-user-guide.md#rotate-pause-and-revoke).

## Manage an account's access keys

1. Open **Admin > Principals > the account > Keys**. The tab, beside
   **Tokens**, lists the account's access keys with what each gives access to,
   its status and who issued it. Filter by **Current**, **Expired**,
   **Revoked** or **All**.
2. To issue one, choose **Issue access key**. The page offers the types the
   account is allowed, including types people cannot issue themselves, and
   names the types it is not allowed with a link to its setting. Nothing is
   chosen for you. Choose the access and a **Name**. **Lifetime** offers only
   choices shared by every selected type, in the first selected type's order.
   A lifetime you chose manually is kept while every selected type still
   offers it. Otherwise, it preselects the shortest selected-type default
   that all selected types offer, or the shortest common option, treating
   **Never expires** as unlimited when choosing the default. That choice appears only when all selected types
   offer it. No common lifetime disables issuing with an explanation.
   Choose **Issue access key**. Copy the key from **Access key created** and pass
   it on yourself: it is shown once.
3. To retire a key, choose its trash icon or open it and choose **Revoke**,
   then confirm **Revoke access key**.

![Keys tab of a person with keys they issued and one an administrator issued](../images/portal/guide/admin-account-keys-light.png)

*Browser-only fixture with synthetic keys.*

![Issue access key for a service account with one type chosen](../images/portal/guide/admin-issue-access-key-light.png)

*Unsubmitted draft from a browser-only fixture. The key belongs to the
service account, which services know by its ID.*

While no key of the account can work, because the account is disabled, its
identity access is paused or missing, it has no usable username or it is in
too many groups, the tab says why and what to fix, and offers no **Issue access key**;
its keys are still listed and can be revoked. **Issue access key** is also
unavailable, with the reason, while the account is allowed no type, and while
the account or the configured types cannot be read; a form already started
keeps its draft until **Retry** succeeds. Fix the username, identity access or
the account's access key types on its **Overview**, or its groups on
**Groups**, first. A key issued for a
person appears in their own **My access > Keys** list, and they can revoke it.
Auditors can see the tab but cannot issue or revoke.

A key without expiry shows **Never** in its expiry field. The configured types,
with their ordered lifetime choices, default and whether people can
issue them themselves, are listed under **Admin > Catalog > Access key types**.
They change only through the configuration and a reload on **System**.

![Configured access key types in the catalog](../images/portal/guide/admin-catalog-access-key-types-light.png)

*Browser-only fixture of four configured types.*

## Review application access

A person approves an [application](../applications.md) in their own
browser. The administrator can review or limit what a person approved.

1. Open **Admin > Principals > the person > Overview** and find **Access
   paths** under **Identity access**. Each application the person approved is
   one row, named **Application**, after the identity token and the username
   bindings.
2. Read the row: the application's level set by the operator (**Level: read and
   write**, **read-only** or **none**), its count of live Broker tokens and
   application keys, and its status. **Connected** means the access has a
   sign-in that still counts, including a lapsed one with a live Broker token.
   **Not connected** can mean a first approval that the application has yet
   to complete, or an access held after disconnect for its settings.
   **Application unavailable** means the application is no longer registered:
   the row shows **Level: not available** and the application obtains nothing.
   **Unlisted applications** groups the person's unlisted sign-ins. Each
   includes the exact **Client ID (not verified)**. The row keeps its name
   while the operator has unlisted sign-in turned off.
3. Turn **Read-only** on to limit the application to actions classified as
   reads for this person. When the application's level is already read-only,
   the column shows **Read-only, Fixed by the application’s level** instead of
   a toggle: a person's setting only narrows the level.
4. Turn **Enabled** off to stop the application for this person. It cannot
   obtain tokens, and the person cannot connect it again until you turn it on.
   The shared row's **Enabled** and **Read-only** apply to all of the person's
   unlisted sign-ins.
5. To stop one installed sign-in, locate it using its client ID, recorded
   MCP address or creation and last-use times. Choose **Remove** next to it
   and confirm **Remove sign-in**. Its credentials end. Removing the last sign-in
   disconnects the application and preserves any settings you set on a
   restricted access.
6. Choose the application row's **Remove**, then **Remove access**, to
   delete the access and its settings. The person's next approval starts
   with a new access. A person's own removal under **Account > Applications**
   preserves the settings on a restricted access.

Expected result: every actual settings change ends the application's Broker
tokens and advances the row's version; connecting and disconnecting do not.
Disabling or removing access also ends its keys. Changing **Read-only** keeps
keys and applies the current ceiling to forwarded Broker requests. Identity-access
pause stops keys and forwarded-key access, but not application Broker tokens. If another administrator
changed the row first, the portal refreshes it and asks you to repeat the
change. Auditors see the same rows without controls. Application tokens are not
listed on the person's **Tokens** tab; the row counts unrevoked, unexpired
Broker tokens and application keys. Its
keys are kept out of the person's **Keys** tab. The CLI equivalents are in the
[administrator guide](../administrator-guide.md#review-application-access).

## Offboard a user or workload

1. Open the account's principal page and choose **Disable user** or
   **Disable service account**. Review
   **Disable user?** or **Disable service account?** and confirm the disable.
2. Open **Tokens** and revoke the affected agent and management tokens. A pause
   preserves the existing token secret and is suitable for temporary suspension.
   Revoke a token that may have been compromised.
3. Remove directory/JIT eligibility when it could admit the person again.
4. Revoke exposed upstream credentials at their service and remove obsolete
   broker credential copies and personal credential rights. Disabling ends the
   person's OAuth connections and, for GitLab, revokes their tokens there:
   open **Credentials** and check each OAuth row's status. Where it shows
   **Revocation failed** or **Revocation unconfirmed**, have the person or a
   GitLab administrator revoke the Broker application in GitLab.
5. Review direct grants and group memberships; remove obsolete access while
   preserving other subjects that share a grant.
6. Review **Admin > Audit** by principal, token, and request ID and preserve the
   required evidence and backups.

![The confirmation before disabling a user.](../images/portal/guide-annotated/admin-disable-user-light.png)

*Synthetic user-disable confirmation. Disabling keeps the account's durable
records for review.*

Expected result: a disabled principal cannot sign in or use its tokens. Disabling
self-service only removes personal management and does not stop invocation.
Disabling preserves grants, groups, credentials, and tokens; re-enabling can
restore unexpired tokens and retained access. Reconcile those records before
restoring an account.

![Global audit records used for administrator review.](../images/portal/guide-annotated/admin-audit-light.png)

*Synthetic audit fixture illustrating a maintenance review, not evidence of live
upstream calls. See the [auditor walkthrough](auditor.md) for filters, outcomes,
timelines, and request-ID correlation.*

For the full sequence, see
[access review and offboarding](../administrator-guide.md#access-review-and-offboarding).

## Check configuration status

1. Open **Admin > System** using the gear.
2. In **Runtime**, use **Node ID** to match the Broker to its audit records.
   **Generation** tracks configuration reloads. **Policy generation** tracks
   managed policy changes independently and matches **Generation** for
   file-owned policy. Check **Loaded**, **Config hash**, **Identity authority**
   and **Policy authority** to verify the active configuration.
3. On managed deployments, **PostgreSQL ownership** shows the lease and approved revisions.
   **PostgreSQL cache and connections** shows the last full read, ordinary
   data pool use and, for managed policy, [policy confirmation](../availability.md#policy-confirmation).
   **Refresh** samples these values again. An expired request cache uses
   live lookups. An expired policy check can prevent new requests.
4. When auditing is enabled, inspect **Audit delivery** separately on this
   host. Check **Destination** and use **Refresh** to check the backlog,
   writer health and loss counts.
   With PostgreSQL history, these counters still cover only this writer.
   A healthy writer can have earlier losses. Escalate privileged drops or uncertain writes to the
   operator using the [recovery guide](../operator-guide.md#writer-health-and-recovery).
5. After an operator prepares a validated configuration change, use
   **Reload config** and inspect **Last reload** for **Applied**, **Rejected**
   or **Failed**. If the request fails and you still have administrator access,
   the portal keeps the error in the dialog and requests fresh status. After a
   timeout, close the dialog and use **Refresh** to check **Generation** and
   **Last reload**. If status is unavailable or the outcome is uncertain,
   check the approved revision before retrying.
   When the new configuration narrows or removes a registered
   [application](../applications.md#registering-an-application), the reload
   notice names each application whose tokens it ended and why. If that step
   failed, the notice and **Last reload**'s **Message** say so: the
   configuration is active, and the next reload or restart ends the tokens.

Expected result: the runtime facts describe the active configuration. File-owned
identity or policy can be inspected in the portal but requires configuration edits
and reload for changes. Follow the operator's
[reload procedure](../operator-guide.md#config-reload-operations) for validation,
failure handling, and supported changes. Database migrations, keys, backups, and
deployment upgrades belong to the [operator guide](../operator-guide.md).

## When maintenance stalls

| Symptom | Next step |
| --- | --- |
| A change control is absent | Check the signed-in role and runtime authority. Auditors read metadata; managers write grants only for assigned services. |
| **Managed services** is unavailable | Confirm both identity and policy are managed; retry a failed assignment/catalog read before changing delegation. |
| An account still invokes after self-service is disabled | Disable the principal or revoke the invocation token; self-service does not authorize invocation. |
| A replacement credential does not restore access | Check active grants, token restrictions, execution context, and upstream permissions independently. |
| Reload is rejected or a page keeps failing | Preserve the reason/request IDs and use [operator common failures](../operator-guide.md#common-failures). |

Return to the [portal guide](index.md), review
[users and groups](admin-users-groups.md), or continue with the
[auditor walkthrough](auditor.md).

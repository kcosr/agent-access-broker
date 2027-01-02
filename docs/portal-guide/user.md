# User self-service walkthrough

Use the portal to check your access, connect an upstream account, and issue a
restricted token for an agent. This walkthrough follows Alice, a synthetic user
with Jira access to the `DEMO` project. Ask your administrator for the broker URL,
your sign-in method, and the services and execution contexts you should use.

The screenshots use synthetic accounts and credentials in the local managed
demo. The credential verification success and failure screenshots illustrate
browser-only simulated responses; they do not demonstrate a connection to a real
upstream service. The demo's Atlassian configuration uses an example host and
fake credentials. Run the CLI invocation below only against a configured deployment
with a real issue you are allowed to read.

For the complete credential, OAuth, and client setup reference, see the
[end-user guide](../end-user-guide.md). Return to the
[portal guide](index.md) for other roles and workflows.

## 1. Sign in and change a temporary password

1. Open the broker's `/ui` URL, for example `https://broker.example/ui`.
2. Enter your account ID in **Principal** and your password in **Password**, then
   choose **Sign in**. If your deployment offers Microsoft sign-in, use that
   method when instructed by your administrator.
3. Check that the signed-in account is yours. If a temporary password requires a
   change, the portal opens **Account** with **Change your password to continue**.
4. Enter the temporary password in **Current password**, enter your chosen
   password in **New password** and **Confirm new password**, and choose
   **Update password**.

![Portal sign-in with Principal and Password fields](../images/portal/guide-annotated/login-light.png)

*Local password sign-in. Microsoft sign-in appears only when configured.*

![Account page requiring a first password change](../images/portal/guide-annotated/user-first-password-light.png)

*A temporary-password account must finish the password change before using the
other portal pages.*

Expected result: the password-change requirement clears and your permitted
portal navigation becomes available. Later password changes are available on
**Account** for accounts with active local password sign-in. Microsoft-only users
change their password with Microsoft. **Account → Microsoft groups** shows
the renewal status and any deadline. If prompted after an upgrade, sign
in to the Broker with Microsoft before that deadline to establish automatic
renewal. **No scheduled expiry** means the next Microsoft sign-in updates
your groups. See the [end-user guide](../end-user-guide.md#sign-in-and-check-access).

If your administrator prepared Microsoft sign-in by email, your first matching
sign-in opens that account with its prepared access. The match uses the token's
email, which can differ from your sign-in name. With directory integration off, Microsoft sign-in refreshes your
display name and usable profile email. With it on, Broker reads your profile
when it first links or creates your account and updates it during directory
refreshes. Profile updates preserve your assigned username and keys. If an
administrator changes or releases your username, the portal shows the
released name and how many personal keys stopped
working. Revoke the affected keys and create replacements once you hold a usable username. If sign-in opens an
unexpected Microsoft-linked account, contact your administrator. If **My access**
is missing, your account may have self-service
disabled; **Account** and password settings remain available. Self-service is
independent of your administrative role and invocation grants.

## 2. Inspect your permissions before issuing a token

The most urgent reminder stays visible in **My access** while it applies.
Open the suggested action or choose **Review** to see the full list under
**Account > Access reminders**. Reviewing the list leaves active reminders
in place. See [when reminders appear](../end-user-guide.md#check-your-access-reminders).

1. Open **My access > Access**.
2. Find the service your agent needs. Review the available actions, resources,
   execution contexts, and credential requirements.
3. Select an action to inspect its complete resource alternatives and exclusions.
   For this walkthrough, the intended action is Jira `issue.view` within `DEMO`
   and the intended execution context is `default`.

![Alice's services and effective access](../images/portal/guide-annotated/user-access-light.png)

*The access page summarizes current grants. Filtering this page changes the
display, not your permissions.*

Expected result: you can identify an effective grant covering the operation your
agent will perform. Roles, saved credentials, and issued tokens do not create
invocation grants. An empty access page needs administrator attention before you
can issue a useful agent token.

Confirm the context with your administrator. Selecting `default` on a token
narrows where it may be used; it cannot assert a trusted ingress context on an
outgoing request. Changes to grants and resource groups can affect subsequent
requests, including requests made with an existing token.

## 3. Save or replace your upstream credential

A Broker invocation token identifies your agent to the broker. An upstream
credential identifies the broker to Jira or another service. The broker retains
the upstream credential; give your agent only its Broker invocation token.

1. Open **My access > Credentials** and select the credential connection. Each
   row is one connection and lists the services you are granted that use it; a
   shared connection, such as Atlassian for Jira and Confluence or GitLab for
   GitLab REST and Git, needs one token.
2. Check its token type and the services in **Used by**. A token type shows
   the label its services give it, or else its profile, such as
   `atlassian-api-token`. Use the fields requested by the connection; for
   example, the `atlassian-api-token` profile asks for an Atlassian username,
   which is your Atlassian account email, and an API token.
3. When the connection accepts several token types, choose the type of the
   token you have in **Token type** first; nothing is chosen for a first save,
   and **Save credential** stays unavailable until you choose. The fields follow
   the type: a username-and-token type asks for both, a bearer type for the token
   only. With one accepted type there is nothing to choose.
4. Enter your upstream values. Leave **Unknown** selected if the expiration
   is unknown, choose **No expiration** for an undated token, or use **Expires on**
   to set a Broker cutoff. Match the provider's deadline or stop earlier.
   Confirm the local date, time and zone. A dated credential gets a reminder
   seven days before the cutoff.
5. Choose **Save credential** or **Replace credential**. To change an existing
   date or declaration you must enter the token again. Changing the token type
   also replaces the saved token.
6. Check the status and verify the new entry as described below. A past
   verification cannot keep a credential usable after the cutoff.

![Credentials list with the shared Atlassian and GitLab connections](../images/portal/guide-annotated/user-credentials-light.png)

*Each row is one credential connection. Atlassian serves Jira and Confluence,
and GitLab serves GitLab REST and GitLab Git, each with one stored token. A saved
credential stays Not verified until you verify it. Credential connections come
from the broker's configuration and your permitted personal credential access.*

![Atlassian connection drawer with a masked replacement API token](../images/portal/guide-annotated/user-credential-input-light.png)

*Replacing the Atlassian connection's token. The `atlassian-api-token` profile
asks for an Atlassian username (your account email) and API token, and one saved
token serves Jira and Confluence. The values are synthetic, and the draft is not
saved. Stored plaintext is never loaded into the replacement form.*

Expected result: the broker saves its encrypted copy and the form clears the
entered fields. Saving does not create service access or prove that the upstream
credential works. Service-mode actions may use a shared credential managed by the
administrator instead of your personal credential.

For supported OAuth services, use the offered connection flow and upstream
consent rather than pasting an OAuth access token into these fields. Each OAuth
registration is one row of the same list, with **Connect account**,
**Reconnect** and **Disconnect**. Open the row for the permissions connecting
allows and the connected account; when **Connect** or **Reconnect** is
unavailable, the drawer and the button's tooltip say why. OAuth setup requires
self-service, a credential connection with OAuth and a matching active
`per_user` action grant on a service that uses it, for you or one of your
current groups. An existing connection remains visible and disconnectable after
grant removal; reconnect requires a matching grant. Disconnecting a GitLab
connection also revokes its tokens in GitLab, as reconnecting or replacing the
account does for the previous connection. The disconnect notice and the row's
drawer show **Revoked at provider**, **Revocation pending** while the Broker
retries, or **Revocation failed** or **Revocation unconfirmed**, which ask you
to revoke the Broker application in GitLab, signed in to the account the ended
connection used, under **Preferences**, **Applications**, **Authorized
applications**. The row's status also shows **Revocation failed** or
**Revocation unconfirmed** beside the current connection's own status, with
that explanation as its tooltip. These states concern connections the Broker
ended, never the current connection; revoking in GitLab also ends a current
connection of the same account. **Unconfirmed** means a token renewal's answer
was lost, so GitLab may hold a token the Broker never received. A row stays
listed while its revocation is pending, failed or unconfirmed, even after you
lost the grant and disconnected, and **Needs attention** includes every row
whose revocation failed or is unconfirmed. The **Credentials** badge and
**Needs attention** filter also include upcoming cutoffs, expired credentials
and issues with setup or verification. A connection counts once even if it
has multiple issues. Rows marked **Not used** are stored credentials no service
reads any more, such as a token of a type its connection no longer accepts; delete them when you no longer
need them. A token kept for its type is used again, without re-entry, if its connection accepts the type again.
See the [end-user guide](../end-user-guide.md#store-a-credential-or-connect-oauth)
if **Connect** or **Reconnect** is unavailable.

## 4. Verify the saved credential

1. In the credential drawer, choose **Verify**. The broker verifies through one
   of the connection's services.
2. To verify through a Git gateway service, enter a permitted
   `namespace/repository` in **Repository** under **Verify through Git**, then
   choose that section's **Verify**.
3. Read **Status**, **Last checked**, **Last verified**, and any **Last error**.
   The last successful verification time and the latest attempt time are separate.

![Simulated successful verification of the Atlassian connection](../images/portal/guide-annotated/user-credential-test-success-light.png)

*A simulated verification success, using a browser-only fixture: no request
reached the Broker or Atlassian. Status shows Upstream verified, with the check
and verification times.*

![Simulated failed verification with the upstream_unauthorized error](../images/portal/guide-annotated/user-credential-test-failure-light.png)

*A simulated verification failure, using a browser-only fixture. Status shows
Verification failed, Last error shows `upstream_unauthorized`, and the notice
explains how to recover.*

![GitLab connection drawer with a repository entered under Verify through Git](../images/portal/guide-annotated/user-credential-test-repository-light.png)

*The shared GitLab connection serves GitLab REST and GitLab Git. Verifying
through the Git gateway needs a repository the token should reach. The draft
`demo/app` is not submitted.*

Expected result: the status reflects the latest supported verification outcome.
An upstream verification establishes the tested credential's access at that time;
it does not guarantee every later action or resource. A local verification does
not establish live upstream access.

If verification fails, inspect the error, check that the credential matches the
configured profile and account, and confirm its upstream permissions. For a
repository check, also confirm the repository path. Replace an expired or invalid
credential and verify again. If the error concerns broker encryption keys or
connectivity, ask the operator to investigate rather than replacing an agent token.

## 5. Issue a token with the smallest useful boundary

Your administrator must permit personal token issuance separately from enabling
self-service and granting invocation access. If issuance is Disabled, existing
tokens remain available for inspection, preview, pause, resume and revocation.

This example token allows only Jira `issue.view` for the selected `DEMO` project
in `default`. It does not authorize Jira search or writes.

1. Open **My access > Tokens** and choose **Issue token**. The creation page
   keeps the details, access choices, a summary, and an effective-access
   preview together.
2. In **Details**, give it a descriptive **Name**, such as `demo-jira-reader`.
   Choose a finite **Lifetime** offered by your broker. The page first refreshes
   your session and token options, then selects all contexts both granted and
   permitted for personal issuance. Select the required **Execution contexts**;
   a single eligible context appears as fixed text.
3. Keep the token **Read-only**. If any selected context requires Read-only, the
   form shows plain **Read-only** text and an explanation. If all selected
   contexts permit writes, leave the **Read-only** checkbox checked. One choice
   applies to the entire token. In **Access**, choose **Restrict to selected**.

![Token creation page with details, execution contexts, and access mode](../images/portal/guide-annotated/user-token-details-light.png)

*Synthetic, unsubmitted token draft. Restrict to selected adds a ceiling to your
current grants. The operator configures the available lifetime choices.*

Later refreshes preserve the draft. A selected context that is no longer granted
or permitted must be explicitly removed; new choices are never selected for you.
If a selected context now requires Read-only while the draft allows writes, use
**Apply read-only restriction** and correct any selected writes. Missing or failed
permission refreshes block submission without discarding the draft.

4. Select Jira, then select only `issue.view` in its **Read-only** column.
   The same action selector is used in the grant builder. **All** and **None**
   affect only search-matching actions in their column, preserving other
   selections. Actions without reviewed read-only metadata appear under
   **Write-capable** and cannot be newly selected while the draft is read-only.
   Previously selected writes remain visible for correction.
5. Choose **Selected resources and groups** and select the catalog resource
   representing the `DEMO` Jira project. Avoid choosing a broader group when the
   agent needs just this project.

![Token creation page with Jira read-only and write-capable action columns](../images/portal/guide-annotated/user-token-access-light.png)

*Synthetic, unsubmitted token draft. Select only the service and action needed
by this agent task. Unavailable selected actions remain visible for removal.*

For services with **Supplemental permissions**, select each needed
permission and its required actions. For Confluence, a read-only token
can include **Resolve mentions** and a read such as `page.view`. For Git,
**Create tags** needs push on the same repository and a write-capable
token. Issue a new token to add a permission to an explicit selection.

![Token resource restriction selecting the exact DEMO Jira project](../images/portal/guide-annotated/user-token-resources-light.png)

*Synthetic, unsubmitted resource choice. Select the Jira project entry. Each
service lists only the resource types its actions use; resource groups may mix
types.*

6. Check **Summary** beside the form and **Effective access** below it.
   Confirm the name, lifetime, contexts, and each service's action and resource
   selection; select a service in the summary to return to its section. The
   preview waits until contexts, services, and actions are complete. An
   explicitly empty resource selection is valid and currently allows no
   resources.

![Token boundary and effective access beside the creation form](../images/portal/guide-annotated/user-token-boundary-light.png)

*Synthetic, unsubmitted token draft. The summary and preview update as you edit;
current grants remain necessary on every request.*

7. Choose **Issue token** in the persistent action bar. While anything is
   missing, the bar counts the issues and links to the first one. Keep the page
   open until issuance completes. Copy the token immediately into the agent's
   protected secret location, or retain it only long enough to use the CLI's
   secure token prompt below. The raw token is shown once and cannot be shown
   again after the dialog closes. It is deliberately omitted from this guide's
   screenshots.
8. Close **Token created** to inspect the selected token in the list.

Use **Cancel** to return without issuing, confirming **Discard changes** when
prompted. Unsaved drafts are lost on refresh. Closing or refreshing the page
during issuance can also lose the one-time token response.

![Personal token list with named tokens and their status](../images/portal/guide-annotated/user-tokens-light.png)

*Token metadata remains available after the one-time secret dialog closes.*

Expected result: an active `agent_invoke` token exists with the intended boundary
and expiry. Token issuance never expands your grants. **Follow current grants**
instead follows effective grants within the selected contexts, including later
grant changes. Use a read-only token to inherit later reads while still
blocking writes. An account-policy downgrade requires an explicit **Apply
read-only restriction** choice on a draft that allowed writes; Disabled blocks
submission without clearing the draft. Existing tokens keep their stored
restriction regardless of permission changes. Token lists badge only
**Write-capable** ceilings; read-only token details use quiet **Read-only** text.
For dedicated automation, the selected boundary makes the intended
access explicit. To change a token's restrictions later, issue a replacement.

## 6. Connect the CLI or an MCP client

Create a separate invocation configuration, replacing `https://broker.example`
with the broker base URL supplied by your administrator:

```toml
# ~/.config/agent-access/agent.toml
[service]
url = "https://broker.example"

[identity]
header = "Authorization"
scheme = "Bearer"
disabled = false
token_file = "~/.config/agent-access/agent.token"
```

Use the prompt to save the newly issued invocation token without putting its
value in a command-line argument:

```bash
agent-access --config ~/.config/agent-access/agent.toml config validate
agent-access --config ~/.config/agent-access/agent.toml auth token set
agent-access --config ~/.config/agent-access/agent.toml auth status
agent-access --config ~/.config/agent-access/agent.toml broker status
agent-access --config ~/.config/agent-access/agent.toml services list
```

Expected result: identity checks show your principal, and service discovery shows
the caller-filtered services available to this token. Keep a `user_manage` setup
token in a separate setup configuration; the invocation token cannot manage
credentials or issue more tokens.

With a real Jira integration and an accessible issue in the selected project,
test the single action this token permits:

```bash
agent-access --config ~/.config/agent-access/agent.toml jira issue view DEMO-42
```

Replace `DEMO-42` with an existing permitted issue. A successful read should return
the issue view. The local screenshot demo does not supply a live Jira issue.
Running a search requires a token and grant that also permit `search`; the example
token above permits only `issue.view`.

For a local stdio MCP client, configure it to launch:

```bash
agent-access --config ~/.config/agent-access/agent.toml mcp serve --service jira
```

Service-specific MCP presentation does not change the token's authorization.
See the [CLI reference](../cli.md) for configuration and commands, and the
[MCP guide](../mcp.md) for complete client configuration and remote HTTP MCP.

## 7. Review your activity

1. Open **My access > Activity**.
2. Filter by service, action, decision, time, or token to find the operation you
   are investigating. For a token that has been used, **View activity** in its
   details opens filtered activity.
3. Select a record to inspect its request timeline. For support, retain the
   reason code, service/action, time, and request identifiers.

![Personal activity showing requests and management events](../images/portal/guide-annotated/user-activity-light.png)

*Activity combines recorded invocations, sign-ins, credential changes, token
changes, and denied or failed requests for the signed-in user.*

Records can appear after a request finishes or be missing entirely. Use
**Refresh timeline** to check for delayed phases. A missing record leaves
the outcome unknown. Successful routine metadata reads leave no record.
Activity requires SQLite or PostgreSQL audit history. After a change of host,
shared history can show records from both hosts. Earlier SQLite records stay
on the previous host. If history is temporarily unavailable, try again later.
Give support the request ID and approximate time. Keep raw tokens, cookies,
upstream secrets and private payloads out of reports.

## 8. Replace, pause, or revoke a token

To rotate a token or change its restrictions:

1. Issue a replacement with the intended boundary.
2. Save the replacement in the agent's secret location or use **auth token set**
   to replace the local token file.
3. Verify an allowed read against your configured integration.
4. Open the old token, choose **Revoke**, and confirm **Revoke token**.

![Revoke token confirmation naming the affected token](../images/portal/guide-annotated/user-token-revoke-light.png)

*Revoke permanently disables the old token. The confirmation identifies which
agent credential will lose access.*

Expected result: the old token is **Revoked** and cannot authenticate future
requests. Its metadata can remain visible. **Pause token** temporarily disables an
agent token while preserving its secret and boundary; **Resume token** restores it only
when the secret remains trusted. Revocation cannot be undone.

If a token may have been disclosed, revoke it promptly and issue a new one.
Deleting a stored upstream credential removes the broker's encrypted copy; it
does not revoke that credential with the upstream provider.

## 9. Approve or remove an application

An application asks for your approval the first time it needs the Broker.
It opens the Broker in your browser. You start from the application and
can approve independently of self-service and token issuance permission.
An operator can list the application or allow unlisted applications.

1. Sign in if asked. The portal returns to the request.
2. Check **Access level** and **Signed in as**. Choose **Use a different
   account** if the account is not yours. A listed application shows its
   name and, for an installed application, **Browser returns** and any
   **Client address**. If the heading is **Connect a program that is not
   listed?**, review its local return and **Client ID (not verified)**.
   The program supplied that ID and the Broker cannot verify it. Approve
   only a sign-in you started in a program you trust. If the page lists
   **Access key types**, the application can use those types when your
   account is eligible, and an administrator can change them.
3. Choose **Approve**, or **Cancel** to decline. Either returns you to the
   application.
4. To review or end access later, open **Account settings > Applications**.
   An installed application's sign-ins show their creation and last-use times,
   live token counts, addresses and renewal deadlines when known, and a **Lapsed** badge when
   renewal is no longer possible. **Unlisted applications** groups unlisted
   sign-ins and shows the exact **Client ID (not verified)** for each one.
   Choose **Remove** beside one sign-in and confirm **Remove sign-in** to
   end just its credentials. Choose **Remove** on the application row and
   confirm **Remove application** to disconnect the whole application.

Expected result: after **Approve**, the application continues without asking
you for a token. Once it has finished connecting, normally within moments,
**Account > Applications** lists it as **Connected** with its access level,
last use and count of live Broker tokens and application keys; until then the
list is unchanged, and an application you had already connected keeps working.
Removing the last sign-in also disconnects the application. It must ask for
approval again, and administrator restrictions still apply. Read-only access
stays read-only, and a disabled access cannot be approved until an
administrator enables it. For the MCP setup and browser copy-back steps, see
[Sign in from an MCP client](../end-user-guide.md#sign-in-from-an-mcp-client).

## 10. Issue and revoke an access key

An access key is for a tool that reaches services through the gateway your
organization runs in front of them, such as hosted models or web search. The
Broker itself does not accept access keys. Services behind the gateway know
you by your **username**, which is set on your account.

**Keys** appears in **My access** when you can issue at least one kind of
access, or when you hold an access key. It does not depend on self-service.
An administrator decides which kinds of access you may choose.

1. Open **My access > Keys**. The list shows each key's name, what it gives
   access to, when it was created, when it expires (**Never** when it has no
   expiry), when it was last used and its status. **Next page**, **Previous
   page** and **First page** navigate the list. Sorting applies to the current
   page; administrator search, status filters and counts also apply to that page.

![Access keys list with full, partial, no-access and expired keys](../images/portal/guide/user-access-keys-light.png)

*Browser-only fixture with synthetic keys. A type the key can no longer use is
marked **no longer available**; **Partial access** and **No access left** come
from the Broker.*

2. Choose **Issue access key**. Under **This key gives access to**, check each
   kind of access the key needs. Nothing is chosen for you, also when only one
   kind is offered. Each choice shows its description, when the operator gives
   one, and its configured lifetime choices.
3. Enter a **Name** that says where the key runs, such as `laptop-models`, and
   choose a **Lifetime**. Only options shared by every checked kind are offered,
   in the first checked kind's order. When you change the access selection,
   a lifetime you chose manually is kept if every checked kind still offers
   it. Otherwise, the page preselects the shortest default shared by all of
   them, or the shortest common option, treating **Never expires** as unlimited
   when choosing the default. That choice
   appears only when every kind offers it.
   If there is no common lifetime, the page explains why issuing is disabled.
4. Check **Username** and the **Summary**, then choose **Issue access key**.

![Issue access key page with two kinds of access chosen](../images/portal/guide/user-access-key-issue-light.png)

*Unsubmitted draft from a browser-only fixture with two kinds of access
selected. No key has been issued.*

5. **Access key created** shows the key once. Choose **Copy access key**, store
   the key where your tool reads it, then choose **Done**. The key cannot be
   shown again; if you lose it, revoke it and issue another.

Expected result: the new key is listed as active. To retire a key, choose its
trash icon, or open it and choose **Revoke**, then confirm **Revoke access
key**. The Broker marks it revoked immediately; the service using it stops
accepting it when it next checks with the Broker. Revocation cannot be undone.
Each account may hold 100 unrevoked, unexpired portal and administrator keys;
application keys do not count toward this limit. If issuing reaches that
limit, revoke a key or wait for its expiry before trying again.
An access key cannot be changed after it is issued; issue a replacement to
change what it gives access to or how long it lasts. A key an administrator
issued for you is listed too, and you can revoke it.

When something only an administrator can fix prevents issuing, such as a
missing username or being in too many groups, **Keys** shows the reason where
the button would be and offers no **Issue access key**.

![Access keys page with the reason issuing is unavailable](../images/portal/guide/user-access-keys-blocked-light.png)

*Browser-only fixture of an account without a username.*

A key stops working when it expires, when it is revoked, when your username
changes, or when you may no longer hold any kind of access it carries. If you
may no longer hold one of its kinds of access, it keeps working for the rest
and shows **Partial access**.

## Troubleshooting

| What you see | What to check |
| --- | --- |
| **This request is no longer valid** | An application's request expires after 10 minutes and can be answered once; it also ends when the operator removes the application or changes where it returns to. Go back to the application and start again. |
| **You are now signed in as a different account than this page showed** | The browser's sign-in changed while the request was open, for example in another tab. Nothing was sent. Check **Signed in as**, then answer again or choose **Use a different account**. |
| **You can’t connect _application_** | The page gives the reason: connecting is turned off, an administrator disabled your access for it, or your account cannot connect applications. Ask your administrator; **Return to _application_** takes you back. |
| My access is missing or `self_service_disabled` | Ask an administrator to enable self-service or manage credentials and tokens for you. |
| No services, actions, or contexts to select | Ask the administrator to review active grants, group membership, and execution contexts. |
| Credential is missing or unverified | Select the connection and, when it accepts several, the token type of your token; save the needed credential, then Verify when supported. |
| `credential_not_found` during invocation | Check that the required personal credential exists, or reconnect the configured OAuth connection. |
| **Revocation failed** or **Revocation unconfirmed** on an OAuth row | An ended connection's tokens may still be valid at the provider. Revoke the Broker application there, signed in to the account that connection used (GitLab: **Preferences**, **Applications**, **Authorized applications**); reconnect afterwards if your current connection uses that account. |
| `service_action_denied` | Compare the requested action and resource with current grants and token restrictions. The example token cannot search. |
| `execution_context_denied` | Use the approved ingress and a token/grant covering its context. Selecting a context does not attest it. |
| `broker_token_class_denied` during management | Use a browser session or a separate `user_manage` setup token. |
| `broker_token_paused`, expiry, or revocation | Resume a trusted paused token, or issue and install a replacement. |
| No **Keys** in **My access** | You can issue no kind of access and hold no access key. Ask an administrator which access key types you may hold. |
| **Keys** shows a reason instead of **Issue access key** | The reason names what an administrator must fix, such as setting or confirming your username. |
| A key shows **Partial access**, **No access left** or **Username changed** | An administrator changed which kinds of access you may hold, or your username changed. Issue a replacement once the right access is in place. |
| No Activity view | Ask whether the deployment uses SQLite or PostgreSQL audit history and whether self-service is enabled. |
| Failed verification in the local demo | Example hosts and fake credentials do not connect to live Jira, Confluence, or GitLab. Use a configured integration for live verification. |

Further troubleshooting and rotation commands are in the
[end-user guide](../end-user-guide.md#review-activity-and-get-help).

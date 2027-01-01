# End-user guide

For a portal walkthrough with screenshots, start with
[user self-service](portal-guide/user.md).

Use this guide to connect your account, store an upstream credential, and give an
agent a Broker invocation token. Your administrator must first configure the
integration, create your account, and grant access. Ask them for the broker HTTPS
URL, your login method or finite setup token, the available execution contexts,
the services/resources you may use, and the credential connections you set up.
Administrator setup is in the
[administrator guide](administrator-guide.md).

A Broker token authenticates to the broker. An upstream credential authenticates
the broker to Jira, Confluence, GitLab, or another service. Keep them separate.
The agent receives only its Broker invocation token; the broker retains your
upstream execution credential. Your current grants and upstream permissions still
control every call.

## Sign in and check access

Open `https://<broker-host>/ui`. Sign in with the local username/password your
administrator supplied or choose Microsoft sign-in when available. Change a
temporary local password before continuing. An administrator may prepare your
account by the email carried in your validated Microsoft token; the first match
binds your immutable directory identity and keeps prepared access. That email
can differ from your sign-in name. Contact your administrator if sign-in opens
an unexpected account. With directory integration off, Microsoft sign-in updates your name and usable
email. With it on, Broker reads your profile when it first links or creates your
account and updates it during directory refreshes.

If the portal shows “This system needs attention. Please report it to an
operator with audit access.”, pass that message to an operator with audit
access. A person who must change their password sees the notice after doing so.

In **My access > Access**, review your services, actions, resources, and contexts.
Select an action for its complete resource alternatives and exclusions. Filters
only change this view. Account roles do not create invocation grants, and an
empty access page needs administrator action before an agent token can be issued.

The **Account** page shows account settings, the
[applications you approved](#approve-an-application) and service limits. Personal
**Credentials**, **Tokens**, and **Activity** require self-service to be enabled.
If it is disabled, ask an administrator to manage your credentials/tokens.
Account and password settings and your applications remain available.

Press **Ctrl+K / ⌘K** to jump to pages, your available services and actions, your
tokens, and the credential connections you have stored a token for. Search uses
connection and service names and IDs, profiles, and credential IDs; secret
values are never searched. Selecting a service action opens its authorized access view.
See [portal search](portal-guide/index.md#search-and-jump-with-ctrlk--k).

Check **Account → Microsoft groups** for your Broker renewal status and
deadline. With directory integration enabled, the Broker refreshes groups
from Entra periodically. An administrator can refresh a group immediately.

With directory integration off, your Microsoft sign-in supplies the group
list. By default it lasts eight hours. While you or your agents use the
Broker, the Broker tries to renew it automatically during the last two
hours. After an idle period, the next request may wait up to 15 seconds for
renewal. If Microsoft is unavailable through expiry, dependent calls can fail.
A later request can restore access when Microsoft recovers.

If **Account** asks you to sign in, sign out of the Broker portal and sign
back in **with Microsoft** before the deadline. This can be necessary once
after an upgrade, even with an active browser session. A local login or a
Microsoft sign-in to another application cannot enable Broker renewal.
If the message persists, ask your administrator to check consent. For a
repeated **Too many Microsoft groups** warning, ask them to review group
settings. Repeating the same sign-in will not shorten the list.

If your operator requires a new sign-in at each expiry, sign in before the
deadline to avoid an interruption. **No scheduled expiry** means your next
Microsoft sign-in updates the list. Logging out ends only your Broker
browser session. Group expiry leaves your application and provider
connections intact, including GitLab. Local groups and direct grants remain
independent.
Microsoft-only users change their password at Microsoft.

## Check your access reminders

**My access** keeps the most urgent reminder visible while it applies.
You can't dismiss it. Open the suggested action or choose **Review** to
see the full list under **Account > Access reminders**. If part of the
list couldn't load, use **Retry** before assuming everything is up to date.

For an agent token or personal access key, the Broker warns you halfway
through its lifetime or seven days before it expires, whichever comes later.
A two-hour token gives you one hour of warning. A 30-day token gives you
seven days. If a key loses a type earlier, the Broker uses the time from
issuance to that loss. Update the programs that use the token or key before
revoking it.

For a credential you supply, the Broker warns you seven days before the
saved cutoff. A shared credential such as Atlassian appears once for Jira
and Confluence.

If a sign-in needs attention, follow its link to reconnect or sign in again.
Routine OAuth renewals happen in the background. The Broker cannot predict
when a provider might revoke a token or require another sign-in.

## Store a credential or connect OAuth

Your personal upstream credentials are organized as **credential
connections**. A connection is one credential that one or more services use:
for example, one GitLab token can serve both GitLab REST and Git. Your
administrator decides how each connection authenticates. When it uses OAuth,
you connect your upstream account; otherwise you store a token. You do not
choose between them, and a stored token is never used in place of a connection
that uses OAuth.

When saving a token, leave **Unknown** selected if you don't know when the
provider will stop accepting it. Choose **No expiration** if the provider
issued it without an expiration. Neither choice sets a Broker cutoff.
The provider can still expire or revoke the token.

Choose **Expires on** to set the instant the Broker will stop using the token.
Match the provider's date and time when you know them, or choose an earlier
cutoff. Check the displayed time zone before saving. This never changes the
provider's expiration. To change any of these choices later, select **Replace
credential** and enter the token again. You may use the same token. Verify
the new entry again where verification is available.

**My access > Credentials** lists one row per connection, naming the services you
are granted that use it and counting any others. Select a connection, enter the
requested fields, save, and verify when supported. Use the token form the broker
offers. When your administrator accepts several token types for a connection,
choose the type of your token in **Token type** first: nothing is preselected,
and the form asks for that type's fields, such as an account email and token, or
a token alone. Replacing a stored token starts on its type; choosing another
replaces it with a token of that type. Rows and the drawer name a token type by
its label, or by its profile when it has none. Verification probes as you
through one of those services; a Git gateway needs a repository you can fetch. A connection that uses OAuth is one row per
OAuth registration, with **Connect account**, **Reconnect** and **Disconnect**.
Rows marked **Not used** are stored credentials the configuration no longer
selects, for example a token you stored before two services began sharing a
connection, or a token of a type your administrator no longer accepts; no
service reads them, and you can delete them. A token kept for its type is used
again, without re-entry, if the connection accepts its type again.
Storing a credential does not create a grant: each service that uses the
connection still needs its own grant. Service-mode actions use the configured
shared identity and may not require a personal credential. Teams destination
URLs are managed by administrators.

For Gmail, GitLab, Jira, Confluence and other supported OAuth-backed services, your administrator enables
self-service, configures the connection's OAuth registration, and grants you or
one of your current groups an active `per_user` action grant on a service that
uses it. No separate
credential rights are required. Choose **Connect account** on its row, complete upstream
consent, and confirm the connection status. You can prepare an account even when
its resources or execution contexts are not currently available; each invocation
still needs its own authorization.

An existing connection stays visible and disconnectable after you lose its grant,
while self-service remains enabled and a credential connection still uses the
registration. Connect/reconnect remains unavailable until you have a matching
grant. Disconnecting a shared connection affects every service using that
registration.

Disconnecting ends access through the Broker at once. For GitLab, the Broker
also revokes the connection's tokens in GitLab, and so it does for the previous
connection when you reconnect or replace the account, or when an administrator
disconnects the connection or disables your account. Administrators and auditors
can see your connection status and the upstream account identity the provider
supplies. An administrator can disconnect it, but only you can connect or
reconnect; a disconnect does not change your permissions to connect again.
The disconnect notice shows how revoking the
disconnected account's tokens went. The connection's drawer shows the same for
the connections the Broker ended, for up to 30 days, and the row's status shows
**Revocation failed** or **Revocation unconfirmed** beside the current
connection's own status. These states never describe the current connection,
which may use another account:

- **Revoked at provider**: GitLab revoked the ended connections' tokens.
- **Revocation pending**: GitLab could not answer yet; the Broker keeps trying.
- **Revocation failed**: GitLab did not revoke every token of an ended
  connection. Revoke the Broker application yourself in GitLab, signed in to
  the account that connection used, under **Preferences**, **Applications**,
  **Authorized applications**.
- **Revocation unconfirmed**: a token renewal's answer was lost for an ended
  connection, so GitLab may hold a token the Broker never received. Revoke the
  Broker application in GitLab the same way; reconnecting does not end that
  token.

Revoking the application in GitLab also ends a current connection of the same
account; reconnect afterwards. The row stays listed while revocation is
pending, failed or unconfirmed, even after you lost the grant and disconnected.
Other providers show none of these: disconnecting them does not remove your
consent at the provider, which you can revoke there if you wish.
See [administrator OAuth setup](administrator-guide.md#enable-personal-oauth-connections).
Do not paste an OAuth access token into a generic API-token field. OAuth consent requires a
signed-in browser session; the CLI setup token alone cannot authorize it. See
[Gmail](providers-gmail.md), [GitLab](oauth.md#gitlab),
[OAuth connections](oauth.md), and [imported OAuth](imported-oauth.md).

An imported MCP connection's details may show **Server-default permissions**. Its
authorization server chooses the permissions for that service. **Known scopes**
lists currently known scope details. These may come from a token response or
OAuth's rules for retaining or inferring scopes when a response omits them; they
are not necessarily what the latest response reported. **Scope details
unavailable** means the Broker has no scope details, not that your connection has
no permissions. Your Broker action and execution-context grants still determine
which tools agents may invoke.

To do the same work with the CLI, use a short-lived `user_manage` setup token.
An `agent_invoke` token cannot manage credentials or issue tokens. Configure a
separate setup client file so the management credential is kept distinct from the
agent's credential:

```toml
# ~/.config/agent-access/setup.toml
[service]
url = "https://broker.example"

[identity]
header = "Authorization"
scheme = "Bearer"
disabled = false
token_file = "~/.config/agent-access/setup.token"
```

Replace the URL with your deployment. Save the token your administrator supplied
using the interactive prompt, then check identity:

```bash
agent-access --config ~/.config/agent-access/setup.toml config validate
agent-access --config ~/.config/agent-access/setup.toml auth token set
agent-access --config ~/.config/agent-access/setup.toml auth status
agent-access --config ~/.config/agent-access/setup.toml credentials list
```

`auth token set` saves the token locally without putting it in the command line.
`auth token status` checks only the file; `auth status` contacts the broker.
Additional HTTPS trust anchors can be configured in `[service.tls]`; keep
certificate verification enabled. See [CLI transport security](cli.md).

The following credential examples assume upstream secret values have already
been loaded securely into the named environment variables. Use `--field-env`
with the variable's name, not its expanded secret value. You can instead use
`--field-file token=/secure/path` or `--field-stdin token`.

`credentials targets` lists the connections you can store a token for, with
the token types (`tokenProfiles`) each accepts and their fields. Each command
names the connection, which may be shared: the `atlassian` connection's one
account email and API token serves Jira and Confluence, and the `gitlab`
connection's one token serves GitLab REST and Git, when your administrator
shares them. Use the connection IDs `credentials targets` shows. When a
connection accepts several token types, choose one with `--profile <profile>`,
such as `--profile git-basic-api-token`; with one type, omit it.

```bash
agent-access --config ~/.config/agent-access/setup.toml credentials targets

agent-access --config ~/.config/agent-access/setup.toml credentials put atlassian \
  --username-env ATLASSIAN_USERNAME --field-env token=ATLASSIAN_API_TOKEN \
  --display-name "My Atlassian account" --verify

agent-access --config ~/.config/agent-access/setup.toml credentials put cloudbees_ci \
  --username-env CLOUDBEES_CI_USERNAME --field-env token=CLOUDBEES_CI_API_TOKEN \
  --display-name "My CloudBees CI account"

agent-access --config ~/.config/agent-access/setup.toml credentials put gitlab \
  --field-env token=GITLAB_ACCESS_TOKEN --display-name "My GitLab account" --verify
```

Managed browser sessions and `user_manage` bearers manage these connection
tokens through their configured per-user policy visibility. Explicit
credential rights remain required for intentionally enabled classless static
credential management. You can always inspect and delete your own token, and
delete retained rows, even after losing the grant; OAuth owner cleanup after
grant removal follows its own rules. Administrative credential commands act
through a separate role-gated authority path.

Run only the commands for connections `credentials targets` or `credentials
list` shows. `--token-file`/`--token-env` select the **Broker** token;
`--field-file`/`--field-env` select the **upstream** credential field. They are
not interchangeable.

```bash
agent-access --config ~/.config/agent-access/setup.toml credentials inspect atlassian
agent-access --config ~/.config/agent-access/setup.toml credentials verify atlassian
agent-access --config ~/.config/agent-access/setup.toml credentials verify atlassian \
  --service confluence
agent-access --config ~/.config/agent-access/setup.toml credentials verify gitlab \
  --service gitlab_git --repository group/project
agent-access --config ~/.config/agent-access/setup.toml credentials verify cloudbees_ci \
  --controller team-ci --job payments/build-api
```

Without `--service`, the Broker tries eligible consumers that accept the
inputs you supply. A Git gateway requires `--repository`. SonarQube requires
`--project-key` to check Browse access on a granted private project. In the
portal, enter the **Project key** on the saved SonarQube credential and select
**Verify project access**. [SonarQube personal tokens](providers-sonarqube.md#personal-user-tokens)

For CloudBees CI, supply the controller alias and exact Jenkins job full name.
In the portal, select the **Controller** on the saved credential, enter the
**Job path**, and select **Verify job access**.
[CloudBees CI job verification](providers-cloudbees-ci.md#verify-job-access)

Credential metadata keeps the stored secret private.
`lastVerificationAttemptAt` records successful checks and upstream failures
that update credential status. `lastVerifiedAt` records the last success.
`verificationStatus` distinguishes local verification, upstream verification,
and recorded failure. The response to a failed check includes a sanitized error
code.

## Issue a token for the agent

In **My access > Tokens**, choose **Issue token** to open the token creation
page. Issuance must be permitted by your administrator, independently of
self-service and service grants. Disabled issuance leaves existing tokens and
their inspection, preview, pause, resume and revocation available.

Wait for the page to refresh your session and token options before creating the
draft. Set a descriptive name, finite lifetime, and one or more eligible execution
contexts. A context must be both granted and permitted for personal issuance.
The page distinguishes having no invocation grants from having grants but no
permitted issuance contexts. A fresh form initially selects all eligible contexts; a single eligible context
appears as fixed text. The choices describe where this token may be used, not a
way to change the context of your connection.

New tokens start read-only. If any selected context requires Read-only, the form
shows plain **Read-only** text with an explanation. If every selected context
permits writes, a checked **Read-only** checkbox can be cleared explicitly.
An internal Write-capable/external Read-only policy therefore permits a writable
internal-only token, but a token covering both must be read-only. One Boolean
applies to the whole token; Broker does not silently split or narrow a request.

The restriction cannot be edited after issuance. Changing issuance permission
does not change existing tokens. **Follow current grants** follows your grants
within the selected contexts, including later reads; a read-only token continues
to block writes.

**Restrict to selected** adds service, action, and resource/group restrictions as
a ceiling. Choose the smallest useful boundary for dedicated automation.

Each service uses the same **Read-only** and **Write-capable** action columns as
the grant builder. Filter actions, then use **All** or **None** within a column
to change only matching actions; other selections remain. Actions without
reviewed read-only metadata are write-capable. A selected action that is no
longer available stays visible so you can remove it. A read-only draft cannot
select new write actions; already selected writes remain visible for correction.
If a selected context changes to Read-only while the draft allows writes, its
summary still shows the actual Write-capable choice. Choose **Apply read-only
restriction** and correct its selections before submitting. Contexts that are no
longer granted or permitted remain visible until you remove them explicitly.
Newly eligible contexts are not selected automatically. Refresh failures or no
eligible contexts block submission without changing the name, lifetime, resources,
contexts, or Read-only choice. A policy refusal refreshes the current permission
and preserves the draft for correction.

Each restricted service has its own collapsible section. Its resource choices
list only the resource types the service's actions use.

Check **Summary** and the **Effective access** preview on the page before
choosing **Issue token** in the persistent action bar. While a name, lifetime,
context, service, or action is missing, the bar counts the issues and links to
the first one, and the preview shows guidance. An explicit empty resource
selection is valid but allows no resources. **Cancel** returns to the
token list or the page that opened the form, after confirming discard of any
changes. Drafts are not saved across a refresh.

Successful issuance opens **Token created** over the owner's token list with
the new token selected. The raw token is shown once; save it to the agent's
protected secret location before closing the dialog. Keep the page open while
issuance is pending: closing or refreshing it can lose the one-time response.

When the deployment offers [remote HTTP MCP](mcp.md#http-endpoint) with Bearer
tokens, the **Token created** dialog also shows **Connect an MCP client**: the
server URL, a line that sets `AGENT_ACCESS_TOKEN` to the new token (macOS/Linux
or Windows PowerShell), and setup for Pi, OpenCode, Claude Code, Codex, or Cursor.
Pi, OpenCode, and Codex get a command and a configuration file, and Cursor an
install link and a configuration file. Claude Code gets only a user-scope
command, which adds the server for all your projects. The client snippets name
the variable, never the token; the portal remembers the chosen client in the
browser. Management tokens have no MCP setup.

Token lists badge stored `readOnly: false` tokens as **Write-capable**, even if
today's grants contain only reads. Read-only rows have no effect badge; their
details show quiet **Read-only** text.

Token issuance requires an effective invocation grant, but not a currently usable
read or credential. An inherited read-only token may have an empty preview and
gain reads later. Issuance never creates access.
The lifetime must be one of the choices configured by the operator. A nonexpiring
token is available only if the operator explicitly permits it.

The production baseline uses the concrete `default` execution context. Replace it
in these examples with your effective context when your deployment uses another
value. Selecting a context narrows the token; it does not tell ingress which
context to attest.

```bash
agent-access --config ~/.config/agent-access/setup.toml tokens issue \
  --name engineering-reader --execution-context default --ttl 30d --read-only true
```

For a restricted Jira token, assuming `jira-eng` is an accessible catalog resource:

```bash
agent-access --config ~/.config/agent-access/setup.toml tokens issue \
  --name jira-eng-reader --execution-context default --ttl 30d --read-only true \
  --service jira --action jira=issue.view --action jira=search \
  --resource-id jira=jira-eng
```

Resource flags are repeatable `--resource-id SERVICE=ID` and
`--resource-group-id SERVICE=ID`. A resource restriction also needs the service
and actions selected. Omitted resource restrictions follow grants; an explicitly
empty restriction allows no resources for that service. Resource groups retain
live membership, and broad all/namespace selectors can cover newly created
upstream targets. The selected IDs cannot be edited on a token; issue a
replacement to change them. Catalog/group/grant edits still affect subsequent
requests. See [resources](resources.md).

## Connect the CLI or MCP client

Use the CLI version matching your Broker and upgrade them together. Current
resource-access discovery requires the current helper, route, and response
contract without compatibility aliases. Refresh MCP tool discovery after an
upgrade.

Use [MCP sign-in](#sign-in-from-an-mcp-client) if your operator listed your
installed application or allows unlisted applications. The following setup
uses a separately issued invocation token.

Create a separate invocation client config:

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

Save the newly issued `agent_invoke` token using the prompt. Do not save the
setup token here:

```bash
agent-access --config ~/.config/agent-access/agent.toml auth token set
agent-access --config ~/.config/agent-access/agent.toml auth status
agent-access --config ~/.config/agent-access/agent.toml broker status
agent-access --config ~/.config/agent-access/agent.toml services list
agent-access --config ~/.config/agent-access/agent.toml spec catalog
```

Confirm the expected principal and version. Discovery is caller-filtered;
resources permitted by broad selectors may not be individually listed. Test a
read within your grant, for example:

```bash
agent-access --config ~/.config/agent-access/agent.toml jira issue search \
  --project ENG --text "deployment checklist"
```

For local stdio MCP, configure your client to launch:

```bash
agent-access --config ~/.config/agent-access/agent.toml mcp serve
```

Use `mcp serve --service jira` for one service. For authenticated remote HTTP MCP,
use your administrator's `/mcp` or `/mcp/<canonical-service-id>` URL and invocation
token; the portal shows `/mcp` client setup when it issues the token. A
service-specific connection changes tool presentation; it does not narrow the
token. [MCP setup](mcp.md) documents complete client examples and transfers.

Use the broker base URL for your intended ingress. There is no CLI flag to assert
`X-Agent-Access-Context`; protected context/identity headers require an approved
trusted caller. For workspaces with opt-in proxy-attested identity, follow
[managed workspace identity](managed-identity.md) with your administrator.

## Sign in from an MCP client

1. Add the HTTP MCP address your administrator gave you, such as
   `https://broker.example.test/mcp` or
   `https://broker.example.test/mcp/example-service`. Enter the client ID
   if your administrator gave you one, for example `example-editor`.
   Some clients send an HTTPS address as their client ID. With unlisted
   applications enabled, a program can use a typed ID or client address
   the operator has not registered.
2. Start the connection in the client. It opens the Broker in your browser
   to [approve the application](#approve-an-application). Check the
   sign-in details, signed-in account and return host before you approve.
3. Return to the client. If your browser runs on another machine and the
   client asks you to paste the return address, copy the entire address
   from the browser's address bar into that client within five minutes
   of approval. For a local return address, the browser may display a page
   load error on the other machine. Use the address in the bar. Share it
   only with the client where you started the sign-in.

The client uses your existing service permissions. When the application's
access is **Read-only**, its sign-ins can use only read actions. A
service-specific address selects the tools shown in that connection. The
application's configured service limits and your permissions determine where
its tokens can be used. See
[MCP sign-in setup](mcp.md#sign-in-from-an-mcp-client).

### Sign in from a program that is not listed

If unlisted applications are enabled, the approval page for an unlisted
program asks **Connect a program that is not listed?** It says your
administrator has not listed the program. **Client ID (not verified)**
shows the exact ID the program gave the Broker, such as `example-notes`
or `https://notes.example.test/oauth/client.json`. Any program can supply
that ID, so the Broker cannot verify the program's identity from it.

Before approving, check **Signed in as**, the access level and **Browser
returns**. An unlisted program can return only to a local address. Approve
only if you started the sign-in yourself in a program you trust. Choose
**Cancel** to decline. Keep the address your browser shows after approval
private, and copy it only into the program that started the sign-in if it
asks you to.

You can [review or remove the sign-in](#manage-your-sign-ins) under
**Account > Applications**.

## Connect Git

Use the separate gateway hostname supplied by your administrator, not the public
`/v1` API URL. Git can prompt for username `agent-access` (unless your deployment
specifies another username) and the invocation token as password. To read the same
saved token automatically, configure the helper only for that gateway host:

```bash
git config --global --replace-all \
  credential.https://git.example.com.helper ""
git config --global --add \
  credential.https://git.example.com.helper \
  '!agent-access --config ~/.config/agent-access/agent.toml auth git-credential'
git clone https://git.example.com/group/project.git
```

Replace `git.example.com` with the exact brokered hostname first. The empty entry
clears inherited helpers for that URL. The next reads the current Broker token
without storing another copy in Git. Never register this host-agnostic helper for
all HTTPS hosts: URL scoping prevents offering your Broker token elsewhere.
Updating the saved invocation token affects later Git commands. Git `store` and
`erase` do not change the Agent Access token file.

## Approve an application

An application can ask to work with the Broker on your behalf if your
operator listed it or allows unlisted applications. The application sends
your browser to the Broker the first time it needs access. You do not need
self-service or permission to issue tokens. The application obtains its
own short-lived Broker tokens. A confidential job runner may also obtain
access keys.

1. Sign in if the Broker asks you to. You return to the request afterwards.
2. Check the access level and the account you are signed in as. A listed
   application also shows its name. **Read-only** means it can use only actions
   classified as reads; **Read and write** means it can also make changes. In
   both cases it stays within what you are already allowed to do. An
   administrator sets the level. A confidential client's **Access key types**
   shows which types it can use when your account is eligible, or **None**.
   An administrator can change that list. You may approve before you have a
   username or are eligible for keys. For an installed application, check
   **Browser returns** and, when shown, **Client address**. For an unlisted
   program, the page shows **Client ID (not verified)**. Approve only a
   sign-in you started in a program you trust.
3. If the account is not yours, choose **Use a different account** and sign in
   again; the request stays open. If your sign-in changes while the page is
   open, for example in another tab, your answer is not sent: the page shows
   the account that is signed in now and asks you to choose again.
4. Choose **Approve** to connect the application, or **Cancel** to decline. Both
   return you to the application.

Approving takes effect when the application finishes connecting, normally
within moments of your return. Until then **Account > Applications** is
unchanged, and an application you had already connected keeps working as
before; an approval the application never completes changes nothing.

A request is valid for 10 minutes and can be answered once. After that, or
when your operator has removed the application or changed where it returns
to, the page says **This request is no longer valid** and returns you nowhere;
go back to the application and start again. When you may not connect the
application, the page says why, for example that an administrator disabled
your access for it, and offers only the way back to the application.

### Manage your sign-ins

**Account > Applications** lists the applications connected for you, with
their access levels, last connection, last use, and counts of unrevoked,
unexpired Broker tokens and application keys. Application credentials stay
out of the individual **Tokens** and **Keys** lists. An application your
operator no longer registers is shown as **Application unavailable**.

An installed application's row shows each sign-in with its creation time,
last use, and any recorded MCP address. A listed sign-in can show its
registered client address. **Unlisted applications** groups your unlisted
sign-ins and labels the client ID of each one **Client ID (not verified)**.
The row stays visible while your sign-ins are retained, even when your
operator switches unlisted applications off and their tokens stop working.
When a **Renewal deadline** appears, use the application before that time
so it can renew your access. Reading this page does not renew a sign-in.
A **Lapsed** sign-in can no longer renew. Sign in through the application
again to resume access. An installed sign-in stays listed while any of its
Broker tokens are unexpired and unrevoked. Use the client ID, recorded MCP
address or times to find the sign-in you want to stop. Choose **Remove**
next to it and confirm. Its refresh token and Broker tokens end, and your
other sign-ins keep working. Removing the last one disconnects the
application.
To disconnect every sign-in at once, choose **Remove** on the application row.
The application must ask for approval again after a disconnect. A
`user_manage` client can list or disconnect an entire application through the
[application access routes](applications.md#managing-access).

An administrator can make your access for one application read-only, disable
it or remove it. Removing an application yourself does not lift such a
restriction: when you approve it again, a read-only access is still
read-only, and a disabled one still cannot be connected until an
administrator enables it.

## Access keys

Some services reach you through a gateway of their own instead of through
the Broker, for example a model endpoint. An **access key** tells such a
service who you are. It is a separate credential from a Broker token: the
Broker itself never accepts an access key as a credential, and a Broker token
does not work where an access key is expected. Whether you have access keys at all, and
for what, is decided by your administrator.

What you can do, from a signed-in browser session:

- **See what you may create.** Each kind of access has a name and, when
  your operator wrote one, a description that says what it is for and where
  to point your tool. Kinds you may not use are not shown. Some kinds are
  issued by an administrator only.
- **Create a key.** Choose one or more kinds of access, give the key a name
  that says where it will run, and choose a lifetime offered by every kind
  you chose. The operator supplies the choices; **Never expires** is available
  only when every chosen kind offers it. If the kinds share no lifetime,
  choose a different combination before issuing. The key is shown once:
  copy it to where your tool reads it, because it cannot be shown again. A key cannot be changed afterwards; create a replacement
  instead.
- **Review your keys.** Each key shows what it gives access to, when it was
  created, when it expires (**Never** for a key without expiry), when it was
  last used and whether it works now. Keys an administrator issued for you
  are listed with yours.
- **Revoke a key.** Revocation is immediate at the Broker and final; the
  service that uses the key stops accepting it when it next checks the key
  with the Broker.

Services know you by the **username** on your account. It normally comes
from your profile email. Changing that email leaves an assigned username in place. An administrator can also assign or withhold your username manually. A key
works only while your account has a usable username, and a change of your
username ends the keys you created before it; create new ones afterwards.

A key can stop working without being revoked: when a chosen lifetime ends,
when the operator shortens how long a kind of access lasts from the key's
original creation time, when an administrator withdraws a kind of access
from you (the key keeps working for the other kinds it has), when your username changes, while your account
is disabled or your identity access is paused, or while your account is in
too many groups for access keys to work. The list says which.

A key that could not work is not created. When you cannot create a key,
the reason is shown: your account has no username yet, the username awaits
an administrator's confirmation or is a reserved name, your identity access
is paused, or your account is in too many groups for access keys to work.
Each of these needs an administrator. The keys you already have are kept,
and work again once the cause is gone.

Access keys are created in the browser only; there is no command for them.
Treat a key like a password: do not paste it into chats, tickets or source
code, and revoke it if it may have been exposed.

## Rotate, pause, and revoke

Use your browser session or `user_manage` client for management:

```bash
agent-access --config ~/.config/agent-access/setup.toml tokens list
agent-access --config ~/.config/agent-access/setup.toml tokens inspect "<token-id>"
agent-access --config ~/.config/agent-access/setup.toml tokens pause "<token-id>"
agent-access --config ~/.config/agent-access/setup.toml tokens resume "<token-id>"
agent-access --config ~/.config/agent-access/setup.toml tokens revoke "<token-id>"
```

Pause disables an agent token temporarily and preserves its secret and boundary.
Revoke permanently when it is no longer needed or may have been disclosed. To
rotate, issue a replacement, update the agent secret/file, verify a read, and
revoke the old token. Ask your administrator to revoke the setup token after onboarding; use a fresh
finite setup token or browser session for later management.

```bash
agent-access --config ~/.config/agent-access/setup.toml credentials delete atlassian
agent-access --config ~/.config/agent-access/setup.toml credentials delete-retained "<credential-id>"
```

Deleting a credential removes the broker's encrypted copy; it does not revoke
the upstream credential. `credentials list` shows the IDs of retained rows. Revoke it upstream when needed. Disabled/expired/revoked
records can remain visible for administration; they are not proof of active access.

## Review activity and get help

With SQLite or PostgreSQL history, **My access > Activity** shows your requests
and token, credential and login activity. Select a record for its timeline and
use token **View activity** to filter. Changes, invocations, sign-ins and
failures can appear late or be missing. Successful routine metadata reads
are omitted.

```bash
agent-access --config ~/.config/agent-access/setup.toml audit events list \
  --since 7d --service jira
agent-access --config ~/.config/agent-access/setup.toml audit requests inspect "<broker-request-id>"
```

After a handoff, shared PostgreSQL history can include events from either
host. For SQLite, ask the operator to check the previous host's records.
JSONL history is unavailable in the portal and CLI. When asking for support,
include the reason code, `agentRequestId`, `brokerRequestId`, service/action, and
time. Keep tokens, cookies, upstream credentials, and private payloads out of the
report.

| Symptom | Next step |
| --- | --- |
| `broker_token_class_denied` during management | Use your browser session or `user_manage` token; the agent token is invocation-only |
| `token_issuance_denied` | `disabled` needs administrator configuration; `context_not_allowed` needs the disallowed selected context removed or permission restored; `read_only_required` needs an explicit Read-only choice. Existing tokens are unchanged |
| `self_service_disabled` | Ask an administrator to manage your credentials/tokens or enable personal self-service |
| **Revocation failed** or **Revocation unconfirmed** on an OAuth connection | An ended connection's tokens may still be valid at the provider. Revoke the Broker application in the settings of the account that connection used (GitLab: **Preferences**, **Applications**, **Authorized applications**), or ask its administrator; this also ends a current connection of that account, so reconnect afterwards |
| OAuth Connect/Reconnect unavailable | Ask the administrator to check self-service, your active direct/group `per_user` grant on a service using the connection, and the connection's OAuth registration; an existing owned connection can still be disconnected after grant loss |
| `oauth_login_binding_required` or `oauth_login_binding_mismatch` | The registration accepts only an upstream account linked to your Broker account's Microsoft sign-in. Ask an administrator to link your Microsoft sign-in, or connect the upstream account you sign in to through Microsoft |
| `right_missing` during classless static credential management | Ask the administrator to inspect the scoped right on the connection, its expiry, and revocation; these rights do not govern OAuth |
| No visible service or no context to select | Ask the administrator to review active grants, group membership, and contexts |
| `credential_not_found` | Store your token for the service's credential connection, or reconnect OAuth |
| `credential_not_provisioned` | The service's credential connection offers no personal credential for your account type, or the service has none; or the action accepts only a token and your connection uses OAuth. Ask the administrator |
| `service_action_denied` | Compare the requested action/resource with current grants and the token's immutable restrictions. Reason `broker token is read-only` identifies the issued token's stored ceiling; `identity access is read-only` identifies the managed workspace path. Ask the administrator if a write-capable connection is needed |
| `execution_context_denied` | Use the correct ingress and a token/grant authorized for that context; token selection cannot attest context |
| `broker_token_paused` | Resume only if the secret remains trusted; otherwise replace and revoke it |
| `rate_limited` | This request was refused or removed from the rate queue; wait its reported retry interval and do not repeat other pending calls |
| `upstream_rate_limited` | The provider/OAuth server throttled it; wait and inspect any mutation outcome first |
| `mutation_verification_failed` or `applied_unverified` | A write may have applied; inspect the safe result locators before deciding whether to repeat it |
| Output-file save failure after operation success | Preserve the receipt and recover output if possible; do not replay a mutation to save its response |
| `encryption_key_missing` / `credential_decrypt_failed` | Ask the operator to repair the key ring or matched backup; replacing a user token will not fix decryption |
| Microsoft login unavailable or incomplete group claim | Use an existing local login if available and contact the operator; do not repeatedly retry enrollment |
| Access through a Microsoft group stopped working | Check **Microsoft groups** on **Account** (or `microsoftMembership` in `agent-access auth status`). If it asks for a sign-in, sign in to the portal with Microsoft again; if renewal is blocked, ask your administrator |

`agent-access services describe SERVICE` and MCP `services_describe` show your
invoke services' effective rate, configured wait and current process-local
queue/capacity estimates. Gateways are excluded from describe: Git pack-POST
live queues and admission estimates are unavailable to callers. Their configured
allowances remain in `agent-access auth status` and `/v1/me.serviceLimits`.
A waiting call stays open and uses a request slot; do not submit it again. CLI
and local stdio MCP use `[service].request_timeout_ms` (default `30000`); allow
waiting plus execution within any proxy timeout. A timeout may leave the Broker
request queued or executing, so reconcile a mutation before retrying it.

Exact command contracts and exit codes are in the [CLI reference](cli.md).

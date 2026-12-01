# Capturing Office 365 audit records from a test tenant

Public Office 365 samples are old, few, or written by hand. A small test tenant of your own gives
current records for exactly the actions you choose, labelled by step. Plan an afternoon: about an
hour of setup, an hour of actions, then the records arrive over the following hours.

Never use a production tenant: the actions below create administrators, forwarding rules and
consent grants.

## 1. Tenant
Any tenant with Exchange Online and SharePoint works:
- a Microsoft 365 E5 developer sandbox, if your account qualifies (Visual Studio Professional or
  Enterprise subscribers, some partner programmes);
- otherwise a Microsoft 365 Business Basic trial (one month), or one Business Basic licence.

Create two or three test users (for example `victim`, `helpdesk`, `outsider`) and give them licences.

## 2. Turn auditing on
Microsoft Purview portal → **Audit** → *Start recording user and admin activity* (or, in Exchange
Online PowerShell, `Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled $true`). It can take an
hour before records flow.

## 3. App registration (read-only)
Microsoft Entra admin center → **App registrations** → *New registration* (single tenant, no
redirect URI). Then:
1. **API permissions** → *Add a permission* → *Office 365 Management APIs* → *Application
   permissions* → `ActivityFeed.Read` and `ActivityFeed.ReadDlp` → *Grant admin consent*.
2. **Certificates & secrets** → *New client secret* (short expiry). Copy the value now.
3. Note the **Directory (tenant) ID** and the **Application (client) ID**.

The app can only read audit data; duppel never writes to the tenant.

## 4. Credentials
In the shell you will use (keep them out of the history and out of any file in the repository):
```bash
read -rs O365_CLIENT_SECRET && export O365_CLIENT_SECRET
export O365_TENANT_ID=<tenant id> O365_CLIENT_ID=<client id>
CAP=.upstream/o365-$(date +%Y%m%d)       # .upstream/ is git-ignored; or a folder outside the repository
```

## 5. Actions, each one marked
Before each action run `duppel capture o365-mark "$CAP" <step> [--technique T] [--truth …]`, then do
it in the browser or in PowerShell. Every record created between two marks gets the labels of the
first. Leave a couple of minutes between steps. A suggested session:

| Step name | What to do | `--technique` | `--truth` |
|---|---|---|---|
| `baseline` | sign in as `victim`, read and send mail, open and edit a SharePoint file, chat in Teams | | `benign` |
| `password-spray` | ten sign-ins to `victim` with wrong passwords, then the right one | `T1110.003` | `malicious` |
| `new-location-login` | sign in as `victim` from another network (phone hotspot or VPN) | `T1078.004` | `suspicious` |
| `inbox-rule` | as `victim`, an Outlook rule that moves mail with "invoice" to *RSS Feeds* and marks it read | `T1564.008` | `malicious` |
| `external-forwarding` | as admin, `Set-Mailbox victim -ForwardingSmtpAddress outsider@<external domain>` | `T1114.003` | `malicious` |
| `mailbox-delegation` | `Add-MailboxPermission victim -User helpdesk -AccessRights FullAccess` | `T1098.002` | `malicious` |
| `app-consent` | as `victim`, consent to a third-party app (any app that asks for mail read access) | `T1528` | `malicious` |
| `admin-role` | assign *Global Administrator* to `helpdesk` | `T1098.003` | `malicious` |
| `mfa-change` | register, then remove, an authentication method for `victim` | `T1556.006` | `suspicious` |
| `sharepoint-exfil` | download a whole library as `victim`, then create an *Anyone* sharing link | `T1530` | `malicious` |
| `ediscovery-search` | run a Purview content search over all mailboxes and export it | `T1114.002` | `suspicious` |
| `cleanup` | undo everything above (remove rule, forwarding, delegation, role, consent, link) | | `benign` |
| `audit-off` *(last, optional)* | `Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled $false`, then turn it back on | `T1562.008` | `malicious` |

Any step outside the table works the same way; the step name becomes part of the set name.

## 6. Pull
Audit records reach the API with a delay that ranges from under an hour to about a day, depending on
the service. Pull the same evening and again the next day (each pull rewrites `raw/`):
```bash
duppel capture o365 "$CAP" --hours 48      # at most 168 (the API keeps seven days)
```
`$CAP/raw/` now holds real names and addresses. Never commit it.

## 7. Sanitise and import
1. Add to `sanitize.local.yaml` (git-ignored) every display name and anything else real that the
   automatic rules cannot know: users' names, the organisation name, phone numbers.
   ```yaml
   literal:
     - {find: "Mario Rossi", replace: "Test User"}
   ```
2. Import. Public IPs, `*.onmicrosoft.com` and the custom domains you list, e-mail addresses and
   GUIDs (the tenant id included) are replaced automatically and consistently:
   ```bash
   duppel import o365-capture "$CAP" --domain yourdomain.example
   ```
3. Read `$CAP/review.txt` (the distinct values of the fields that most often carry names) and open
   a few of the new `corpus/o365/tenant-*` sets. If anything real is left, add it to
   `sanitize.local.yaml` and import again.
4. `duppel check-secrets`, `DUPPEL_FORBIDDEN=… duppel check-forbidden --require`,
   `duppel corpus validate`, then commit on a branch and open a pull request.

## 8. Afterwards
Delete the client secret (or the whole app registration). Let the trial expire, or keep the tenant
for the next capture: Microsoft adds audit record types regularly, and the weekly vendor check
reports them (`corpus/o365-record-types.yaml`).

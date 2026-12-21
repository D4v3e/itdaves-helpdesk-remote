# IT Dave’s Helpdesk account pilot

This Windows test component uses ASP.NET Core Identity and a passkey. The first owner registers with a one-time setup code that appears only in the foreground window. Credential creation and sign-in require user verification. The web app has no password field for a Windows or remote device login.

## Scope

Each authenticated owner can change an existing receiver assignment. Unknown receivers, incorrect owners and stale changes are refused. The website cannot enrol a computer using its display name or remote ID. Only a simulated receiver is enrolled in the checks. No live receiver admission or remote-control permission follows from this preview.

The Windows client source includes an optional Settings → Account link. It is disabled by default. The normal Windows release, its existing login and the office relay stay unchanged. This project is an unsigned lab build.

## Run the local checks

From this folder with a current .NET 10 SDK or later and .NET 10 runtime available, use PowerShell.

```powershell
dotnet restore Checks --locked-mode --configfile NuGet.Config -p:NuGetAuditMode=all
dotnet run --project Checks -c Release --no-restore
dotnet publish Accounts --no-restore -c Release -r win-x64 --self-contained true -o artifacts/portal
```

The test executable uses scratch data and a simulated authenticator. The optional browser check uses Playwright for Python with an isolated Edge profile. Publish Checks to artifacts/ui-check and Accounts to artifacts/portal first. Run Checks/browser.py from this folder.

## Private pilot

The default executable listens only on localhost for local testing. Private lab mode needs separately provisioned endpoint bindings, a matching server certificate and a restricted Windows firewall. The technician browser and the local test origin have separate passkeys. The receiver can check site health only. Deployment data, certificates, cookies, account databases and real machine identities are excluded from the build.

Close the foreground window to stop the site. Signing out retires the current browser session. An application restart invalidates in-memory sessions. The persistent account history covers account and grant changes only. It cannot attest to remote session events.

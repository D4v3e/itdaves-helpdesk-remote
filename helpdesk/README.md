# IT Dave’s Helpdesk account pilot

This Windows test component uses ASP.NET Core Identity and a passkey. The first owner registers with a one-time setup code that appears only in the foreground window. Credential creation and sign-in require user verification. The web app has no password field for a Windows or remote device login.

## Scope

The owner can grant or revoke a verified computer's account assignment. Unknown receivers, incorrect owners and stale changes are refused. The website cannot enrol a computer using its display name or remote ID. The installed remote desktop continues to use its existing authentication. Only the separate Windows test pair can request a visit using the grant.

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

The default executable listens only on localhost for local testing. Private lab mode needs separately provisioned endpoint bindings, a matching server certificate and a restricted Windows firewall. The technician browser and the local test origin have separate passkeys. Deployment data, certificates, cookies, account databases and real machine identities are excluded from the build.

## Register one Windows computer

IT first verifies the intended receiver through its existing administration channel. Use `Receiver/Register-Computer.ps1` with the verified computer name and the `Provision` action once. This creates a Windows signing key for registration. Only its public fingerprint goes to IT. Use `Fingerprint` to check an existing key. The registration script runs once and installs no service.

In the site's private deployment file, add a `Binding` object with the approved `Label` and `Fingerprint`. Start the private site with the original account data. Run the `Enrol` action on the same receiver. Its private HTTPS route accepts a signed one-use challenge for up to one minute. Without a binding, the receiver is limited to health checks. Only the technician address can use the browser account routes.

Registration starts with access off. The owner signs in with a passkey to manage the grant. Registering the same computer again preserves a revocation. A different key or name cannot silently replace it. A missing or changed binding hides the original assignment and blocks access decisions until the original binding is restored. Revoke with the original binding before removing it.

Close the foreground window to stop the site. Signing out retires the current browser session. An application restart invalidates in-memory sessions.

## Installed receiver and account viewer

The viewer uses its own ITDGrantPilot profile. The receiver uses the existing Windows service, its normal startup setting and its original device ID. A receiver desktop login is unnecessary. Keep the protected deployment manifests, account database and certificates out of source control. The existing service must start normally and reach both the private account site and the office relay.

On the technician computer, sign in to the private account page with your passkey. Select **Connect** beside the enrolled computer. The button launches the viewer with the approved destination. Easy Access does not ask for a device password or local acceptance. Stop if you see either prompt. The original password login is a separate method.

Each endpoint verifies that its encrypted stream uses the approved office relay. The account app verifies the receiver's signed proof, the active technician session and the current assignment. A one-use verifier is bound to that connection. The assignment persists across restarts. Each visit ends by the time the 15-minute sign-in expires. **End visit** leaves the grant intact. **Revoke access** also disables future account visits. Loss of connectivity or permission stops renewal. The receiver closes the session when renewal fails or the lease expires. Renew the private HTTPS certificate and update both certificate pins together before expiry.

Account activity records requests, verification, renewals and closure without recording the screen. A relay check establishes the transport only. Confirm that the technician actually sees the intended desktop before reporting a successful visit. This pilot requires the private account site to be reachable from both computers. The office relay configuration is unchanged.

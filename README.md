# AgentExecution

AgentExecution lets Codex run PowerShell commands locally on Windows through a stdio MCP bridge. The Windows service authorizes a named pipe connection for 300 seconds after TOTP verification. Each command runs in a separate `pwsh.exe -NoProfile -NonInteractive -Command` process under the service account. Both service accounts launch `PowerShell\pwsh.exe` from the AgentExecution installation directory. The host does not need a separate PowerShell 7 installation for command execution.

This project targets one trusted user and one installation per machine. The optional administrator service has its own pairing. Chats sharing a bridge connection share its authorization.

## Non-goals

- Multi-user deployments and isolated authorization for individual chats.
- Scheduling concurrent calls. Overlapping calls must not crash the bridge or service. They have no guaranteed arrival order, fairness, or priority for `host_release`. Submit dependent calls one at a time and wait for each result.
- Automatic pairing recovery. If a failed enrollment leaves an unusable `auth.bin`, use the manual recovery procedure below.

**Upgrading from SQLite?** The new service ignores the old `auth.db` and does not migrate or delete it. Pair each enabled service again with a fresh QR code before starting it. Keep old pairing data protected.

## Build and install

The server and bridge are separate Windows x64 targets with their own dependency lock files. They share the named pipe code in `Shared/`. Install both on the same machine and update them independently.

Download `AgentExecutionSetup.exe` and `AgentExecution.Bridge-win-x64.zip` from [Releases](https://github.com/QirunGao/AgentExecution/releases), or build them from the repository root.

- **Server.** Run `./Build-Setup.ps1` with the .NET 10 SDK, PowerShell 7, and Inno Setup 6.7.3. The script produces `bin/installer/AgentExecutionSetup.exe`, which includes the server and the complete official PowerShell 7 x64 ZIP contents. The server publish target pins the release and verifies its SHA-256 digest before extraction. Install to a directory writable only by trusted administrators.
- **Bridge.** Publish with the .NET 10 SDK using the commands below. Copy the entire publish directory to a separate location, such as `C:\Tools\AgentExecution.Bridge`. If you downloaded the ZIP, extract the entire directory. Codex launches the bridge directly.

```powershell
dotnet restore AgentExecution.Bridge --locked-mode
dotnet publish AgentExecution.Bridge -c Release --no-restore -o bin/AgentExecution.Bridge
```

## First-time setup

1. Install the .NET 10 x64 runtime.
2. Run `AgentExecutionSetup.exe`, accept the UAC prompt, and choose an installation directory. The installer registers `AgentExecution` under LocalService by default. Select **Enable elevated execution** to also register `AgentExecutionAdmin` under LocalSystem. Both use the same executable and are configured to start automatically on boot. Start them manually after pairing.
3. In a trusted administrator terminal, run `init`. Scan the QR code with your authenticator and enter its six-digit code once. Pairing is saved only after verification. If verification fails or you cancel, discard the new authenticator entry and run `init` again to scan a fresh QR code. Skip initialization only if the service already has a valid `auth.bin`. Substitute your installation directory if you chose a custom path.

   ```powershell
   & "$env:ProgramFiles\AgentExecution\AgentExecution.exe" init
   if ($LASTEXITCODE -eq 0) { Start-Service AgentExecution }
   ```

4. If you enabled elevated execution, run `init-admin`, scan its QR code into a separate authenticator entry, and enter the administrator code to confirm pairing. Each pairing consumes the verification code. Wait for the next code before authorizing a request.

   ```powershell
   & "$env:ProgramFiles\AgentExecution\AgentExecution.exe" init-admin
   if ($LASTEXITCODE -eq 0) { Start-Service AgentExecutionAdmin }
   ```

5. From a regular terminal under the account that runs Codex, run `& "$env:ProgramFiles\AgentExecution\AgentExecution.exe" status` to confirm that the service is reachable and the connection starts unauthorized. Add the following to your Codex configuration and adjust the path to your bridge directory.

   ```toml
   [mcp_servers.agent_execution]
   command = 'C:\Tools\AgentExecution.Bridge\AgentExecution.Bridge.exe'
   ```

   If you are upgrading from the combined executable, remove `args = ['bridge']` and restart Codex.

## Run commands

Call `host_auth(otp)` with a code from the standard authenticator entry. Then call `host_run(command)` on the same connection to run a command as LocalService. Use `host_status()` to check the connection and `host_release()` to end authorization early.

When elevated execution is enabled, call `host_run_admin(command, otp)` on the authorized connection with a fresh code from the administrator entry. Each administrator code authorizes one command as SYSTEM and is consumed even if PowerShell fails to start.

## Execution and approval boundaries

- The standard service uses its enabled service SID to access the pairing directory. It starts PowerShell under a restricted LocalService token with that SID marked deny-only and privileges removed except for traversal. The service protects its process and primary token against access through shared LocalService ownership. Grant access to working directories separately. A failure to create the restricted process fails the call.
- The MCP harness is responsible for showing the complete final SYSTEM command, obtaining approval for that exact command and requesting fresh approval after any edit. Mask the OTP in approval displays. The administrator OTP is single-use and independent of command text. SYSTEM commands retain full machine access, including both pairing stores.
- Each call gets a separate Windows Job Object. When PowerShell exits, including with a nonzero exit code, the service terminates remaining job members before returning output. Wait for any required child work inside the command. The 30-second execution deadline and service shutdown trigger the same cleanup. The service allows three seconds to verify cleanup and drain output. A failed cleanup returns `RESULT_UNKNOWN`. Closing the last job handle also terminates members if the service exits unexpectedly. External services can start work outside the job. File and system changes persist.
- An unauthorized pipe waits up to 15 seconds for the first byte of each request. Authorized connections can idle until the original grant expires. After the first byte, each frame has five seconds to arrive. The bridge checks for a closed pipe before submitting a request and reconnects without carrying over authorization. A command admitted before expiry may finish after expiry.
- Choose a dedicated local directory under a trusted parent. Setup checks the installation target and protects its root before stopping the services and copying files. It applies a fixed ACL to the installed tree before registration. Administrators own the installation. Administrators and SYSTEM have full control. LocalService and Users have read/execute access.
- Each service stores one `auth.bin` under its own directory in `%ProgramData%` (`AgentExecution` or `AgentExecutionAdmin`). Only SYSTEM, Administrators and the corresponding service SID should have access. Setup sets the directory ACL. Enrollment checks the directory and refuses to overwrite an existing file. At startup the service checks the directory and file permissions, then opens the file for reading and writing. Keep both stores separate from the installation tree.
- The service loads its machine-scoped DPAPI blob once. It serializes verification on a process-local lock, overwrites and flushes the file before accepting an OTP, and persists the last consumed step, failure count and cooldown across normal restarts. A write failure blocks new authentication until restart. Existing grants retain their original expiry.
- Updates are in place. Sudden power loss can corrupt or roll back the file. There is no automatic recovery. If data is suspect, stop the affected service, verify the directory permissions and move its `auth.bin` to protected administrator-only storage. Run `init` or `init-admin` again, replace the authenticator entry and start the service. Restoring an older copy can restore stale OTP state.
- Idle timeouts reclaim slots when a bridge leaves a pipe open without sending requests. They do not limit the lifetime of an active client.

## Verification

From the repository root with Node.js and the build prerequisites installed, run the following in PowerShell.

```powershell
dotnet publish AgentExecution -c Release -o bin/check-server
dotnet build AgentExecution.Bridge -c Release -o bin/check-bridge
npm ci --prefix AgentExecution
powershell.exe -NoProfile -ExecutionPolicy Bypass -File Setup/verify.ps1
node AgentExecution/verify.mjs bin/check-server/AgentExecution.exe bin/check-bridge/AgentExecution.Bridge.exe
```

Run the setup check from an elevated shell to include ACL creation in a temporary directory under Program Files. It skips this step in an ordinary shell.

Set `$env:VERIFY_EXPIRY = '1'` for the five-minute expiry case. The tests use temporary pairing data and interactive test processes. They exercise binary enrollment, restart and cooldown behavior, corrupt file rejection, job cleanup and standard privilege reduction. Production service SIDs, installed ACLs and SYSTEM execution require a Windows service installation. On a disposable Windows host, verify a fresh installation and upgrade, then check the standard command token with `whoami /all`, confirm the service SID is deny-only and verify access to the pairing store is denied. Confirm a separately approved administrator call runs as SYSTEM.

## Upgrades and troubleshooting

- Close the bridge before upgrading. Replace its publish directory when updating the bridge. After updating the server and completing any required re-pairing, start the selected services and restart the bridge to refresh the tool list.
- Clearing **Enable elevated execution** during an upgrade removes the administrator service and preserves its pairing data. Uninstalling from Windows **Installed apps** also preserves pairing data.
- When migrating from HostDiagnostics, manage the old `CodexSBDiagnostics` service separately. Check its executable path before stopping it and pair the new service.
- If the bridge or server reports a Service Control Manager (SCM) query error, use the Windows error code to check access permissions and the SCM state.
- If a command returns `RESULT_UNKNOWN`, check whether the process ran and what it changed before retrying.

# Run with Windows PowerShell, which also runs Service.ps1 during installation.
$ErrorActionPreference = 'Stop'
$script = Join-Path $PSScriptRoot 'Service.ps1'

function Assert-RejectedDirectory([string]$Path, [string]$Message) {
    try {
        & $script Protect (Join-Path $Path 'AgentExecution.exe')
    } catch {
        if ($_.Exception.Message -match $Message) { return }
        throw
    }
    throw "Unexpectedly accepted directory: $Path"
}

$data = [Environment]::GetFolderPath('CommonApplicationData')
Assert-RejectedDirectory (Join-Path $data 'AgentExecution') '^Choose an installation directory outside'
Assert-RejectedDirectory (Join-Path $data 'AgentExecutionAdmin') '^Choose an installation directory outside'
Write-Output 'PASS: rejected pairing directories as installation targets'

$scratch = Join-Path ([IO.Path]::GetTempPath()) ("AgentExecution-Test-" + [guid]::NewGuid())
try {
    [void][IO.Directory]::CreateDirectory($scratch)
    $probe = New-Item -ItemType File -Path (Join-Path $scratch 'sample.txt')
    $before = (Get-Acl -LiteralPath $probe.FullName).Sddl
    Assert-RejectedDirectory $scratch '^(Untrusted |Select an empty directory|Unexpected reparse point)'
    if ($before -ne (Get-Acl -LiteralPath $probe.FullName).Sddl) {
        throw 'Rejected install changed file permissions.'
    }
    Write-Output 'PASS: rejected unrelated populated directory without changing its file ACL'
    try {
        & $script Install $probe.FullName
        throw 'Install accepted an invalid filename.'
    } catch {
        if ($_.Exception.Message -notmatch '^Install requires') { throw }
    }
    if ($before -ne (Get-Acl -LiteralPath $probe.FullName).Sddl) {
        throw 'Rejected Install changed file permissions.'
    }
    Write-Output 'PASS: invalid executable rejected before ACL updates'
} finally {
    [IO.File]::Delete((Join-Path $scratch 'sample.txt'))
    [IO.Directory]::Delete($scratch)
}

$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Output 'SKIP: ACL creation requires an elevated Windows PowerShell session'
    return
}

$directory = Join-Path $env:ProgramFiles ("AgentExecution-Test-" + [guid]::NewGuid())
try {
    & $script Protect (Join-Path $directory 'AgentExecution.exe')
    & $script Protect (Join-Path $directory 'AgentExecution.exe')
    $file = New-Item -ItemType File -Path (Join-Path $directory 'sample.txt')
    foreach ($path in $directory, $file.FullName) {
        $acl = Get-Acl -LiteralPath $path
        if ($path -eq $directory -and $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne 'S-1-5-32-544') {
            throw "Unexpected owner: $path"
        }
        $rules = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
        if ($rules.Count -ne 4) { throw "Unexpected rule count: $path" }
        foreach ($rule in $rules) {
            $sid = $rule.IdentityReference.Value
            if ($sid -in 'S-1-5-32-544', 'S-1-5-18') {
                if ($rule.FileSystemRights -ne 'FullControl') { throw "Missing full control: $sid" }
            } elseif ($sid -in 'S-1-5-19', 'S-1-5-32-545') {
                if ($rule.FileSystemRights -ne [Security.AccessControl.FileSystemRights]'ReadAndExecute,Synchronize') {
                    throw "Unexpected read/execute permissions: $sid"
                }
            } else { throw "Unexpected SID: $sid" }
        }
    }
    Assert-RejectedDirectory $directory '^Select an empty directory'
    Write-Output 'PASS: dedicated directory and inherited file ACLs'
} finally {
    if (Test-Path -LiteralPath (Join-Path $directory 'sample.txt')) {
        Remove-Item -LiteralPath (Join-Path $directory 'sample.txt')
    }
    if (Test-Path -LiteralPath $directory) { [IO.Directory]::Delete($directory) }
}

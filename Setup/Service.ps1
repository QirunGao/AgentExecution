param(
    [Parameter(Mandatory, Position=0)]
    [ValidateSet('Protect', 'Stop', 'Install', 'Remove')]
    [string]$Action,
    [Parameter(Position=1)]
    [string]$Executable,
    [switch]$EnableAdmin
)

$ErrorActionPreference = 'Stop'

$systemOwners = @('S-1-5-18', 'S-1-5-32-544')
$installationOwners = $systemOwners + 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464' # TrustedInstaller
$dataRoot = [Environment]::GetFolderPath('CommonApplicationData')

function Assert-NoLink([IO.FileSystemInfo]$Item) {
    if ($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Unexpected reparse point: $Item"
    }
    if ($Item -is [IO.FileInfo] -and (Get-Item -Force -LiteralPath $Item.FullName).LinkType -eq 'HardLink') {
        throw "Unexpected hard link: $Item"
    }
}

function Assert-InstallationItem([IO.FileSystemInfo]$Item, [switch]$Ancestor) {
    Assert-NoLink $Item
    $acl = Get-Acl -LiteralPath $Item.FullName
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $installationOwners) {
        throw "Untrusted owner: $Item"
    }
    $unsafe = [Security.AccessControl.FileSystemRights]'Delete,DeleteSubdirectoriesAndFiles,ChangePermissions,TakeOwnership'
    if (!$Ancestor) { $unsafe = $unsafe -bor [Security.AccessControl.FileSystemRights]::Write }
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $installationOwners -and
            ($rule.FileSystemRights -band $unsafe) -and
            !($Ancestor -and ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly))) {
            throw "Untrusted write or replacement permissions: $Item"
        }
    }
}

function Assert-InstallationTree([IO.DirectoryInfo]$Directory) {
    foreach ($child in $Directory.EnumerateFileSystemInfos()) {
        Assert-InstallationItem $child
        if ($child -is [IO.DirectoryInfo]) { Assert-InstallationTree $child }
    }
}

function Assert-TrustedParents([IO.DirectoryInfo]$Directory) {
    if (!$Directory.Parent -or $Directory.FullName.StartsWith('\\')) {
        throw 'Choose a dedicated local installation directory.'
    }
    for ($parent = $Directory.Parent; $parent; $parent = $parent.Parent) {
        if (Test-Path -LiteralPath $parent.FullName) { Assert-InstallationItem $parent -Ancestor }
    }
}

function Assert-PairingDirectory([IO.DirectoryInfo]$Directory, [string]$ServiceSid) {
    $trusted = $systemOwners + $ServiceSid
    $file = [IO.FileInfo]::new((Join-Path $directory.FullName 'auth.bin'))
    foreach ($item in $directory, $file) {
        if (!$item.Exists) { continue }
        Assert-NoLink $item
        $acl = Get-Acl -LiteralPath $item.FullName
        if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) {
            throw "Untrusted pairing owner: $item"
        }
        foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $trusted) {
                throw "Untrusted pairing permissions: $item"
            }
        }
    }
}

function New-InstallationAcl([bool]$IsDirectory) {
    $acl = if ($IsDirectory) { [Security.AccessControl.DirectorySecurity]::new() }
           else { [Security.AccessControl.FileSecurity]::new() }
    $sddl = 'O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FRFX;;;LS)(A;OICI;FRFX;;;BU)'
    if (!$IsDirectory) { $sddl = $sddl.Replace('OICI', '') }
    $acl.SetSecurityDescriptorSddlForm($sddl, [Security.AccessControl.AccessControlSections]'Owner,Access')
    return $acl
}

function Set-InstallationTree([IO.FileSystemInfo]$Item) {
    Assert-NoLink $Item
    $Item.SetAccessControl((New-InstallationAcl ($Item -is [IO.DirectoryInfo])))
    if ($Item -is [IO.DirectoryInfo]) {
        foreach ($child in $Item.EnumerateFileSystemInfos()) { Set-InstallationTree $child }
    }
}

if ($Action -eq 'Install') {
    $program = Get-Item -LiteralPath $Executable
    if ($program -isnot [IO.FileInfo] -or $program.Name -ne 'AgentExecution.exe') {
        throw 'Install requires the path to AgentExecution.exe.'
    }
    $Executable = $program.FullName
}

if ($Action -in 'Protect','Install') {
    $directory = [IO.FileInfo]::new($Executable).Directory
    Assert-TrustedParents $directory
    foreach ($name in 'AgentExecution','AgentExecutionAdmin') {
        $data = Join-Path $dataRoot $name
        if ($directory.FullName -eq $data -or $directory.FullName.StartsWith("$data\", [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Choose an installation directory outside the pairing stores.'
        }
    }

    if ($Action -eq 'Protect') {
        if ($directory.Exists) {
            Assert-InstallationItem $directory
            if ($directory.EnumerateFileSystemInfos() | Select-Object -First 1) {
                $key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AgentExecution_is1'
                $previous = Get-ItemPropertyValue -LiteralPath $key -Name InstallLocation -ErrorAction SilentlyContinue
                if (!$previous -or $previous.TrimEnd('\') -ne $directory.FullName) {
                    throw 'Select an empty directory or the registered AgentExecution installation.'
                }
                Assert-InstallationTree $directory
            }
        }
        $acl = New-InstallationAcl $true
        if ($directory.Exists) { $directory.SetAccessControl($acl) }
        else { $directory.Create($acl) }
        return
    }

    # Install can also be called directly. Require the protected root before recursion.
    Assert-InstallationItem $directory
    Set-InstallationTree $directory
}

function Invoke-ServiceControl([string]$Arguments) {
    $start = [Diagnostics.ProcessStartInfo]::new("$env:SystemRoot\System32\sc.exe", $Arguments)
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $process = [Diagnostics.Process]::Start($start)
    try {
        if (!$process.WaitForExit(15000)) {
            $process.Kill()
            throw "sc.exe timed out: $Arguments"
        }
        if ($process.ExitCode) { throw "sc.exe failed ($($process.ExitCode)): $Arguments" }
    }
    finally { $process.Dispose() }
}

function Set-ServiceDirectory([string]$Name) {
    $data = Join-Path $dataRoot $Name
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $admins = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    $acl.SetOwner($admins)
    foreach ($sid in $admins, $system) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
    }
    $sid = [Security.Principal.NTAccount]::new("NT SERVICE\$Name").Translate([Security.Principal.SecurityIdentifier])
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $sid, 'Modify', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
    $directory = [IO.DirectoryInfo]::new($data)
    Assert-TrustedParents $directory
    if (!$directory.Exists) { $directory.Create($acl) }
    else {
        Assert-PairingDirectory $directory $sid.Value
        $directory.SetAccessControl($acl)
    }
}

$standard = @{ Name = 'AgentExecution'; Mode = 'serve'; Account = 'NT AUTHORITY\LocalService'; Display = 'Agent Execution' }
$admin = @{ Name = 'AgentExecutionAdmin'; Mode = 'serve-admin'; Account = 'LocalSystem'; Display = 'Agent Execution Admin' }
$created = @()
try {
    foreach ($role in $standard, $admin) {
        $name = $role.Name
        try { $service = Get-Service -Name $name }
        catch {
            if ($_.FullyQualifiedErrorId -notlike 'NoServiceFoundForGivenName,*') { throw }
            $service = $null
        }
        $operation = $Action
        if ($Action -eq 'Install' -and $name -eq $admin.Name -and !$EnableAdmin) {
            $operation = 'Remove'
        }
        if ($service) {
            try {
                $image = Get-ItemPropertyValue "HKLM:\SYSTEM\CurrentControlSet\Services\$name" ImagePath
                if ($image -notlike "*\AgentExecution.exe`" $($role.Mode)") {
                    throw "The service name $name is already in use by another application."
                }
                if ($operation -in 'Stop', 'Remove' -and $service.Status -ne 'Stopped') {
                    $service.Stop()
                    $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(35))
                }
            }
            finally { $service.Dispose() }
            if ($operation -eq 'Remove') { Invoke-ServiceControl "delete $name" }
        }
        if ($operation -ne 'Install') { continue }

        # Keep quotes around the executable in the SCM command line.
        $settings = 'binPath= "\"{0}\" {1}" obj= "{2}"' -f $Executable, $role.Mode, $role.Account
        if (!$service) {
            Invoke-ServiceControl ('create {0} {1} start= demand DisplayName= "{2}"' -f $name, $settings, $role.Display)
            $created += $name
        }
        Invoke-ServiceControl "sidtype $name unrestricted"
        Set-ServiceDirectory $name
        Invoke-ServiceControl "config $name $settings start= auto"
    }
}
catch {
    foreach ($name in $created) {
        try { Invoke-ServiceControl "delete $name" }
        catch { Write-Warning "Rollback failed for $name. $_" }
    }
    throw
}

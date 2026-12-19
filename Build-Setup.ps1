#requires -Version 7.0
param([string]$Compiler)

$ErrorActionPreference = 'Stop'
if (!$Compiler) {
    $Compiler = (Get-Command ISCC.exe -ErrorAction SilentlyContinue).Source
    if (!$Compiler) {
        $Compiler = @(
            "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
            "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe"
        ) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    }
}
if (!$Compiler) { throw 'Install Inno Setup 6 or specify -Compiler <path to ISCC.exe>.' }

$project = Join-Path $PSScriptRoot 'AgentExecution'
$payload = Join-Path $PSScriptRoot "bin/payload-$([guid]::NewGuid())"
try {
    dotnet restore $project --locked-mode
    if ($LASTEXITCODE) { throw 'Application restore failed.' }
    dotnet publish $project --no-restore -c Release -o $payload
    if ($LASTEXITCODE) { throw 'Application publish failed.' }
    & $Compiler /Qp "/DPayload=$payload" (Join-Path $PSScriptRoot 'Setup/AgentExecution.iss')
    if ($LASTEXITCODE) { throw 'Installer compilation failed.' }
}
finally {
    if (Test-Path -LiteralPath $payload) {
        Remove-Item -LiteralPath $payload -Recurse -Force
    }
}

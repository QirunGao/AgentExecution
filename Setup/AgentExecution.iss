[Setup]
AppId=AgentExecution
AppName=AgentExecution
AppVersion={#GetVersionNumbersString(Payload + "\AgentExecution.exe")}
DefaultDirName={autopf}\AgentExecution
DisableDirPage=no
DirExistsWarning=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
WizardStyle=modern
OutputDir=..\bin\installer
OutputBaseFilename=AgentExecutionSetup
Compression=lzma2
SolidCompression=yes
UninstallDisplayIcon={app}\AgentExecution.exe

[Files]
Source: "Service.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Payload}\*"; DestDir: "{app}"; Excludes: "PowerShell\*,*.pdb,AgentExecution.exe"; Flags: ignoreversion recursesubdirs
Source: "{#Payload}\PowerShell\*"; DestDir: "{app}\PowerShell"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#Payload}\AgentExecution.exe"; DestDir: "{app}"; Flags: ignoreversion; AfterInstall: RegisterService

[Code]
var
  AdminPage: TInputOptionWizardPage;

procedure InitializeWizard;
begin
  AdminPage := CreateInputOptionPage(wpSelectDir, 'Optional elevated execution',
    'Standard commands always run as LocalService.',
    'Enable a separate LocalSystem service for host_run_admin. Each SYSTEM command ' +
    'requires normal authorization and a fresh code from the admin authenticator.' + #13#10#13#10 +
    'Leave unchecked to install only the standard service or remove the admin service ' +
    'on upgrade. Existing pairing data is retained.',
    False, False);
  AdminPage.Add('Enable elevated execution (AgentExecutionAdmin)');
  AdminPage.Values[0] := False;
end;

function ServiceAction(Action: String): String;
var
  Script, Params: String;
  Code: Integer;
  Output: TExecOutput;
begin
  if IsUninstaller then
    Script := ExpandConstant('{app}\Service.ps1')
  else
    Script := ExpandConstant('{tmp}\Service.ps1');
  Params := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' +
    Script + '" ' + Action + ' "' + ExpandConstant('{app}\AgentExecution.exe') + '"';
  if Action = 'Install' then
    if AdminPage.Values[0] then Params := Params + ' -EnableAdmin';
  Result := '';
  if not ExecAndCaptureOutput(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    Params, '', SW_HIDE, ewWaitUntilTerminated, Code, Output) or (Code <> 0) then
  begin
    Result := Format('Service %s failed (%d).', [Action, Code]);
    if GetArrayLength(Output.StdErr) > 0 then
      Result := Result + #13#10 + Output.StdErr[0];
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  ExtractTemporaryFile('Service.ps1');
  Result := ServiceAction('Protect');
  if Result = '' then Result := ServiceAction('Stop');
end;

procedure RegisterService;
var
  Error: String;
begin
  Error := ServiceAction('Install');
  if Error <> '' then RaiseException(Error);
end;

procedure CurUninstallStepChanged(Step: TUninstallStep);
var
  Error: String;
begin
  if Step = usUninstall then
  begin
    Error := ServiceAction('Remove');
    if Error <> '' then RaiseException(Error);
  end;
end;

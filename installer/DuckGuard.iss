; DuckGuard Inno Setup script — base installer (selectable directory, program files copy)
; English, minimal comments

#ifndef AppVersion
  #define AppVersion GetFileVersion("..\src\DuckGuard.App\bin\Release\net8.0-windows\DuckGuard.exe")
  #if AppVersion == "" || AppVersion == "0.0.0.0"
    #define AppVersion "0.5.0"
  #endif
#endif

[Setup]
AppId={{8E9A9B2C-3F4D-4A5B-9C6D-1E2F3A4B5C6D}
AppName=DuckGuard
AppVersion={#AppVersion}
AppVerName=DuckGuard {#AppVersion}
AppPublisher=DuckGuard
AppPublisherURL=https://github.com/mistr-kebab/DuckGuard
DefaultDirName={autopf}\DuckGuard
DisableDirPage=no
DefaultGroupName=DuckGuard
DisableProgramGroupPage=yes
PrivilegesRequired=admin
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesInstallIn64BitMode=x64
OutputDir=..\dist
OutputBaseFilename=DuckGuard-Setup-{#AppVersion}
Compression=lzma
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\DuckGuard.exe
AllowNoIcons=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "autostart"; Description: "Start DuckGuard automatically with Windows"; GroupDescription: "Startup"

[Files]
; Program files — prefer dotnet publish output, fallback to bin\Release
Source: "..\src\DuckGuard.App\bin\Release\net8.0-windows\publish\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs; Permissions: everyone-readexec; Check: PublishExists
Source: "..\src\DuckGuard.App\bin\Release\net8.0-windows\DuckGuard.exe"; DestDir: "{app}"; Flags: ignoreversion; Permissions: everyone-readexec; Check: not PublishExists
Source: "..\src\DuckGuard.App\bin\Release\net8.0-windows\DuckGuard.dll"; DestDir: "{app}"; Flags: ignoreversion; Check: not PublishExists
Source: "..\src\DuckGuard.App\bin\Release\net8.0-windows\*.json"; DestDir: "{app}"; Flags: ignoreversion; Check: not PublishExists
Source: "..\src\DuckGuard.App\bin\Release\net8.0-windows\*.dll"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist; Check: not PublishExists
; Config templates — never overwrite existing user data on update (onlyifdoesntexist)
Source: "..\config\whitelist.example.json"; DestDir: "{app}\config"; Flags: onlyifdoesntexist; Permissions: users-modify
Source: "..\config\detection-rules.example.json"; DestDir: "{app}\config"; Flags: onlyifdoesntexist; Permissions: users-modify
Source: "..\config\whitelist.example.json"; DestDir: "{app}\config"; DestName: "whitelist.json"; Flags: onlyifdoesntexist; Permissions: users-modify
Source: "..\config\detection-rules.example.json"; DestDir: "{app}\config"; DestName: "detection-rules.json"; Flags: onlyifdoesntexist; Permissions: users-modify
; Blocked devices — persist across updates, never overwrite (skip if source not present at compile time)
Source: "..\config\blocked-devices.json"; DestDir: "{app}\config"; Flags: onlyifdoesntexist skipifsourcedoesntexist; Permissions: users-modify
Source: "..\config\blocked-devices.example.json"; DestDir: "{app}\config"; Flags: onlyifdoesntexist skipifsourcedoesntexist; Permissions: users-modify

[Dirs]
Name: "{app}\config"; Permissions: users-modify
Name: "{app}\logs"; Permissions: users-modify

[Registry]
; Autostart — same HKCU Run key as Dashboard toggle (uninsdeletevalue removes on uninstall)
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "DuckGuard"; ValueData: """{app}\DuckGuard.exe"""; Flags: uninsdeletevalue; Tasks: autostart

[Icons]
Name: "{autoprograms}\DuckGuard\DuckGuard"; Filename: "{app}\DuckGuard.exe"; WorkingDir: "{app}"; IconFilename: "{app}\DuckGuard.exe"
Name: "{autoprograms}\DuckGuard\Uninstall DuckGuard"; Filename: "{uninstallexe}"
Name: "{autodesktop}\DuckGuard"; Filename: "{app}\DuckGuard.exe"; Tasks: desktopicon; WorkingDir: "{app}"; IconFilename: "{app}\DuckGuard.exe"

[UninstallDelete]
; Explicit program files — never config/logs (handled via Code prompt)
Type: files; Name: "{app}\DuckGuard.exe"
Type: files; Name: "{app}\DuckGuard.dll"
Type: files; Name: "{app}\DuckGuard.deps.json"
Type: files; Name: "{app}\DuckGuard.runtimeconfig.json"
Type: files; Name: "{app}\*.dll"
Type: filesandordirs; Name: "{app}\runtimes"

[Run]
Filename: "{app}\DuckGuard.exe"; Description: "{cm:LaunchProgram,DuckGuard}"; Flags: nowait postinstall skipifsilent

[Code]
var
  ShouldDeleteUserData: Boolean;

function PublishExists: Boolean;
begin
  Result := DirExists(ExpandConstant('{src}\..\src\DuckGuard.App\bin\Release\net8.0-windows\publish'));
end;

function HasBlockedDevices: Boolean;
var
  Path, Content: AnsiString;
begin
  Result := False;
  Path := ExpandConstant('{app}\config\blocked-devices.json');
  if not FileExists(Path) then Exit;
  if LoadStringFromFile(Path, Content) then
  begin
    if Length(Content) < 10 then Exit;
    if (Pos('ContainerId', Content) > 0) or (Pos('Vid', Content) > 0) or (Pos('vid', Content) > 0) then
      Result := True
    else if Length(Content) > 20 then
      Result := True;
  end;
end;

function InitializeUninstall(): Boolean;
var
  Res: Integer;
begin
  ShouldDeleteUserData := False;
  Result := True;

  // 1) Warning if blocked devices exist — must re-enable manually after uninstall
  if HasBlockedDevices then
  begin
    MsgBox('DuckGuard currently has blocked USB devices. After uninstalling, these devices may need to be manually re-enabled via Windows Device Manager.', mbInformation, MB_OK);
  end;

  // 2) Ask about user data — default focus on No (MB_DEFBUTTON2)
  Res := MsgBox('Also remove configuration and logs?' + #13#10 + #13#10 + 'Config: {app}\config\' + #13#10 + 'Logs: {app}\logs\' + #13#10 + #13#10 + 'Choose No to keep your whitelist, detection rules and logs.', mbConfirmation, MB_YESNO or MB_DEFBUTTON2);
  if Res = IDYES then
    ShouldDeleteUserData := True
  else
    ShouldDeleteUserData := False;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
  begin
    if ShouldDeleteUserData then
    begin
      DelTree(ExpandConstant('{app}\config'), True, True, True);
      DelTree(ExpandConstant('{app}\logs'), True, True, True);
      // Remove app dir if empty after user data deletion
      RemoveDir(ExpandConstant('{app}'));
    end;
  end;
end;

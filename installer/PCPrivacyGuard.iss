; PC Privacy Guard — Windows One-Click Installer (Inno Setup 6)
; Per-user install (%LOCALAPPDATA%\Programs\PCPrivacyGuard) so no UAC prompt is required
; and the runtime data/ folder stays writable while preserving existing guard_data.db on upgrade.

#ifndef MyAppVersion
  #define MyAppVersion "1.2.0"
#endif

#define MyAppName "PC Privacy Guard"
#define MyAppPublisher "kangyou04"
#define MyAppURL "https://github.com/kangyou04/pc-privacy-guard"
#define MyAppExeName "PCPrivacyGuard.exe"

[Setup]
AppId={{8E9F4A1C-4B73-4F2A-9D5E-1C6A8B2E7F10}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={autopf}\PCPrivacyGuard
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
LicenseFile=..\LICENSE
SetupIconFile=..\assets\pc_privacy_guard.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName}
OutputDir=..\dist
OutputBaseFilename=PCPrivacyGuard-Setup
Compression=lzma2/ultra64
LZMAUseSeparateProcess=yes
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
#if FileExists(AddBackslash(CompilerPath) + "Languages\Korean.isl")
Name: "korean"; MessagesFile: "compiler:Languages\Korean.isl"
#endif
#if FileExists(AddBackslash(CompilerPath) + "Languages\Japanese.isl")
Name: "japanese"; MessagesFile: "compiler:Languages\Japanese.isl"
#endif
#if FileExists(AddBackslash(CompilerPath) + "Languages\Spanish.isl")
Name: "spanish"; MessagesFile: "compiler:Languages\Spanish.isl"
#endif
#if FileExists(AddBackslash(CompilerPath) + "Languages\ChineseSimplified.isl")
Name: "chinesesimplified"; MessagesFile: "compiler:Languages\ChineseSimplified.isl"
#endif

[CustomMessages]
english.AutoStartTask=Start PC Privacy Guard automatically when Windows starts
english.LaunchAfterInstall=Launch PC Privacy Guard now
#if FileExists(AddBackslash(CompilerPath) + "Languages\Korean.isl")
korean.AutoStartTask=Windows 시작 시 PC Privacy Guard 자동 실행
korean.LaunchAfterInstall=설치 완료 후 PC Privacy Guard 바로 실행
#endif
#if FileExists(AddBackslash(CompilerPath) + "Languages\Japanese.isl")
japanese.AutoStartTask=Windows 起動時に PC Privacy Guard を自動起動する
japanese.LaunchAfterInstall=インストール後に PC Privacy Guard を起動する
#endif
#if FileExists(AddBackslash(CompilerPath) + "Languages\Spanish.isl")
spanish.AutoStartTask=Iniciar PC Privacy Guard automáticamente con Windows
spanish.LaunchAfterInstall=Abrir PC Privacy Guard ahora
#endif
#if FileExists(AddBackslash(CompilerPath) + "Languages\ChineseSimplified.isl")
chinesesimplified.AutoStartTask=Windows 启动时自动运行 PC Privacy Guard
chinesesimplified.LaunchAfterInstall=安装完成后立即启动 PC Privacy Guard
#endif

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "autostart"; Description: "{cm:AutoStartTask}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "..\dist\PCPrivacyGuard\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "PCPrivacyGuard"; ValueData: """{app}\{#MyAppExeName}"" --no-browser --tray --widget"; Flags: uninsdeletevalue; Tasks: autostart

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchAfterInstall}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "taskkill"; Parameters: "/IM {#MyAppExeName} /F"; Flags: runhidden; RunOnceId: "StopPCPrivacyGuard"

[UninstallDelete]
Type: files; Name: "{userdesktop}\.pg_canary_aws_keys.env"
Type: files; Name: "{userdesktop}\.pg_canary_wallet_seed.txt"
Type: files; Name: "{userdocs}\.pg_canary_aws_keys.env"
Type: files; Name: "{userdocs}\.pg_canary_wallet_seed.txt"
Type: files; Name: "{%USERPROFILE}\.ssh\.pg_canary_aws_keys.env"
Type: files; Name: "{%USERPROFILE}\.ssh\.pg_canary_wallet_seed.txt"

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  // Stop any running instance cleanly before upgrading binaries
  Exec('taskkill', '/IM {#MyAppExeName} /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Result := '';
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
  begin
    // Also remove startup entry if the user enabled it from inside the dashboard
    RegDeleteValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Run', 'PCPrivacyGuard');
  end;
end;

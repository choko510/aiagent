; Inno Setup 6 script for aiagent-md unified Windows installer (x86_64 / arm64)
; Aligned with client/windows/packaging/install-user.ps1 and uninstall-user.ps1:
;   - Strictly per-user, non-admin install under %LOCALAPPDATA%\aiagent (never HKLM / UAC)
;   - Binaries installed into {app}\bin, preserving {app}\data across upgrades
;   - Auto-registers per-user Native Messaging Host (Chrome / Edge / Brave) for pre-pinned extension ID
;   - Gracefully stops running aiagent.exe, aiagent-device.exe, and aiagent-chrome-host.exe before upgrade/uninstall
;   - Cleans up HKCU Run & NativeMessagingHosts entries and optionally purges {app}\data on uninstall

#ifndef AppVersion
  #define AppVersion "0.1.0"
#endif
#ifndef ArchLabel
  #define ArchLabel "x86_64"
#endif
#ifndef ArchMode
  #define ArchMode "x64compatible"
#endif
#ifndef StageDir
  #define StageDir "..\..\dist\aiagent-windows-x86_64"
#endif
#ifndef OutputDir
  #define OutputDir "..\..\dist"
#endif
#ifndef OutputBaseFilename
  #define OutputBaseFilename "aiagent-windows-x86_64-setup"
#endif

[Setup]
AppId={{A1A6E470-510C-4D2B-9A0E-7F8B3C1D2E9F}
AppName=AI Agent
AppVersion={#AppVersion}
AppVerName=AI Agent {#AppVersion} ({#ArchLabel})
AppPublisher=choko510
AppPublisherURL=https://github.com/choko510/aiagent-md
AppSupportURL=https://github.com/choko510/aiagent-md/issues
DefaultDirName={localappdata}\aiagent
DefaultGroupName=AI Agent
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed={#ArchMode}
ArchitecturesInstallIn64BitMode={#ArchMode}
CloseApplications=yes
RestartApplications=no
OutputDir={#OutputDir}
OutputBaseFilename={#OutputBaseFilename}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\bin\aiagent.exe

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "japanese"; MessagesFile: "compiler:Languages\Japanese.isl"

[CustomMessages]
english.StartupTask=Start AI Agent Device Service automatically on sign-in (per-user)
japanese.StartupTask=Windows サインイン時に AI Agent Device Service を自動起動する（現在のユーザーのみ）
english.OpenExtFolder=Open browser extension folder (drag & drop onto chrome://extensions or edge://extensions)
japanese.OpenExtFolder=ブラウザ拡張フォルダを開く（chrome://extensions 等へドラッグ＆ドロップで追加）
english.PurgeDataPrompt=Do you also want to delete local user data (journal, enrollment, policy) in:%n%1%n%nSelect "No" to keep your data for future reinstalls.
japanese.PurgeDataPrompt=ローカルのユーザーデータ（ジャーナル・登録情報・ポリシー）も削除しますか？%n%1%n%n再インストール時にデータを引き継ぐ場合は「いいえ」を選択してください。

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "startup"; Description: "{cm:StartupTask}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Dirs]
Name: "{app}\bin"
Name: "{app}\data"
Name: "{app}\native-messaging"

[Files]
Source: "{#StageDir}\aiagent.exe"; DestDir: "{app}\bin"; Flags: ignoreversion
Source: "{#StageDir}\aiagent-device.exe"; DestDir: "{app}\bin"; Flags: ignoreversion
Source: "{#StageDir}\aiagent-chrome-host.exe"; DestDir: "{app}\bin"; Flags: ignoreversion
Source: "{#StageDir}\chrome-extension\*"; DestDir: "{app}\chrome-extension"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#StageDir}\manifest.json"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#StageDir}\sbom.cdx.json"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#StageDir}\SHA256SUMS.txt"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#StageDir}\THIRD_PARTY_LICENSES.txt"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#StageDir}\BUILD-METADATA.txt"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#StageDir}\README-WINDOWS.txt"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#StageDir}\install-user.ps1"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#StageDir}\uninstall-user.ps1"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist

[UninstallDelete]
Type: filesandordirs; Name: "{app}\native-messaging"
Type: filesandordirs; Name: "{app}\chrome-bridges"

[Icons]
Name: "{autoprograms}\AI Agent"; Filename: "{app}\bin\aiagent.exe"; WorkingDir: "{app}\bin"
Name: "{autodesktop}\AI Agent"; Filename: "{app}\bin\aiagent.exe"; WorkingDir: "{app}\bin"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "AiAgentDeviceService"; ValueData: """{app}\bin\aiagent-device.exe"" --mode headless"; Tasks: startup; Flags: uninsdeletevalue
Root: HKCU; Subkey: "Software\Google\Chrome\NativeMessagingHosts\dev.choko510.aiagent.chrome_bridge"; ValueType: string; ValueName: ""; ValueData: "{app}\native-messaging\dev.choko510.aiagent.chrome_bridge.json"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Microsoft\Edge\NativeMessagingHosts\dev.choko510.aiagent.chrome_bridge"; ValueType: string; ValueName: ""; ValueData: "{app}\native-messaging\dev.choko510.aiagent.chrome_bridge.json"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\dev.choko510.aiagent.chrome_bridge"; ValueType: string; ValueName: ""; ValueData: "{app}\native-messaging\dev.choko510.aiagent.chrome_bridge.json"; Flags: uninsdeletekey

[Run]
Filename: "{app}\bin\aiagent-chrome-host.exe"; Parameters: "--write-manifest --host-path ""{app}\bin\aiagent-chrome-host.exe"" --output ""{app}\native-messaging\dev.choko510.aiagent.chrome_bridge.json"""; Flags: runhidden waituntilterminated
Filename: "{app}\bin\aiagent.exe"; WorkingDir: "{app}\bin"; Description: "{cm:LaunchProgram,AI Agent}"; Flags: nowait postinstall skipifsilent
Filename: "explorer.exe"; Parameters: """{app}\chrome-extension"""; Description: "{cm:OpenExtFolder}"; Flags: nowait postinstall skipifsilent unchecked

[Code]
procedure StopRunningProcesses();
var
  ResultCode: Integer;
begin
  { Attempt graceful stop first for GUI, headless device daemon, and Chrome native host }
  Exec('taskkill.exe', '/IM aiagent.exe /T', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/IM aiagent-device.exe /T', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/IM aiagent-chrome-host.exe /T', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(1000);
  { Force-terminate if still running so upgrade/uninstall will not hit file locks }
  Exec('taskkill.exe', '/F /IM aiagent.exe /T', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/F /IM aiagent-device.exe /T', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/F /IM aiagent-chrome-host.exe /T', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(300);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  StopRunningProcesses();
  Result := '';
end;

function InitializeUninstall(): Boolean;
begin
  StopRunningProcesses();
  Result := True;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  DataDir: String;
  PromptText: String;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    { Clean up both current and legacy HKCU Run entries even if created by install-user.ps1 }
    RegDeleteValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Run', 'AiAgentDeviceService');
    RegDeleteValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Run', 'AiAgentDesktop');
    RegDeleteKeyIncludingSubkeys(HKCU, 'Software\Google\Chrome\NativeMessagingHosts\dev.choko510.aiagent.chrome_bridge');
    RegDeleteKeyIncludingSubkeys(HKCU, 'Software\Microsoft\Edge\NativeMessagingHosts\dev.choko510.aiagent.chrome_bridge');
    RegDeleteKeyIncludingSubkeys(HKCU, 'Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\dev.choko510.aiagent.chrome_bridge');

    DataDir := ExpandConstant('{app}\data');
    if DirExists(DataDir) and (not UninstallSilent) then
    begin
      PromptText := FmtMessage(CustomMessage('PurgeDataPrompt'), [DataDir]);
      if MsgBox(PromptText, mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
      begin
        DelTree(DataDir, True, True, True);
        RemoveDir(ExpandConstant('{app}'));
      end;
    end;
  end;
end;

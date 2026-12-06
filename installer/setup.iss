; MiroDesk by Mirotech Solutions – installer (Inno Setup 6), same pattern as OmniPrint
; Build:  ISCC.exe /DServerUrl=https://desk.example.workers.dev setup.iss
; The customer's install code is read from the downloaded file name:
;   MiroDesk_Setup_<CODE>.exe     (the cloud adds the code when serving /dl/<CODE>)
; or from the command line:  MiroDesk_Setup.exe /CODE=<CODE> /VERYSILENT   (RMM / GPO deployment)
; Installs: the agent service (inventory + watermark config), the tray (watermark, status, messages)
; and, when present in ..\rustdesk\host\, the embedded MiroDesk Host (RustDesk fork, incoming-only).

#ifndef ServerUrl
  #define ServerUrl "https://desk.example.workers.dev"
#endif
#ifndef AppVer
  #define AppVer "1.0.0"
#endif

[Setup]
AppId={{4C1E9A27-3B5D-4F80-A2C6-9E7D1B3F5A60}
AppName=MiroDesk
AppVersion={#AppVer}
AppVerName=MiroDesk {#AppVer}
AppPublisher=Mirotech Solutions
AppPublisherURL=https://mirotech.tech
DefaultDirName={autopf}\MiroDesk
DisableDirPage=yes
DisableProgramGroupPage=yes
DisableReadyPage=yes
DisableWelcomePage=yes
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=Output
OutputBaseFilename=MiroDesk_Setup
Compression=lzma2/max
SolidCompression=yes
SetupIconFile=..\agent\assets\app.ico
UninstallDisplayIcon={app}\MiroDesk.exe
UninstallDisplayName=MiroDesk – תמיכה וניהול מחשבים
WizardStyle=modern
CloseApplications=no
MinVersion=10.0

[Languages]
Name: "he"; MessagesFile: "compiler:Languages\Hebrew.isl"

[Dirs]
Name: "{commonappdata}\MiroDesk"
Name: "{commonappdata}\MiroDesk\inbox"; Permissions: users-modify

[Files]
Source: "..\agent\bin\Release\net48\MiroDesk.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\agent\bin\Release\net48\MiroDesk.exe.config"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
; embedded remote-control host (built by rustdesk/build-host.yml); optional so the agent can ship before phase 3
Source: "..\rustdesk\host\*"; DestDir: "{app}\host"; Flags: ignoreversion recursesubdirs skipifsourcedoesntexist

[Registry]
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "MiroDesk"; ValueData: """{app}\MiroDesk.exe"""; Flags: uninsdeletevalue

[Run]
Filename: "{app}\MiroDesk.exe"; Description: "הפעלת MiroDesk"; Flags: nowait postinstall runasoriginaluser skipifsilent

[UninstallRun]
Filename: "{sys}\sc.exe"; Parameters: "stop MiroDesk"; Flags: runhidden; RunOnceId: "StopSvc"
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM MiroDesk.exe"; Flags: runhidden; RunOnceId: "KillTray"
Filename: "{sys}\sc.exe"; Parameters: "delete MiroDesk"; Flags: runhidden; RunOnceId: "DelSvc"
Filename: "{app}\host\MiroDeskHost.exe"; Parameters: "--uninstall-service"; Flags: runhidden skipifdoesntexist; RunOnceId: "DelHost"

[UninstallDelete]
Type: filesandordirs; Name: "{commonappdata}\MiroDesk"

[Code]
var
  Code: string;
  CodePage: TInputQueryWizardPage;

function IsValidCode(s: string): Boolean;
var i: Integer; c: Char;
begin
  Result := False;
  if (Length(s) <> 20) or (s[1] <> 'M') then exit;
  for i := 2 to 20 do begin
    c := s[i];
    if not (((c >= 'a') and (c <= 'z')) or ((c >= '0') and (c <= '9'))) then exit;
  end;
  Result := True;
end;

function CodeFromFileName(): string;
var s: string; p: Integer;
begin
  Result := '';
  s := ExtractFileName(ExpandConstant('{srcexe}'));
  p := Pos('_Setup_', s);
  if p > 0 then begin
    s := Copy(s, p + 7, 20);
    if IsValidCode(s) then Result := s;
  end;
end;

function HasExistingConfig(): Boolean;
begin
  Result := FileExists(ExpandConstant('{commonappdata}\MiroDesk\config.json'));
end;

procedure InitializeWizard();
begin
  Code := Trim(ExpandConstant('{param:CODE|}'));
  if not IsValidCode(Code) then Code := CodeFromFileName();
  CodePage := CreateInputQueryPage(wpWelcome, 'קוד התקנה', 'לא זוהה קוד התקנה בשם הקובץ',
    'הזינו את קוד ההתקנה שמופיע בדף ההורדה (20 תווים, מתחיל באות M):');
  CodePage.Add('קוד:', False);
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := (PageID = CodePage.ID) and ((Code <> '') or HasExistingConfig());
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if CurPageID = CodePage.ID then begin
    Code := Trim(CodePage.Values[0]);
    if not IsValidCode(Code) then begin
      MsgBox('הקוד לא תקין. העתיקו אותו בדיוק כפי שמופיע בדף ההורדה.', mbError, MB_OK);
      Result := False;
    end;
  end;
end;

function Sc(params: string): Integer;
var rc: Integer;
begin
  Exec(ExpandConstant('{sys}\sc.exe'), params, '', SW_HIDE, ewWaitUntilTerminated, rc);
  Result := rc;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var rc: Integer; exe, host: string;
begin
  if CurStep = ssInstall then begin
    Sc('stop MiroDesk');
    Sleep(1500);
    Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM MiroDesk.exe', '', SW_HIDE, ewWaitUntilTerminated, rc);
  end;
  if CurStep = ssPostInstall then begin
    exe := ExpandConstant('{app}\MiroDesk.exe');
    if Code <> '' then
      Exec(exe, '--configure ' + Code + ' {#ServerUrl}', '', SW_HIDE, ewWaitUntilTerminated, rc);
    // embedded remote-control host runs as its own service (RustDesk's standard service mode)
    host := ExpandConstant('{app}\host\MiroDeskHost.exe');
    if FileExists(host) then
      Exec(host, '--install-service', ExpandConstant('{app}\host'), SW_HIDE, ewWaitUntilTerminated, rc);
    if Sc('create MiroDesk binPath= "\"' + exe + '\" --service" start= auto DisplayName= "MiroDesk"') <> 0 then
      Sc('config MiroDesk binPath= "\"' + exe + '\" --service" start= auto DisplayName= "MiroDesk"');
    Sc('description MiroDesk "MiroDesk - computer inventory, monitoring and remote support"');
    Sc('failure MiroDesk reset= 86400 actions= restart/60000/restart/60000/restart/60000');
    Sc('start MiroDesk');
  end;
end;

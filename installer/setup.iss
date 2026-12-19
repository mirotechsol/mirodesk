; MiroDesk by Mirotech Solutions – installer (Inno Setup 6), same pattern as OmniPrint
; Build:  ISCC.exe /DServerUrl=https://desk.example.workers.dev setup.iss
; The customer's install code is read from the downloaded file name:
;   MiroDesk_Setup_<CODE>.exe     (the cloud adds the code when serving /dl/<CODE>)
; or from the command line:  MiroDesk_Setup.exe /CODE=<CODE> /NAME="מחשב קבלה" /VERYSILENT   (RMM / GPO deployment)
; The computer name typed on the name page (Hebrew is fine) is how the PC appears in the console.
; Uninstall protection: when the console protects the PC, uninstalling (and a manual reinstall by an administrator) needs a
; one-time code from the console (device page → "קוד הסרה"), or "allow removal" there. Silent: /UNLOCK=<code>.
; The agent's own auto-update runs this installer as SYSTEM and is never asked for a code.
; Installs: the agent service (inventory + watermark config), the tray (watermark, status, messages)
; and, when present in ..\rustdesk\host\, the embedded MiroDesk Host (RustDesk fork, incoming-only).

#ifndef ServerUrl
  #define ServerUrl "https://desk.example.workers.dev"
#endif
#ifndef AppVer
  #define AppVer "1.2.10"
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
Name: "{commonappdata}\MiroDesk\gate"; Permissions: admins-modify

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
; InitializeUninstall already had the service lift the protection and restore DNS / firewall / browser settings
Filename: "{sys}\sc.exe"; Parameters: "stop MiroDesk"; Flags: runhidden; RunOnceId: "StopSvc"
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM MiroDesk.exe"; Flags: runhidden; RunOnceId: "KillTray"
; safety net: DNS / firewall / browser settings back to normal even if the service could not do it
Filename: "{app}\MiroDesk.exe"; Parameters: "--cleanup"; Flags: runhidden waituntilterminated; RunOnceId: "Cleanup"
Filename: "{sys}\sc.exe"; Parameters: "delete MiroDesk"; Flags: runhidden; RunOnceId: "DelSvc"
Filename: "{app}\host\MiroDeskHost.exe"; Parameters: "--uninstall-service"; Flags: runhidden skipifdoesntexist; RunOnceId: "DelHost"

[UninstallDelete]
Type: filesandordirs; Name: "{commonappdata}\MiroDesk"

[Code]
var
  Code, PcName: string;
  WasInstalled: Boolean;
  CodePage, NamePage: TInputQueryWizardPage;

function IsSystemAccount(): Boolean;
begin
  Result := CompareText(GetUserNameString(), 'SYSTEM') = 0;
end;

{ small RTL dialog asking for the one-time uninstall code (works in setup and in the uninstaller) }
function AskUnlockCode(msg: string): string;
var f: TSetupForm; lbl: TNewStaticText; ed: TNewEdit; ok, cancel: TNewButton;
begin
  Result := '';
  f := CreateCustomForm(ScaleX(380), ScaleY(170), False, True);
  try
    f.Caption := 'MiroDesk – המחשב מוגן';
    lbl := TNewStaticText.Create(f); lbl.Parent := f; lbl.AutoSize := False; lbl.WordWrap := True;
    lbl.SetBounds(ScaleX(16), ScaleY(14), f.ClientWidth - ScaleX(32), ScaleY(56)); lbl.Caption := msg;
    ed := TNewEdit.Create(f); ed.Parent := f; ed.SetBounds(ScaleX(16), ScaleY(76), f.ClientWidth - ScaleX(32), ScaleY(24));
    ok := TNewButton.Create(f); ok.Parent := f; ok.Caption := 'אישור'; ok.ModalResult := mrOk; ok.Default := True;
    ok.SetBounds(f.ClientWidth - ScaleX(16 + 90), ScaleY(118), ScaleX(90), ScaleY(28));
    cancel := TNewButton.Create(f); cancel.Parent := f; cancel.Caption := 'ביטול'; cancel.ModalResult := mrCancel; cancel.Cancel := True;
    cancel.SetBounds(ScaleX(16), ScaleY(118), ScaleX(90), ScaleY(28));
    f.ActiveControl := ed;
    if f.ShowModal() = mrOk then Result := Trim(ed.Text);
  finally
    f.Free();
  end;
end;

{ asks the running service (SYSTEM) to allow 'uninstall' or 'upgrade'; True = go ahead }
function PassGate(exe, kind, action: string; uninst: Boolean): Boolean;
var rc, tries: Integer; code: string; silent: Boolean;
begin
  Result := True;
  if not FileExists(exe) then exit;
  if uninst then silent := UninstallSilent() else silent := WizardSilent();
  code := Trim(ExpandConstant('{param:UNLOCK|}'));
  tries := 0;
  while True do begin
    if not Exec(exe, '--gate ' + kind + ' ' + code, '', SW_HIDE, ewWaitUntilTerminated, rc) then rc := 0;
    if rc = 0 then exit;
    if rc = 2 then begin
      if silent then begin Result := False; exit; end;
      if MsgBox('שירות MiroDesk לא ענה. לנסות שוב?', mbError, MB_RETRYCANCEL) <> IDRETRY then begin Result := False; exit; end;
    end else begin
      if (code <> '') and (tries > 0) then MsgBox('הקוד שגוי או שפג תוקפו. בקשו קוד חדש מהתמיכה.', mbError, MB_OK);
      if silent then begin Result := False; exit; end;
      code := AskUnlockCode('המחשב מוגן מפני ' + action + ' על ידי מרכז הבקרה. הזינו את קוד ההסרה שקיבלתם מהתמיכה (6 ספרות):');
      if code = '' then begin Result := False; exit; end;
    end;
    tries := tries + 1;
  end;
end;

function InitializeSetup(): Boolean;
begin
  Result := True;
  { a manual reinstall over a protected PC needs the same permission; the agent's own update runs as SYSTEM }
  if not IsSystemAccount() then
    Result := PassGate(ExpandConstant('{autopf}\MiroDesk\MiroDesk.exe'), 'upgrade', 'התקנה מחדש', False);
end;

function InitializeUninstall(): Boolean;
begin
  Result := PassGate(ExpandConstant('{app}\MiroDesk.exe'), 'uninstall', 'הסרה', True);
  if not Result and not UninstallSilent() then MsgBox('ההסרה בוטלה. לקבלת קוד הסרה פנו לתמיכה.', mbInformation, MB_OK);
end;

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
  WasInstalled := HasExistingConfig();
  Code := Trim(ExpandConstant('{param:CODE|}'));
  if not IsValidCode(Code) then Code := CodeFromFileName();
  CodePage := CreateInputQueryPage(wpWelcome, 'קוד התקנה', 'לא זוהה קוד התקנה בשם הקובץ',
    'הזינו את קוד ההתקנה שמופיע בדף ההורדה (20 תווים, מתחיל באות M):');
  CodePage.Add('קוד:', False);
  { how the PC appears in the console – Hebrew welcome, e.g. "מחשב קבלה – דנה" }
  PcName := Trim(ExpandConstant('{param:NAME|}'));
  NamePage := CreateInputQueryPage(CodePage.ID, 'שם המחשב', 'איך המחשב יופיע במרכז הבקרה',
    'הקלידו שם ברור למחשב (אפשר בעברית), למשל: "קבלה – דנה" או "מחשב מנהל". אפשר לשנות אותו בהמשך מהקונסול.');
  NamePage.Add('שם המחשב:', False);
  if PcName <> '' then NamePage.Values[0] := PcName else NamePage.Values[0] := GetComputerNameString();
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := ((PageID = CodePage.ID) and ((Code <> '') or HasExistingConfig()))
         or ((PageID = NamePage.ID) and WasInstalled and (PcName = ''));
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
var rc: Integer; exe, host: string; lines: TArrayOfString;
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
    { the typed name goes through a UTF-8 file, so Hebrew survives the command line }
    if (PcName = '') and (not WizardSilent()) and (not WasInstalled) then PcName := Trim(NamePage.Values[0]);
    if (PcName <> '') and (not IsSystemAccount()) then begin
      SetArrayLength(lines, 1); lines[0] := PcName;
      SaveStringsToUTF8File(ExpandConstant('{commonappdata}\MiroDesk\label.txt'), lines, False);
      Exec(exe, '--label-file "' + ExpandConstant('{commonappdata}\MiroDesk\label.txt') + '"', '', SW_HIDE, ewWaitUntilTerminated, rc);
    end;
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

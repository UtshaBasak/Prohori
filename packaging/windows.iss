; SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
; Copyright (c) 2026 Utsha Basak
;
; The installer for Windows (Inno Setup 6), made by .github/workflows/app.yml:
;     ISCC /DVersion=1.2.3 packaging\windows.iss
; For all users, in a folder that only administrators may change: the app starts the background
; service that lies there behind an administrator prompt, so no program of the user may exchange it
; (ADR-0210). Not in "Prohori": that is the folder of the installed service, which clears it.

#ifndef Version
  #error "say which version: /DVersion=1.2.3"
#endif

[Setup]
AppId={{6E0B3C0F-6B0C-4C0E-9B57-0C7C3E1D9A42}
AppName=Prohori
AppVersion={#Version}
AppPublisher=Utsha Basak
AppPublisherURL=https://github.com/UtshaBasak/Prohori
AppSupportURL=https://github.com/UtshaBasak/Prohori/issues
VersionInfoVersion={#Version}
DefaultDirName={autopf}\Prohori App
DisableDirPage=yes
UsePreviousAppDir=no
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
LicenseFile=..\LICENSE
SetupIconFile=icons\prohori.ico
UninstallDisplayIcon={app}\prohori-desktop.exe
UninstallDisplayName=Prohori
OutputDir=..\packed
OutputBaseFilename=prohori-setup-windows-x64
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ChangesEnvironment=yes
CloseApplications=yes

[Tasks]
Name: desktop; Description: "Put an icon on the desktop"; Flags: unchecked
Name: terminal; Description: "For the terminal: let me start ""prohori"" from any folder"; Flags: unchecked

[InstallDelete]
; An update must not leave libraries of the version before.
Type: filesandordirs; Name: "{app}\_internal"
Type: filesandordirs; Name: "{app}\service"

[Files]
Source: "..\dist\Prohori\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion

[Icons]
Name: "{commonprograms}\Prohori"; Filename: "{app}\prohori-desktop.exe"
Name: "{commondesktop}\Prohori"; Filename: "{app}\prohori-desktop.exe"; Tasks: desktop

[Run]
Filename: "{app}\prohori-desktop.exe"; Description: "Open Prohori"; Flags: nowait postinstall skipifsilent

[Registry]
; Written by the app when somebody wants it to start with Windows; taken away with the app.
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: none; ValueName: "Prohori"; Flags: dontcreatekey uninsdeletevalue

[Code]
const
  Settings = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment';

function OpenEvent(Access: DWORD; Inherit: BOOL; Name: String): THandle;
  external 'OpenEventW@kernel32.dll stdcall';
function SetEvent(Event: THandle): BOOL;
  external 'SetEvent@kernel32.dll stdcall';
function CloseHandle(Handle: THandle): BOOL;
  external 'CloseHandle@kernel32.dll stdcall';

{ The app may wait beside the clock, where nobody thinks of it. It is asked to end, as from its menu;
  what does not hear that is left to Windows. }
procedure EndTheApp();
var
  Asked: THandle;
  Tries: Integer;
begin
  Asked := OpenEvent(2, False, 'Local\Prohori-app-quit');
  if Asked = 0 then
    exit;
  SetEvent(Asked);
  CloseHandle(Asked);
  for Tries := 1 to 100 do
  begin
    if not CheckForMutexes('Local\Prohori-app') then
      break;
    Sleep(200);
  end;
end;

{ The PATH without our folder. }
function Without(Path, Folder: String): String;
begin
  Result := ';' + Path + ';';
  StringChangeEx(Result, ';' + Folder + ';', ';', True);
  while (Length(Result) > 0) and (Result[1] = ';') do
    Delete(Result, 1, 1);
  while (Length(Result) > 0) and (Result[Length(Result)] = ';') do
    Delete(Result, Length(Result), 1);
end;

procedure ChangePath(Add: Boolean);
var
  Before, After: String;
begin
  { The PATH of the whole PC: what cannot be read is not written, and it is left alone where
    nothing of ours is to be taken out. }
  if not RegQueryStringValue(HKLM, Settings, 'Path', Before) or (Before = '') then
    exit;
  if not Add and (Pos(';' + ExpandConstant('{app}') + ';', ';' + Before + ';') = 0) then
    exit;
  After := Without(Before, ExpandConstant('{app}'));
  if Add then
  begin
    if After <> '' then
      After := After + ';';
    After := After + ExpandConstant('{app}');
  end;
  if After <> Before then
    RegWriteExpandStringValue(HKLM, Settings, 'Path', After);
end;

{ The window needs Edge WebView2, which every Windows 11 has. }
function HasWebView(): Boolean;
var
  Found: String;
begin
  Result := (RegQueryStringValue(HKLM, 'SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', Found)
    or RegQueryStringValue(HKCU, 'Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', Found))
    and (Found <> '') and (Found <> '0.0.0.0');
end;

procedure OfferWebView();
var
  Code: Integer;
begin
  if HasWebView() or WizardSilent then
    exit;
  if MsgBox('Prohori''s window needs a free part of Microsoft, Edge WebView2, which this Windows does not have yet.'
    + #13#10 + #13#10 + 'Get it from Microsoft now?', mbConfirmation, MB_YESNO) = IDYES then
    ShellExecAsOriginalUser('open', 'https://go.microsoft.com/fwlink/p/?LinkId=2124703', '', '', SW_SHOWNORMAL, ewNoWait, Code);
end;

{ Program Files gives whoever owns a file every right to it. Mostly that is the group of the
  administrators, but with Windows' question about administrators switched off it is the user. So
  the group is made the owner, and then the rights are taken from the folder above once more. The
  groups are named by their numbers: their names are translated. }
function Icacls(What: String): Boolean;
var
  Code: Integer;
begin
  Result := Exec(ExpandConstant('{sys}\icacls.exe'), '"' + ExpandConstant('{app}') + '" ' + What + ' /T /Q', '',
    SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0);
end;

procedure OnlyAdministratorsChange();
begin
  if not (Icacls('/setowner *S-1-5-32-544') and Icacls('/reset')) then
  begin
    Log('The rights of the folder could not be set.');
    SuppressibleMsgBox('Prohori is installed, but Windows did not let its folder be closed to other programs. '
      + 'Please install it again before you turn on the protection.', mbError, MB_OK, IDOK);
  end;
end;

{ /DIR=... would have the rights of that whole folder changed, whoever's files lie there. }
function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if CompareText(RemoveBackslashUnlessRoot(ExpandConstant('{app}')), ExpandConstant('{autopf}\Prohori App')) <> 0 then
    Result := 'Prohori can only be installed in its own folder, ' + ExpandConstant('{autopf}\Prohori App')
      + ', which other programs cannot change. For another place, use the portable archive.'
  else
    EndTheApp();
end;

procedure CurStepChanged(Step: TSetupStep);
begin
  if Step = ssPostInstall then
  begin
    OnlyAdministratorsChange();
    OfferWebView();
  end;
  if (Step = ssPostInstall) and WizardIsTaskSelected('terminal') then
    ChangePath(True);
end;

{ Without anybody to ask (winget, or a program that manages many PCs) the protection goes with the app:
  otherwise it would stay with nothing left to answer it or to take it off. Its own program lets go of
  what it holds first, and refuses to go if it cannot; then the app stays, too. The records are kept. }
function TakeOffProtection(): Boolean;
var
  Line: String;
  Code: Integer;
begin
  Result := False;
  if not RegQueryStringValue(HKLM, 'SYSTEM\CurrentControlSet\Services\Prohori', 'ImagePath', Line) then
    exit;
  StringChangeEx(Line, '"', '', True);
  Result := Exec(Line, '--admin uninstall', '', SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0);
  if not Result then
    Log('The protection could not be taken off (code ' + IntToStr(Code) + '), so the app stays.');
end;

{ The protection is a service of the PC. A person takes it off in the app, which says what it holds. }
function InitializeUninstall(): Boolean;
begin
  Result := True;
  if not RegKeyExists(HKLM, 'SYSTEM\CurrentControlSet\Services\Prohori') then
    exit;
  if UninstallSilent then
    Result := TakeOffProtection()
  else
    Result := MsgBox('Prohori''s protection is still on this PC and goes on without the app.' + #13#10
      + #13#10 + 'To take it off as well, press No, open Prohori, choose This PC and then '
      + '"Take it off this PC".' + #13#10 + #13#10 + 'Remove only the app now?',
      mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES;
end;

{ Settings and reports stay: whoever gives the administrator's password may be somebody else than the
  person whose they are. docs/APP.md says where they lie. }
procedure CurUninstallStepChanged(Step: TUninstallStep);
begin
  if Step = usUninstall then
    EndTheApp();
  if Step = usPostUninstall then
    ChangePath(False);
end;

; SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
; Copyright (c) 2026 Utsha Basak
;
; The installer for Windows (Inno Setup 6), made by .github/workflows/app.yml:
;     ISCC /DVersion=1.2.3 packaging\windows.iss
; For one user, without administrator rights. The background service comes along as files; the app
; switches it on after a question, behind the administrator prompt.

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
DefaultDirName={localappdata}\Programs\Prohori
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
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
Name: "{userprograms}\Prohori"; Filename: "{app}\prohori-desktop.exe"
Name: "{userdesktop}\Prohori"; Filename: "{app}\prohori-desktop.exe"; Tasks: desktop

[Run]
Filename: "{app}\prohori-desktop.exe"; Description: "Open Prohori"; Flags: nowait postinstall skipifsilent

[Code]
const
  Settings = 'Environment';

{ The user's PATH without our folder. }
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
  if not RegQueryStringValue(HKCU, Settings, 'Path', Before) then
    Before := '';
  After := Without(Before, ExpandConstant('{app}'));
  if Add then
  begin
    if After <> '' then
      After := After + ';';
    After := After + ExpandConstant('{app}');
  end;
  if After <> Before then
    RegWriteExpandStringValue(HKCU, Settings, 'Path', After);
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
    ShellExec('open', 'https://go.microsoft.com/fwlink/p/?LinkId=2124703', '', '', SW_SHOWNORMAL, ewNoWait, Code);
end;

procedure CurStepChanged(Step: TSetupStep);
begin
  if Step = ssPostInstall then
    OfferWebView();
  if (Step = ssPostInstall) and WizardIsTaskSelected('terminal') then
    ChangePath(True);
end;

{ The protection is a service of the PC. It is taken off in the app, which can let go of what it holds. }
function InitializeUninstall(): Boolean;
begin
  Result := True;
  if RegKeyExists(HKLM, 'SYSTEM\CurrentControlSet\Services\Prohori') and not UninstallSilent then
    Result := MsgBox('Prohori''s protection is still on this PC and goes on without the app.' + #13#10
      + #13#10 + 'To take it off as well, press No, open Prohori, choose This PC and then '
      + '"Take it off this PC".' + #13#10 + #13#10 + 'Remove only the app now?',
      mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES;
end;

procedure CurUninstallStepChanged(Step: TUninstallStep);
var
  Own: String;
begin
  if Step <> usPostUninstall then
    exit;
  ChangePath(False);
  Own := ExpandConstant('{localappdata}\prohori');
  if DirExists(Own) and not UninstallSilent then
    if MsgBox('Remove Prohori''s settings and your progress in the labs as well?' + #13#10 + #13#10
      + 'Your reports in the folder "Prohori reports" stay in either case.',
      mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
      DelTree(Own, True, True, True);
end;

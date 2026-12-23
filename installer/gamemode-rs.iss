#ifndef AppVersion
  #define AppVersion "0.1.0"
#endif

[Setup]
AppId={{A7E4C91B-4F32-4C8E-9E21-6C5A2D8E4F11}
AppName=gamemode-rs
AppVersion={#AppVersion}
AppPublisher=DualsFWShield
AppPublisherURL=https://github.com/DualsFWShield/DFWOptimiser
AppSupportURL=https://github.com/DualsFWShield/DFWOptimiser
DefaultDirName={autopf}\gamemode-rs
DefaultGroupName=gamemode-rs
OutputDir=..\dist
OutputBaseFilename=gamemode-rs-setup
Compression=lzma2/ultra64
SolidCompression=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
WizardStyle=modern
DisableProgramGroupPage=yes
CloseApplications=yes
UninstallDisplayIcon={app}\gamemode-rs.exe

[Languages]
Name: "french"; MessagesFile: "compiler:Languages\French.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "autostart"; Description: "Démarrer automatiquement gamemode-rs au démarrage de Windows (tâche planifiée administrateur)"
Name: "startnow"; Description: "Lancer gamemode-rs en arrière-plan à la fin de l'installation"

[Dirs]
Name: "{app}"; Permissions: users-modify

[Files]
Source: "..\target\release\gamemode-rs.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "register-startup.ps1"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Statut gamemode-rs"; Filename: "cmd.exe"; Parameters: "/k """"{app}\gamemode-rs.exe"""" --status"; WorkingDir: "{app}"
Name: "{group}\Simulation (dry-run)"; Filename: "cmd.exe"; Parameters: "/k """"{app}\gamemode-rs.exe"""" --dry-run --verbose"; WorkingDir: "{app}"
Name: "{group}\Restaurer maintenant"; Filename: "cmd.exe"; Parameters: "/k """"{app}\gamemode-rs.exe"""" --restore"; WorkingDir: "{app}"
Name: "{group}\Modifier config.json"; Filename: "notepad.exe"; Parameters: """{app}\config.json"""; WorkingDir: "{app}"
Name: "{group}\Désinstaller gamemode-rs"; Filename: "{uninstallexe}"

[Run]
Filename: "{app}\gamemode-rs.exe"; Parameters: "--init-config"; WorkingDir: "{app}"; Flags: runhidden waituntilterminated; Check: not FileExists(ExpandConstant('{app}\config.json'))
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\register-startup.ps1"" -Action Install -ExePath ""{app}\gamemode-rs.exe"""; WorkingDir: "{app}"; Flags: runhidden waituntilterminated; Tasks: autostart
Filename: "schtasks.exe"; Parameters: "/Run /TN ""gamemode-rs"""; Flags: runhidden nowait postinstall; Tasks: startnow and autostart; Description: "Démarrer gamemode-rs maintenant"
Filename: "{app}\gamemode-rs.exe"; Parameters: "--watch --hidden"; WorkingDir: "{app}"; Flags: runhidden nowait postinstall; Tasks: startnow and not autostart; Description: "Démarrer gamemode-rs maintenant"

[UninstallRun]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\register-startup.ps1"" -Action Uninstall"; RunOnceId: "RemoveStartupTask"; Flags: runhidden waituntilterminated
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""taskkill.exe /IM gamemode-rs.exe /T 2>$null; for ($i=0; $i -lt 10; $i++) {{ if (-not (Get-Process -Name gamemode-rs -ErrorAction SilentlyContinue)) {{ break }}; Start-Sleep -Milliseconds 300 }}; Stop-Process -Name gamemode-rs -Force -ErrorAction SilentlyContinue"""; RunOnceId: "StopGamemode"; Flags: runhidden waituntilterminated
Filename: "{app}\gamemode-rs.exe"; Parameters: "--restore"; WorkingDir: "{app}"; RunOnceId: "RestoreState"; Flags: runhidden waituntilterminated

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Exec('powershell.exe',
    '-NoProfile -ExecutionPolicy Bypass -Command "taskkill.exe /IM gamemode-rs.exe /T 2>$null; for ($i=0; $i -lt 10; $i++) { if (-not (Get-Process -Name gamemode-rs -ErrorAction SilentlyContinue)) { break }; Start-Sleep -Milliseconds 300 }; Stop-Process -Name gamemode-rs -Force -ErrorAction SilentlyContinue"',
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Result := '';
end;

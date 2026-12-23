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
SetupIconFile=..\assets\gamemode-rs.ico
UninstallDisplayIcon={app}\gamemode-rs.ico

[Languages]
Name: "french"; MessagesFile: "compiler:Languages\French.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "autostart"; Description: "Démarrer automatiquement gamemode-gui dans la zone de notification au démarrage de Windows (administrateur)"
Name: "startnow"; Description: "Lancer gamemode-gui à la fin de l'installation"
Name: "desktopicon"; Description: "Créer un raccourci sur le Bureau"; Flags: unchecked

[Dirs]
Name: "{app}"; Permissions: users-modify

[Files]
Source: "..\target\release\gamemode-rs.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\gamemode-gui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\assets\gamemode-rs.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\rules\Winapp2.ini"; DestDir: "{app}\rules"; Flags: ignoreversion
Source: "..\rules\Winsys.ini"; DestDir: "{app}\rules"; Flags: ignoreversion
Source: "..\rules\Winsys2.ini"; DestDir: "{app}\rules"; Flags: ignoreversion
Source: "register-startup.ps1"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\gamemode-rs"; Filename: "{app}\gamemode-gui.exe"; WorkingDir: "{app}"; IconFilename: "{app}\gamemode-rs.ico"
Name: "{group}\Statut CLI"; Filename: "cmd.exe"; Parameters: "/k """"{app}\gamemode-rs.exe"""" --status"; WorkingDir: "{app}"
Name: "{group}\Analyse temps réel CLI"; Filename: "cmd.exe"; Parameters: "/k """"{app}\gamemode-rs.exe"""" --analyze"; WorkingDir: "{app}"
Name: "{group}\Nettoyer la RAM (CLI)"; Filename: "cmd.exe"; Parameters: "/k """"{app}\gamemode-rs.exe"""" --clean-memory"; WorkingDir: "{app}"
Name: "{group}\Analyser le disque (CLI)"; Filename: "cmd.exe"; Parameters: "/k """"{app}\gamemode-rs.exe"""" --scan-disk"; WorkingDir: "{app}"
Name: "{group}\Simulation (dry-run)"; Filename: "cmd.exe"; Parameters: "/k """"{app}\gamemode-rs.exe"""" --dry-run --verbose"; WorkingDir: "{app}"
Name: "{group}\Restaurer maintenant"; Filename: "cmd.exe"; Parameters: "/k """"{app}\gamemode-rs.exe"""" --restore"; WorkingDir: "{app}"
Name: "{group}\Modifier config.json"; Filename: "notepad.exe"; Parameters: """{app}\config.json"""; WorkingDir: "{app}"
Name: "{group}\Désinstaller gamemode-rs"; Filename: "{uninstallexe}"
Name: "{autodesktop}\gamemode-rs"; Filename: "{app}\gamemode-gui.exe"; WorkingDir: "{app}"; IconFilename: "{app}\gamemode-rs.ico"; Tasks: desktopicon

[Run]
Filename: "{app}\gamemode-rs.exe"; Parameters: "--init-config"; WorkingDir: "{app}"; Flags: runhidden waituntilterminated; Check: not FileExists(ExpandConstant('{app}\config.json'))
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\register-startup.ps1"" -Action Install -ExePath ""{app}\gamemode-gui.exe"" -Arguments ""--minimized"""; WorkingDir: "{app}"; Flags: runhidden waituntilterminated; Tasks: autostart
Filename: "schtasks.exe"; Parameters: "/Run /TN ""gamemode-rs"""; Flags: runhidden nowait postinstall; Tasks: startnow and autostart; Description: "Lancer gamemode-gui en arrière-plan maintenant"
Filename: "{app}\gamemode-gui.exe"; Parameters: ""; WorkingDir: "{app}"; Flags: nowait postinstall; Tasks: startnow and not autostart; Description: "Ouvrir gamemode-gui maintenant"

[UninstallRun]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\register-startup.ps1"" -Action Uninstall"; RunOnceId: "RemoveStartupTask"; Flags: runhidden waituntilterminated
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""foreach ($n in 'gamemode-gui','gamemode-rs') {{ taskkill.exe /IM ""$n.exe"" /T 2>$null }}; for ($i=0; $i -lt 10; $i++) {{ if (-not (Get-Process -Name gamemode-gui,gamemode-rs -ErrorAction SilentlyContinue)) {{ break }}; Start-Sleep -Milliseconds 300 }}; Stop-Process -Name gamemode-gui,gamemode-rs -Force -ErrorAction SilentlyContinue"""; RunOnceId: "StopGamemode"; Flags: runhidden waituntilterminated
Filename: "{app}\gamemode-rs.exe"; Parameters: "--restore"; WorkingDir: "{app}"; RunOnceId: "RestoreState"; Flags: runhidden waituntilterminated

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Exec('powershell.exe',
    '-NoProfile -ExecutionPolicy Bypass -Command "foreach ($n in ''gamemode-gui'',''gamemode-rs'') { taskkill.exe /IM "$n.exe" /T 2>$null }; for ($i=0; $i -lt 10; $i++) { if (-not (Get-Process -Name gamemode-gui,gamemode-rs -ErrorAction SilentlyContinue)) { break }; Start-Sleep -Milliseconds 300 }; Stop-Process -Name gamemode-gui,gamemode-rs -Force -ErrorAction SilentlyContinue"',
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Result := '';
end;

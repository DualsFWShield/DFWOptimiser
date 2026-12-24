#ifndef AppVersion
  #define AppVersion "0.1.0"
#endif

[Setup]
AppId={{A7E4C91B-4F32-4C8E-9E21-6C5A2D8E4F11}
AppName=DFWOptimizer
AppVersion={#AppVersion}
AppPublisher=DualsFWShield
AppPublisherURL=https://github.com/DualsFWShield/DFWOptimiser
AppSupportURL=https://github.com/DualsFWShield/DFWOptimiser
DefaultDirName={autopf}\DFWOptimizer
DefaultGroupName=DFWOptimizer
OutputDir=..\dist
OutputBaseFilename=DFWOptimizer-setup
Compression=lzma2/ultra64
SolidCompression=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
WizardStyle=modern
DisableProgramGroupPage=yes
CloseApplications=yes
SetupIconFile=..\assets\DFWOptimizer.ico
UninstallDisplayIcon={app}\DFWOptimizer.ico
ChangesAssociations=yes

[Languages]
Name: "french"; MessagesFile: "compiler:Languages\French.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "autostart"; Description: "Démarrer automatiquement DFWOptimizer dans la zone de notification au démarrage de Windows (administrateur)"
Name: "startnow"; Description: "Lancer DFWOptimizer à la fin de l'installation"
Name: "desktopicon"; Description: "Créer un raccourci sur le Bureau"; Flags: unchecked

[Dirs]
Name: "{app}"; Permissions: users-modify

[Files]
Source: "..\target\release\DFWOptimizer-cli.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\DFWOptimizer.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\assets\DFWOptimizer.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\rules\Winapp2.ini"; DestDir: "{app}\rules"; Flags: ignoreversion
Source: "..\rules\Winsys.ini"; DestDir: "{app}\rules"; Flags: ignoreversion
Source: "..\rules\Winsys2.ini"; DestDir: "{app}\rules"; Flags: ignoreversion
Source: "..\rules\network\domains.txt"; DestDir: "{app}\rules\network"; Flags: ignoreversion
Source: "..\rules\network\direct-domains.txt"; DestDir: "{app}\rules\network"; Flags: ignoreversion
Source: "..\rules\network\cloudflare-only-domains.txt"; DestDir: "{app}\rules\network"; Flags: ignoreversion
Source: "..\rules\network\render-only-domains.txt"; DestDir: "{app}\rules\network"; Flags: ignoreversion
Source: "register-startup.ps1"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\DFWOptimizer"; Filename: "{app}\DFWOptimizer.exe"; WorkingDir: "{app}"; IconFilename: "{app}\DFWOptimizer.ico"
Name: "{group}\Statut CLI"; Filename: "cmd.exe"; Parameters: "/k """"{app}\DFWOptimizer-cli.exe"""" --status"; WorkingDir: "{app}"
Name: "{group}\Analyse temps réel CLI"; Filename: "cmd.exe"; Parameters: "/k """"{app}\DFWOptimizer-cli.exe"""" --analyze"; WorkingDir: "{app}"
Name: "{group}\Nettoyer la RAM (CLI)"; Filename: "cmd.exe"; Parameters: "/k """"{app}\DFWOptimizer-cli.exe"""" --clean-memory"; WorkingDir: "{app}"
Name: "{group}\Analyser le disque (CLI)"; Filename: "cmd.exe"; Parameters: "/k """"{app}\DFWOptimizer-cli.exe"""" --scan-disk"; WorkingDir: "{app}"
Name: "{group}\Analyser le réseau (CLI)"; Filename: "cmd.exe"; Parameters: "/k """"{app}\DFWOptimizer-cli.exe"""" --net-analyze"; WorkingDir: "{app}"
Name: "{group}\Simulation (dry-run)"; Filename: "cmd.exe"; Parameters: "/k """"{app}\DFWOptimizer-cli.exe"""" --dry-run --verbose"; WorkingDir: "{app}"
Name: "{group}\Restaurer maintenant"; Filename: "cmd.exe"; Parameters: "/k """"{app}\DFWOptimizer-cli.exe"""" --restore"; WorkingDir: "{app}"
Name: "{group}\Modifier config.json"; Filename: "notepad.exe"; Parameters: """{app}\config.json"""; WorkingDir: "{app}"
Name: "{group}\Désinstaller DFWOptimizer"; Filename: "{uninstallexe}"
Name: "{autodesktop}\DFWOptimizer"; Filename: "{app}\DFWOptimizer.exe"; WorkingDir: "{app}"; IconFilename: "{app}\DFWOptimizer.ico"; Tasks: desktopicon

[Run]
Filename: "{app}\DFWOptimizer-cli.exe"; Parameters: "--init-config"; WorkingDir: "{app}"; Flags: runhidden waituntilterminated; Check: not FileExists(ExpandConstant('{app}\config.json'))
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\register-startup.ps1"" -Action Install -ExePath ""{app}\DFWOptimizer.exe"" -Arguments ""--minimized"""; WorkingDir: "{app}"; Flags: runhidden waituntilterminated; Tasks: autostart
Filename: "schtasks.exe"; Parameters: "/Run /TN ""DFWOptimizer"""; Flags: runhidden nowait postinstall; Tasks: startnow and autostart; Description: "Lancer DFWOptimizer en arrière-plan maintenant"
Filename: "{app}\DFWOptimizer.exe"; Parameters: ""; WorkingDir: "{app}"; Flags: nowait postinstall; Tasks: startnow and not autostart; Description: "Ouvrir DFWOptimizer maintenant"

[UninstallRun]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\register-startup.ps1"" -Action Uninstall"; RunOnceId: "RemoveStartupTask"; Flags: runhidden waituntilterminated
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""foreach ($n in 'DFWOptimizer','DFWOptimizer-cli','gamemode-gui','gamemode-rs') {{ taskkill.exe /IM ""$n.exe"" /T 2>$null }}; for ($i=0; $i -lt 10; $i++) {{ if (-not (Get-Process -Name DFWOptimizer,DFWOptimizer-cli,gamemode-gui,gamemode-rs -ErrorAction SilentlyContinue)) {{ break }}; Start-Sleep -Milliseconds 300 }}; Stop-Process -Name DFWOptimizer,DFWOptimizer-cli,gamemode-gui,gamemode-rs -Force -ErrorAction SilentlyContinue"""; RunOnceId: "StopDFWOptimizer"; Flags: runhidden waituntilterminated
Filename: "{app}\DFWOptimizer-cli.exe"; Parameters: "--restore"; WorkingDir: "{app}"; RunOnceId: "RestoreState"; Flags: runhidden waituntilterminated

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
  OldConfig, NewConfig: String;
begin
  Exec('powershell.exe',
    '-NoProfile -ExecutionPolicy Bypass -Command "foreach ($n in ''DFWOptimizer'',''DFWOptimizer-cli'',''gamemode-gui'',''gamemode-rs'') { taskkill.exe /IM "$n.exe" /T 2>$null }; for ($i=0; $i -lt 10; $i++) { if (-not (Get-Process -Name DFWOptimizer,DFWOptimizer-cli,gamemode-gui,gamemode-rs -ErrorAction SilentlyContinue)) { break }; Start-Sleep -Milliseconds 300 }; Stop-Process -Name DFWOptimizer,DFWOptimizer-cli,gamemode-gui,gamemode-rs -Force -ErrorAction SilentlyContinue; Unregister-ScheduledTask -TaskName ''gamemode-rs'' -Confirm:$false -ErrorAction SilentlyContinue"',
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode);

  OldConfig := ExpandConstant('{autopf}\gamemode-rs\config.json');
  NewConfig := ExpandConstant('{app}\config.json');
  if FileExists(OldConfig) and (not FileExists(NewConfig)) then
  begin
    ForceDirectories(ExpandConstant('{app}'));
    CopyFile(OldConfig, NewConfig, True);
  end;
  Result := '';
end;

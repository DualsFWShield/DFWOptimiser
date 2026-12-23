# gamemode-rs

Outil CLI portable, local-first et ultra-léger en Rust pour Windows 11. Il libère de la RAM, du CPU et du GPU/VRAM pendant qu'un jeu Steam ou Valorant est actif, puis restaure automatiquement l'état précédent à la fermeture du jeu.

## Garanties de sécurité

- **Strictement passif** envers les jeux et anti-cheats : aucun `OpenProcess`, aucune lecture/écriture mémoire, aucune modification de priorité ou d'affinité CPU, aucune injection.
- **Aucune atteinte à la sécurité ni aux pilotes** : Windows Defender (`WinDefend` / `MsMpEng.exe`), PPL/Tamper Protection, les pilotes GPU (pas de reset `Win+Ctrl+Shift+B`), ni la Standby List (`EmptyWorkingSet`) ne sont touchés.
- **Denylist codée en dur** impossible à contourner via `config.json` (processus Windows, pilotes GPU, launchers Steam/Riot, anti-cheats Vanguard/EAC/BattlEye, services essentiels).
- **Aucune télémétrie ni requête réseau** : binaire natif autonome, pas d'Electron/WebView2.

## Installation (recommandé : GitHub Releases)

À chaque push sur `main` (ou tag `v*`), GitHub Actions publie automatiquement dans les **Releases** :
- **`gamemode-rs-setup.exe`** : installateur Windows 11 (Inno Setup) qui :
  - installe `gamemode-rs.exe` et génère `config.json` (sans écraser une config existante lors d'une mise à jour) ;
  - crée une **tâche planifiée** `gamemode-rs` au logon avec privilèges administrateur (`RunLevel Highest`, sans fenêtre UAC) lançant `gamemode-rs.exe --watch --hidden` (console masquée sans `FreeConsole`) ;
  - ajoute les raccourcis du menu Démarrer (`Statut`, `Simulation dry-run`, `Restaurer`, `Modifier config.json`, `Désinstaller`) ;
  - à la désinstallation, supprime la tâche planifiée, arrête `gamemode-rs.exe` et exécute `--restore`.
- **`gamemode-rs.exe`** : binaire portable autonome (aucune tâche planifiée ni entrée de démarrage automatique).
- **`SHA256SUMS.txt`** : empreintes SHA-256 des binaires.

Pour activer/retirer manuellement la tâche de démarrage depuis le dossier d'installation :

```powershell
# Activer
powershell -ExecutionPolicy Bypass -File .\register-startup.ps1 -Action Install -ExePath "$PWD\gamemode-rs.exe"

# Retirer
powershell -ExecutionPolicy Bypass -File .\register-startup.ps1 -Action Uninstall
```

## Compilation

```powershell
cargo build --release
```

Le binaire généré se trouve dans `target\release\gamemode-rs.exe`.

## Initialiser la configuration

```powershell
.\gamemode-rs.exe --init-config
```

Cela crée `config.json` à côté de l'exécutable sans écraser un fichier existant (ajoutez `--force` pour régénérer). Par défaut :
- Processus activés : `Widgets.exe`, `WidgetService.exe` (fermeture douce `WM_CLOSE`, `force_kill: false`).
- Autres applis listées mais désactivées par défaut : `chrome.exe`, `msedge.exe`, `brave.exe`, `firefox.exe`, `Discord.exe`, `Spotify.exe`, `msedgewebview2.exe`, `PhoneExperienceHost.exe`, `CrossDeviceService.exe`, `wallpaper64.exe`, `wallpaper32.exe`.
- Services activés : `DiagTrack`, `MapsBroker`, `WSearch`, `SysMain` (`Spooler` désactivé par défaut).

## Tester sans risque avec `--dry-run`

```powershell
# Simulation ponctuelle (affiche les cibles retenues et toute entrée bloquée par la denylist)
.\gamemode-rs.exe --dry-run --verbose

# Simulation continue en mode surveillance
.\gamemode-rs.exe --watch --dry-run
```

## Utilisation

```powershell
# Mode par défaut : surveillance passive (Steam RunningAppID + watch_processes)
.\gamemode-rs.exe --watch

# État courant (élévation admin, jeu détecté, state.json, RAM/CPU/VRAM)
.\gamemode-rs.exe --status

# Activation manuelle immédiate
.\gamemode-rs.exe --on

# Restauration manuelle depuis state.json
.\gamemode-rs.exe --restore   # ou --off

# Utiliser un fichier config.json personnalisé
.\gamemode-rs.exe --config C:\chemin\vers\config.json --watch
```

> Lancez le terminal en **administrateur** pour activer l'arrêt/redémarrage des services Windows et le changement de plan d'alimentation. Sans droits administrateur, l'outil affiche un avertissement et ne gère que les processus user-space.

## Vérification avec PowerShell

Avant et après `--on` (ou pendant une session de jeu), puis après `--restore` :

```powershell
# Vérifier l'état des services (le StartType n'est jamais modifié)
Get-Service DiagTrack, MapsBroker, WSearch, SysMain | Select-Object Name, Status, StartType

# Vérifier le plan d'alimentation actif et la liste des plans disponibles
powercfg /getactivescheme
powercfg /list
```

En cas de crash ou redémarrage forcé, `state.json` (écrit de façon atomique avant les modifications système) est automatiquement restauré au prochain lancement de `--watch` ou via `--restore`.
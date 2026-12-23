# gamemode-rs

Suite ultra-légère en Rust pour Windows 11 composée de **deux binaires natifs** partageant le même cœur sécurisé :
- **`gamemode-rs.exe`** : outil CLI portable et scriptable.
- **`gamemode-gui.exe`** : vraie application graphique native Win32 (GDI/DWM/System Tray, **sans Electron, sans WebView2, 0 Mo de VRAM**).

Les deux libèrent de la RAM, du CPU et du GPU/VRAM pendant qu'un jeu Steam ou Valorant est actif, puis restaurent automatiquement l'état précédent à la fermeture du jeu.

## Garanties de sécurité

- **Strictement passif** envers les jeux et anti-cheats : aucun `OpenProcess`, aucune lecture/écriture mémoire, aucune modification de priorité ou d'affinité CPU, aucune injection.
- **Aucune atteinte à la sécurité ni aux pilotes** : Windows Defender (`WinDefend` / `MsMpEng.exe`), PPL/Tamper Protection, les pilotes GPU (pas de reset `Win+Ctrl+Shift+B`), ni la Standby List (`EmptyWorkingSet`) ne sont touchés.
- **Denylist codée en dur** impossible à contourner via `config.json` (processus Windows, pilotes GPU, launchers Steam/Riot, anti-cheats Vanguard/EAC/BattlEye, services essentiels).
- **Aucune télémétrie ni requête réseau**.

## Installation (recommandé : GitHub Releases)

À chaque push sur `main` (ou tag `v*`), GitHub Actions publie automatiquement dans les **Releases** :
- **`gamemode-rs-setup.exe`** : installateur Windows 11 (Inno Setup) qui :
  - installe `gamemode-rs.exe` (CLI) et `gamemode-gui.exe` (GUI) et génère `config.json` (sans écraser une config existante) ;
  - crée une **tâche planifiée** `gamemode-rs` au logon avec privilèges administrateur (`RunLevel Highest`, sans fenêtre UAC) lançant `gamemode-gui.exe --minimized` dans la zone de notification ;
  - ajoute les raccourcis du menu Démarrer (`gamemode-rs`, `Statut CLI`, `Simulation dry-run`, `Restaurer`, `Modifier config.json`, `Désinstaller`) ;
  - à la désinstallation, supprime la tâche planifiée, arrête la GUI/CLI et exécute `--restore`.
- **`gamemode-gui.exe`** : application graphique portable autonome.
- **`gamemode-rs.exe`** : binaire CLI portable autonome.
- **`SHA256SUMS.txt`** : empreintes SHA-256 des binaires.

Pour activer/retirer manuellement la tâche de démarrage depuis le dossier d'installation :

```powershell
# Activer la GUI minimisée au démarrage (administrateur)
powershell -ExecutionPolicy Bypass -File .\register-startup.ps1 -Action Install -ExePath "$PWD\gamemode-gui.exe" -Arguments "--minimized"

# Ou le CLI en mode console masquée
powershell -ExecutionPolicy Bypass -File .\register-startup.ps1 -Action Install -ExePath "$PWD\gamemode-rs.exe" -Arguments "--watch --hidden"

# Retirer
powershell -ExecutionPolicy Bypass -File .\register-startup.ps1 -Action Uninstall
```

## Interface graphique (`gamemode-gui.exe`)

- **Tableau de bord en temps réel** : RAM utilisée/libre/libérée, CPU global, VRAM dédiée (PDH / fallback `nvidia-smi`), badge d'élévation (`Admin` / `Non-Admin` avec bouton *Relancer en Admin*), jeu détecté.
- **4 onglets interactifs** :
  - **Analyse temps réel** : scan passif Windows PDH (sans `OpenProcess`) + titres de fenêtres et applis UWP/Store (`EnumChildWindows`), identification lisible (*Nom convivial · rôle · processus*), détection automatique des applis non essentielles, **ordre figé** pour cliquer sans que les lignes ne sautent (tri à la demande via *Impact / RAM / CPU / GPU / Nom* ou *Réordonner*), filtres (*Non essentielles / Kill ON / Toutes*), boutons **+ Kill / Kill ON** et **+ WL** en 1 clic.
  - **Apps à fermer** : interrupteur global **Relancer auto les apps fermées à la fin** (`relaunch_all_closed_apps`, activé par défaut), bascules par app **ON/OFF**, **Doux / Force** (`force_kill`), **Relance**, **+ WL** ou suppression.
  - **Whitelist** : applications explicitement protégées (`whitelist_processes` dans `config.json`) en plus de la denylist codée en dur (Windows, Defender, pilotes GPU, Steam/Riot/Vanguard/EAC/BattlEye).
  - **Services & Alimentation** : interrupteurs pour `stop_services` et le plan *Performances élevées*.
- **Zone de notification (System Tray)** : fermer la fenêtre masque l'app dans la barre des tâches ; icône bouclier bleue (veille) / verte (mode jeu actif) visible dans la taskbar, le tray et l'exécutable ; clic droit pour piloter ou quitter en restaurant proprement.
- Option de ligne de commande : `--minimized` (ou `--tray`) pour démarrer directement dans la zone de notification.

## Compilation

```powershell
cargo build --release
```

Binaires générés :
- `target\release\gamemode-rs.exe` (CLI)
- `target\release\gamemode-gui.exe` (GUI native)

## Utilisation CLI (`gamemode-rs.exe`)

```powershell
# Initialiser config.json (ajoutez --force pour écraser)
.\gamemode-rs.exe --init-config

# Analyser en temps réel les apps consommant RAM/CPU/GPU/VRAM
.\gamemode-rs.exe --analyze

# Simulation sans risque
.\gamemode-rs.exe --dry-run --verbose
.\gamemode-rs.exe --watch --dry-run

# Surveillance passive (mode par défaut)
.\gamemode-rs.exe --watch

# État courant, activation et restauration manuelle
.\gamemode-rs.exe --status
.\gamemode-rs.exe --on
.\gamemode-rs.exe --restore   # ou --off

# Chemin personnalisé pour config.json
.\gamemode-rs.exe --config C:\chemin\vers\config.json --watch
```

## Vérification avec PowerShell

```powershell
# Vérifier l'état des services (le StartType n'est jamais modifié)
Get-Service DiagTrack, MapsBroker, WSearch, SysMain | Select-Object Name, Status, StartType

# Vérifier le plan d'alimentation actif et la liste des plans disponibles
powercfg /getactivescheme
powercfg /list
```

En cas de crash ou redémarrage forcé, `state.json` (écrit de façon atomique avant les modifications système) est automatiquement restauré au prochain lancement (CLI ou GUI) ou via `--restore`.
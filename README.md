<p align="center">
  <video src="./film/DFWOptimizer-showcase-tts.mp4" poster="./film/preview.png" controls playsinline width="100%">
    <a href="./film/DFWOptimizer-showcase-tts.mp4">
      <img src="./film/preview.png" alt="DFWOptimizer — Showcase Video (1080p 60 fps)" width="100%" />
    </a>
  </video>
  <br />
  <a href="./film/DFWOptimizer-showcase-tts.mp4">▶ Watch showcase video (1080p · 60 fps · voiceover)</a>
  &nbsp;·&nbsp;
  <a href="./film/DFWOptimizer-showcase.mp4">Sound design only</a>
</p>

# DFWOptimizer

<p align="center">
  <img src="./assets/DFWOptimizer.svg" width="88" height="88" alt="DFWOptimizer logo" />
</p>

<p align="center">
  <strong>Optimiseur système, nettoyeur RAM, nettoyeur disque et optimiseur réseau tout-en-un pour Windows 11 — 100 % Rust natif (`iced 0.14` + `wgpu` DX12 / repli `tiny-skia`, zéro WebView2).</strong>
</p>

<p align="center">
  <img alt="Platform" src="https://img.shields.io/badge/platform-Windows%2011%20x64-0078D4?style=flat-square" />
  <img alt="Language" src="https://img.shields.io/badge/written%20in-Rust-DEA584?style=flat-square" />
  <img alt="UI" src="https://img.shields.io/badge/UI-iced%200.14%20(wgpu%20%2B%20tiny--skia)%20%2B%20Win32-38BDF8?style=flat-square" />
  <img alt="Telemetry" src="https://img.shields.io/badge/telemetry-None-111827?style=flat-square" />
</p>

DFWOptimizer est composé de **deux binaires natifs** partageant le même cœur sécurisé :
- **`DFWOptimizer.exe`** — interface graphique 100 % Rust native et responsive (`iced 0.14` accélérée GPU `wgpu`/DX12 avec repli logiciel `tiny-skia`, zéro WebView2/Chromium, thème sombre/clair, sidebar adaptative, tiroir journal repliable, daemon en arrière-plan avec System Tray Win32 — la fenêtre est détruite à la fermeture vers le tray pour 0 Mo VRAM en jeu).
- **`DFWOptimizer-cli.exe`** — outil en ligne de commande portable et scriptable.

---

## Ce que fait DFWOptimizer

| Module | Fonctionnalités |
|---|---|
| **Détection passive de jeux** | Détecte automatiquement les jeux de façon dynamique : `watch_processes`, Steam (`RunningAppID`), processus enfants des launchers (Steam, Riot Client, Epic, Battle.net, EA, Ubisoft, Xbox…) ayant une fenêtre visible, plein écran Direct3D (`SHQueryUserNotificationState`), avec un catalogue de secours pour les jeux lancés hors launcher suivi. **Zéro `OpenProcess`**, zéro injection, zéro hook sur les jeux ou anti-cheats. |
| **Analyseur temps réel (`Applications → Analyse`)** | Inspecte passivement la RAM, le CPU et la VRAM/charge GPU (PDH / repli `nvidia-smi`) par application avec noms lisibles, détection UWP/Store, **ordre figé** (les lignes ne sautent pas pendant le clic), filtres et boutons **+ Kill** / **+ WL** en 1 clic. |
| **Fermeture & relance intelligente (`Applications → À fermer`)** | Ferme proprement les apps par groupe (fenêtres principales visibles d'abord, puis apps réduites dans le tray comme Spotify et processus enfants orphelins). Sépare les **services Session 0** des apps bureau (`EnumServicesStatusExW` + `ProcessIdToSessionId`). Relance en mode **non-Admin** via le jeton Explorer (`CreateProcessWithTokenW`), activation native **MSIX/Store** (`IApplicationActivationManager`), support **Squirrel** (`Update.exe --processStart`), blocage strict des consoles/helpers (`python.exe`, `cmd.exe`, lanceurs intermédiaires, exécutables PE CUI sans arguments). Interrupteur global + bouton **`Toutes ✓`**. Quand la relance auto est activée, **toutes les apps détectées ouvertes avant la fermeture puis réellement fermées** sont relancées, sauf celles listées dans **Paramètres → Ne pas relancer** (`relaunch_exclusions` dans `config.json`). **Whitelist par jeu** (`game_whitelists` dans `config.json`, Paramètres → *Whitelist par jeu*) : préserve des applications uniquement quand un jeu précis est détecté (ex. Blitz + Spotify pour `League of Legends.exe`, Medal/Overwolf/Valorant Tracker pour `VALORANT-Win64-Shipping.exe`) ; hors de ce jeu, ces apps suivent les règles normales. La sélection est assistée et **entièrement dynamique** (aucune liste de jeux ni d'applis n'est préencodée) : les jeux proposés sont le jeu actuellement détecté, les jeux déjà détectés par la surveillance (mémorisés dans `detected_games`) et les jeux déjà configurés ; les applis proposées pour le jeu sélectionné sont celles observées ouvertes pendant ce jeu (`observed_game_apps`, auto-apprises) et celles actuellement ouvertes/stoppables. Chips jeux/applis avec badges colorés, ajout manuel et liste groupée. |
| **Nettoyeur RAM natif (`Nettoyeur RAM`)** | Portage **100 % Rust** des 8 zones API documentées de Windows : *Working Set*, *Standby List*, *Standby List (basse priorité)*, *Cache de fichiers système*, *Pages modifiées*, *Cache de fichiers modifiés*, *Pages combinées*, *Cache du registre*. Déclenchement **auto au lancement/changement de jeu**, **anti-stutter en jeu** (purge Standby/cache noyau si RAM libre < 20 %, cooldown 3 min, zéro `OpenProcess`), planification périodique en arrière-plan (*toutes les X minutes* ou *dès qu'il reste moins de X % de RAM libre*, réglable par pas de 15 min / 5 % dans l'onglet RAM, fenêtre réduite au tray incluse), raccourci global **`Ctrl+Shift+M`**, exclusion automatique des jeux, des descendants de launchers et de la whitelist. |
| **Nettoyeur Disque natif (`Nettoyeur Disque`)** | Portage **100 % Rust** avec parseur `Winapp2.ini` (4 128 règles) et base intégrée compacte de repli, plus handlers COM natifs Windows Disk Cleanup (`IEmptyVolumeCache` / `IEmptyVolumeCache2` via `Winsys.ini` & `Winsys2.ini`). Affiche **directement sur chaque ligne et au survol** en français ce que chaque règle nettoie (avec aperçu des chemins/motifs ciblés). **Politique « défauts strictement sûrs »** : décoche automatiquement avertissements Winapp2, `VolumeCache`, anti-cheats, Corbeille, cookies/sessions, shaders GPU/jeux, téléchargements en cours, installeurs, historiques, caches dev (`npm`, `pip`, `cargo`, `node-gyp`) et toute clé registre. Protection des extensions Chromium (`\IndexedDB\chrome-extension_`) et protection optionnelle des cookies (`winsqlite3.dll`). Cinq **préréglages** en tête d'onglet Disque : **Défaut** (défauts sûrs), **Safe** (défauts sûrs sans cache/cookie/historique/shader), **Logoff risk** (Défaut + règles cookies/sessions/identifiants), **Agressif** (toutes les règles sans avertissement, sans `VolumeCache` et sans anti-cheats) et **Tout** (toutes les règles). Le préréglage correspondant exactement à la sélection courante est marqué comme actif (coche + libellé) ; toute modification manuelle affiche « Sélection personnalisée ». |
| **Services & Plan d'alimentation (`Système → Services`)** | Arrête temporairement les services Windows non essentiels (`DiagTrack`, `MapsBroker`, `WSearch`, `SysMain`, `Spooler` optionnel) **sans jamais modifier leur `StartType`**, et bascule vers *Performances élevées* puis restaure automatiquement le plan d'origine à la fermeture du jeu. |
| **Réseau & Ping (`Système → Réseau & Ping`)** | Portage **100 % Rust** d'*AetherRoute V7* et *NGXSMK GameNet Optimizer*. Diagnostic natif Win32 (`GetAdaptersAddresses`, `IcmpSendEcho`/`IcmpSendEcho2Ex`, découverte Path MTU DF) indépendant de la langue. Optimisations réversibles : **Nagle** (`TcpAckFrequency`, `TCPNoDelay`), **MMCSS** (`NetworkThrottlingIndex`, `SystemResponsiveness`), **QoS DSCP 46** pour les jeux UDP, **bascule DNS** (Cloudflare, Google, Quad9, OpenDNS), économie d'énergie NIC, LSO IPv4, WLAN autoconfig, **MTU**. Modes de routage **Split Route** (pré-routage des 12 CIDRs Riot Direct + sniffer UDP passif `GetExtendedUdpTable`, zéro `OpenProcess`), **Wi-Fi Only** (avec **relais transparent DNS/TLS** WinHTTP WSS dual Render/Cloudflare, clé chiffrée **DPAPI**, proxy HTTP Windows intact) et **Ethernet/USB Only**. |
| **Rollback atomique (`state.json`)** | Enregistre de façon atomique (fichier temporaire + `sync_all` + `rename`) chaque modification *avant* exécution (services, plan d'alim, relances, routes IPv4, DNS, pare-feu, QoS, Nagle, MMCSS, MTU, WLAN). En cas de crash ou redémarrage forcé, l'état précédent est restauré automatiquement au lancement suivant ou via `--restore`. |
| **Interface GUI (dashboard)** | La première page est un **dashboard d'accueil épuré** avec deux gros boutons : **`Activer le mode jeu`** (ferme les apps armées + services, plan Performances élevées, RAM, VRAM et réseau, **sans** nettoyer le disque) et **`Optimiser`** (RAM, VRAM, CPU, réseau et nettoyage disque **sans fermer aucune app**, et sans afficher « Mode jeu actif »). La barre de titre n'affiche qu'un statut : **`Mode jeu désactivé`**, **`Mode jeu activé`** ou **`Optimisation en cours`**. Le dashboard affiche l'état de la surveillance et 4 cartes : **stockage libéré**, **RAM libérée** et **apps fermées depuis le début** (cumul persisté dans `lifetime_stats.json`), plus la RAM libre actuelle. La navigation est regroupée en **5 onglets** : **Accueil**, **Applications** (Analyse / À fermer / Whitelist), **Nettoyage** (RAM / Disque), **Système** (Services / Réseau & Ping) et **Paramètres**. Le thème sombre/clair, le statut administrateur (avec bouton *Relancer en administrateur*), le réglage **mode jeu automatique au lancement d'un jeu** (`auto_optimize_on_game_start`), la **whitelist par jeu** et les exclusions de relance sont dans **Paramètres**. |
| **Mises à jour intégrées (`Installer et redémarrer`)** | Vérification automatique ou manuelle sur GitHub Releases (WinHTTP HTTPS natif, redirections strictement limitées à `*.github.com` / `*.githubusercontent.com`), contrôle d'empreinte **SHA-256 pure-Rust** contre `SHA256SUMS.txt` + validation d'en-tête PE, et remplacement atomique de `DFWOptimizer.exe` / `DFWOptimizer-cli.exe` avec redémarrage immédiat — sans retélécharger `DFWOptimizer-setup.exe`. |
| **System Tray & mode silencieux** | Fermer la fenêtre réduit l'app dans la zone de notification (`--minimized`). Logo vectoriel bleu/cyan (veille) / vert (mode jeu actif). Clic molette : nettoyage RAM rapide. Clic droit : pilotage complet ou quitter en restaurant. |

---

## Empreinte et performances mesurées

Mesures relevées localement sur la machine de test (**AMD Ryzen 5 5500 — 12 threads, 15,9 Go RAM, Windows 11 x64**) avec les binaires release (`opt-level = "z"`, `lto = true`, `strip = true`, `panic = "abort"`).

### Ce que consomme DFWOptimizer lui-même

| Métrique | Valeur mesurée |
|---|---|
| Taille `DFWOptimizer.exe` (GUI `peak-rust` + police Inter + `.ico` 7 tailles) | **2 182 656 o (~2,08 Mio)** |
| Taille `DFWOptimizer-cli.exe` (CLI, sans `peak-rust`) | **1 292 800 o (~1,23 Mio)** |
| RAM privée en veille (`--minimized`) | **12,23 Mo** |
| Working Set en veille (`--minimized`) | **22,55 Mo** |
| CPU moyen en veille (sur 5 s, 12 cœurs logiques) | **0,104 %** |
| Threads / Handles | **5 threads / 247 handles** |
| VRAM dédiée | **Non mesuré par compteur isolé** (rendu logiciel `peak-rust` sans WebView2, sans Electron ni contexte Direct3D/WebGL) |
| Chargement base `Winapp2.ini` (4 128 règles) + `Winsys2.ini` (11 règles) | **0,15 – 0,16 s** |
| Temps d'analyse disque (`--scan-disk`, défauts sûrs) | **7,42 s** (après nettoyage partiel) |
| Temps d'analyse réseau complète (`--net-analyze`) | **0,71 s** (Ethernet **4,3 ms**, jitter 1,0 ms, 0 % perte, MTU **1500 o**, Cloudflare DNS **5,3 ms**, CS2 EU **7,0 ms**) |
| Suite de tests automatisés (`cargo test`) | **89/89 tests réussis** (2 générateurs visuels ignorés, 0 warning) |

### Gains observés et métriques non mesurées

| Domaine | Résultat |
|---|---|
| **Stockage récupérable (défauts sûrs vs brut)** | Sur le PC de test, la politique « défauts strictement sûrs » a ramené la sélection par défaut de **39,59 Go (145 règles)** (qui incluait caches shaders GPU, Spotify, téléchargements, caches dev, etc.) à **4,56 Go (59 règles sûres)** avant nettoyage, puis **249,5 Mo (5 règles)** lors de la passe suivante après nettoyage. |
| **RAM libérée (fermeture d'apps + purge noyau)** | **Non mesuré sur benchmark standardisé** : dépend directement des applications fermées (navigateurs, Electron, Discord, Spotify) et de l'état de la Standby List / cache système. |
| **CPU libéré en jeu** | **Non mesuré sur benchmark standardisé** : dépend des processus en arrière-plan arrêtés et des services temporairement suspendus. |
| **VRAM libérée en jeu** | **Non mesuré sur benchmark standardisé** : dépend des applications accélérées GPU fermées (navigateurs, Wallpaper Engine, overlays Electron). |
| **FPS / 1% lows / frame-time** | **Non mesuré** : aucun benchmark en jeu reproductible (CapFrameX / PresentMon) n'a été exécuté dans ce dépôt ; l'effet dépend fortement du jeu, du GPU et de la saturation RAM/VRAM avant lancement. |

---

## Pourquoi DFWOptimizer plutôt que les autres outils ?

| Critère | DFWOptimizer | Optimiseurs gaming classiques (ex. Razer Cortex) | Nettoyeurs classiques / Electron |
|---|---|---|---|
| **Technologie** | Rust natif + `peak-rust` / Win32 | .NET / WebView / services résidents lourds | .NET / Electron / WebView2 |
| **Taille des binaires** | **1,23 Mio (CLI) / 2,08 Mio (GUI)** | Plusieurs dizaines / centaines de Mo | 10 à 150+ Mo |
| **RAM en veille** | **12,23 Mo privée** (22,55 Mo WS) | Souvent nettement supérieure *(non mesuré ici)* | Souvent nettement supérieure *(non mesuré ici)* |
| **Télémétrie / pubs / compte** | **Zéro** (100 % local-first) | Comptes, pubs, télémétrie fréquents | Fréquemment ads / upsells / « Pro » |
| **Respect anti-cheat** | Strictement passif (zéro `OpenProcess` / injection) | Variable | Non conçu pour la surveillance jeu |
| **Transparence nettoyage disque** | Résumé français inline + 5 cibles au survol + défauts sûrs | Opaque | Parfois agressif (cookies, shaders, registre cochés) |
| **Restauration post-jeu** | Atomique (`state.json`) + relance non-Admin MSIX/Squirrel | Variable | Absente |

---

## Applications que DFWOptimizer permet de remplacer

| Outil remplacé | Ce que DFWOptimizer couvre à sa place |
|---|---|
| **Windows Memory Cleaner / ISLC** | Purge des 8 zones mémoire natives Windows, nettoyage auto au seuil libre / intervalle, raccourci `Ctrl+Shift+M`, anti-stutter Standby en jeu. |
| **CCleaner / FluentCleaner / BleachBit** | Analyse et nettoyage `Winapp2.ini` (4 128 règles) + COM Windows Disk Cleanup (`Winsys.ini` / `Winsys2.ini`), sans publicité ni télémétrie, avec défauts sûrs. |
| **Razer Cortex / « Game Boosters »** | Détection auto de jeu, fermeture propre par groupe, arrêt temporaire de services sans modifier `StartType`, plan *Performances élevées*, relance auto en fin de session. |
| **AetherRoute / NGXSMK GameNet / TCP Optimizer / DNS Jumper** | Diagnostic ICMP/DNS/MTU natif Win32, Nagle, MMCSS, QoS DSCP 46, bascule DNS, Split Route UDP passif et relais transparent DNS/TLS dual-endpoint avec clé chiffrée DPAPI. |
| **Scripts manuels / Gestionnaire des tâches** | Automatisation complète (watch + debounce), analyseur RAM/CPU/VRAM lisible, whitelist persistante et rollback atomique `state.json`. |

---

## Garanties de sécurité

- **Strictement passif envers les jeux et anti-cheats** : aucun `OpenProcess`, aucune lecture/écriture mémoire, aucune modification de priorité ou d'affinité CPU, aucune injection lors de la détection ou de l'analyse.
- **Denylist codée en dur** impossible à contourner via `config.json` : processus système Windows, Windows Defender (`MsMpEng.exe` / `WinDefend`), pilotes GPU (NVIDIA/AMD/Intel, aucun reset `Win+Ctrl+Shift+B`), launchers (`Steam`, `Riot Client`), anti-cheats (`Vanguard`, `EAC`, `BattlEye`) et `DFWOptimizer` lui-même.
- **Aucune clé registre modifiée par défaut** et **aucune télémétrie ni requête réseau**.

---

## Installation

### Via GitHub Releases (recommandé)

À chaque push sur `main` (ou tag `v*`), GitHub Actions publie automatiquement :
- **`DFWOptimizer-setup.exe`** — installateur Windows 11 (Inno Setup) :
  - installe `DFWOptimizer.exe` (GUI), `DFWOptimizer-cli.exe` (CLI) et la base `rules/` (`Winapp2.ini`, `Winsys.ini`, `Winsys2.ini`) ;
  - migre automatiquement `{autopf}\gamemode-rs\config.json` si présent (nettoie aussi l'ancienne tâche planifiée `gamemode-rs`) ;
  - crée une **tâche planifiée** `DFWOptimizer` au logon avec privilèges administrateur (`RunLevel Highest`, sans fenêtre UAC) lançant `DFWOptimizer.exe --minimized` dans le tray ;
  - à la désinstallation, supprime la tâche planifiée, arrête l'app et exécute `--restore`.
- **`DFWOptimizer.exe`** — application graphique portable autonome.
- **`DFWOptimizer-cli.exe`** — binaire CLI portable autonome.
- **`SHA256SUMS.txt`** — empreintes SHA-256 des binaires.

### Tâche de démarrage manuelle (PowerShell)

```powershell
# GUI minimisée au démarrage (administrateur)
powershell -ExecutionPolicy Bypass -File .\register-startup.ps1 -Action Install -ExePath "$PWD\DFWOptimizer.exe" -Arguments "--minimized"

# Ou CLI en mode console masquée
powershell -ExecutionPolicy Bypass -File .\register-startup.ps1 -Action Install -ExePath "$PWD\DFWOptimizer-cli.exe" -Arguments "--watch --hidden"

# Désinstaller la tâche
powershell -ExecutionPolicy Bypass -File .\register-startup.ps1 -Action Uninstall
```

---

## Compilation

```powershell
cargo test --no-fail-fast
cargo build --release
```

Binaires générés :
- `target\release\DFWOptimizer.exe` (GUI native)
- `target\release\DFWOptimizer-cli.exe` (CLI)

---

## Utilisation CLI (`DFWOptimizer-cli.exe`)

```powershell
# Initialiser config.json (ajoutez --force pour écraser)
.\DFWOptimizer-cli.exe --init-config

# État courant (élévation, jeu détecté, state.json, RAM/CPU/VRAM)
.\DFWOptimizer-cli.exe --status

# Rechercher une mise à jour sur GitHub Releases
.\DFWOptimizer-cli.exe --check-update

# Analyser en temps réel les apps consommant RAM/CPU/GPU/VRAM
.\DFWOptimizer-cli.exe --analyze

# Nettoyer immédiatement la RAM (droits administrateur requis)
.\DFWOptimizer-cli.exe --clean-memory
.\DFWOptimizer-cli.exe --clean-memory --areas standby,working_set,file_cache

# Analyser / nettoyer le disque (Winapp2.ini / Winsys)
.\DFWOptimizer-cli.exe --scan-disk
.\DFWOptimizer-cli.exe --scan-disk --category Windows
.\DFWOptimizer-cli.exe --clean-disk --category "Google Chrome"

# Diagnostic & optimisation réseau (ICMP Win32, DNS, Nagle, MMCSS, QoS, Split Route)
.\DFWOptimizer-cli.exe --net-analyze
.\DFWOptimizer-cli.exe --net-optimize --dns cloudflare --route split
.\DFWOptimizer-cli.exe --net-restore

# Configurer le relais transparent AetherRoute (clé vérifiée puis chiffrée DPAPI)
.\DFWOptimizer-cli.exe --set-relay --render-url https://votre-relais.onrender.com --tunnel-key VOTRE_CLE_32_128_CHARS

# Simulation sans modification
.\DFWOptimizer-cli.exe --dry-run --verbose
.\DFWOptimizer-cli.exe --watch --dry-run

# Surveillance passive (mode par défaut)
.\DFWOptimizer-cli.exe --watch

# Activation et restauration manuelles
.\DFWOptimizer-cli.exe --on
.\DFWOptimizer-cli.exe --restore   # ou --off

# Chemin personnalisé pour config.json
.\DFWOptimizer-cli.exe --config C:\chemin\vers\config.json --watch
```

### Vérification PowerShell

```powershell
# Vérifier que le StartType des services n'est jamais modifié
Get-Service DiagTrack, MapsBroker, WSearch, SysMain | Select-Object Name, Status, StartType

# Vérifier le plan d'alimentation actif et les plans disponibles
powercfg /getactivescheme
powercfg /list
```

---

## Remerciements et projets inspirants

DFWOptimizer n'aurait pas existé sans le travail remarquable de ces projets open source :

- **[iced](https://github.com/iced-rs/iced)** (`0.14`, **`wgpu` DX12** + repli **`tiny-skia`**) — framework GUI pure-Rust (licence MIT) assurant le rendu natif fluide 60+ fps, les icônes SVG, l'anneau Canvas et le mode daemon sans WebView2.
- **[WinMemoryCleaner](https://github.com/IgorMundstein/WinMemoryCleaner)** par **Igor Mundstein** — source d'inspiration et de référence pour le moteur de nettoyage mémoire natif Windows (API documentées et ordre optimal de purge), entièrement réécrit en Rust dans DFWOptimizer.
- **[FluentCleaner](https://github.com/builtbybel/FluentCleaner)** par **builtbybel** — source d'inspiration pour le moteur de nettoyage disque moderne, sans pub ni télémétrie, et l'intégration des handlers Windows Disk Cleanup (`VolumeCaches`), entièrement réécrit en Rust.
- **[AetherRoute](https://github.com/Lakshay-exec/AetherRoute)** par **Lakshay-exec** — source d'inspiration pour le Split Routing Ethernet/Wi-Fi, la liste Riot Direct, le sniffer UDP passif et le relais transparent DNS/TLS dual-endpoint (Render + Cloudflare Worker), entièrement réécrits en Rust natif (WinHTTP + DPAPI).
- **[NGXSMK GameNet Optimizer](https://github.com/NGXSMK/ngxsmk-gamenet-optimizer)** par **NGXSMK** — source d'inspiration pour le diagnostic réseau/DNS/serveurs de jeu, le score qualité, la bascule DNS, l'optimisation MTU/NIC/Nagle/MMCSS et le QoS, entièrement réécrits en Rust (sans `OpenProcess` ni `SetPriorityClass` sur les jeux).
- **[Winapp2.ini](https://github.com/MoscaDotTo/Winapp2)** par la communauté **MoscaDotTo / Winapp2** — base communautaire de règles de nettoyage distribuée sous licence **CC-BY-SA-4.0** (attribution requise et conservée dans `rules/Winapp2.ini`).
- **Écosystème Rust & outillage** : [`windows-sys`](https://github.com/microsoft/windows-rs), [`clap`](https://github.com/clap-rs/clap), [`serde`](https://github.com/serde-rs/serde), [`serde_json`](https://github.com/serde-rs/json), [`ctrlc`](https://github.com/Detegr/rust-ctrlc) et [Inno Setup](https://jrsoftware.org/isinfo.php).

---

## Licence des règles externes

Les règles contenues dans `rules/Winapp2.ini` sont soumises à la licence **[CC-BY-SA-4.0](https://github.com/MoscaDotTo/Winapp2/blob/master/License.md)** du projet Winapp2.

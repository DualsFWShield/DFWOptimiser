<p align="center">
  <video src="./film/DFWOptimizer-showcase-tts.mp4" poster="./film/preview.png" controls playsinline width="100%">
    <a href="./film/DFWOptimizer-showcase-tts.mp4">
      <img src="./film/preview.png" alt="DFWOptimizer — Vidéo de démonstration (1080p 60 fps)" width="100%" />
    </a>
  </video>
  <br />
  <a href="./film/DFWOptimizer-showcase-tts.mp4">▶ Voir la vidéo de présentation (1080p · 60 fps · voix off)</a>
  &nbsp;·&nbsp;
  <a href="./film/DFWOptimizer-showcase.mp4">Version sans voix off</a>
</p>

# DFWOptimizer

<p align="center">
  <img src="./assets/DFWOptimizer.svg" width="88" height="88" alt="Logo DFWOptimizer" />
</p>

<p align="center">
  <strong>Votre PC prêt pour le jeu, automatiquement — sans ralentir votre ordinateur, sans publicité et sans jamais rien casser.</strong>
</p>

<p align="center">
  <img alt="Plateforme" src="https://img.shields.io/badge/Windows%2011-x64-0078D4?style=flat-square" />
  <img alt="RAM en jeu" src="https://img.shields.io/badge/RAM%20en%20jeu-2%2C7%20Mo-22C55E?style=flat-square" />
  <img alt="CPU en veille" src="https://img.shields.io/badge/CPU-0%2C1%20%25-38BDF8?style=flat-square" />
  <img alt="Gratuit et local" src="https://img.shields.io/badge/100%20%25%20local-Z%C3%A9ro%20t%C3%A9l%C3%A9m%C3%A9trie-111827?style=flat-square" />
  <img alt="Anti-cheat" src="https://img.shields.io/badge/Anti--cheat-100%20%25%20passif-16A34A?style=flat-square" />
</p>

---

## En 30 secondes : à quoi sert DFWOptimizer ?

Quand vous jouez sur Windows, plein de programmes invisibles continuent de tourner en arrière-plan : widgets, fonds d'écran animés, mises à jour, navigateurs, services Windows… Ils mangent votre **RAM** (mémoire), votre **carte graphique** et créent parfois des micro-saccades.

**DFWOptimizer** s'occupe de tout à votre place : dès que vous lancez un jeu, il met en pause ce qui est inutile, libère la mémoire et prépare votre PC. **Dès que vous quittez le jeu, il rouvre automatiquement tout exactement comme avant.**

<p align="center">
  <img src="./assets/readme/hero-overview.svg" alt="Vue d'ensemble de DFWOptimizer" width="100%" />
</p>

> **🤖 Nouveau — Faites connaissance avec Opti, votre assistant intégré**
>
> Dès le premier lancement, **Opti** vous accueille et vous fait visiter l'application en quelques étapes simples. Son **configurateur automatique** scanne votre PC et règle tout ce qui peut être mis en pause en jeu **sans jamais toucher à Discord, Blitz, Spotify, Overwolf, Valorant Tracker ni aux autres outils que vous utilisez en jeu** (Medal, OBS, trackers, audio, périphériques). Ensuite, Opti reste sur l'écran d'accueil pour vous donner des conseils — et vous pouvez relancer le tutoriel à tout moment depuis **Paramètres**.

<p align="center">
  <img src="./assets/readme/dashboard-opti.png" alt="Interface d'accueil DFWOptimizer avec l'assistant Opti" width="100%" />
  <br />
  <em>Interface réelle de DFWOptimizer : télémétrie en direct, assistant <strong>Opti</strong>, gains cumulés et historique des sessions.</em>
</p>

---

## Ce que l'application consomme réellement (RAM & CPU)

Beaucoup d'« optimiseurs gaming » sont eux-mêmes très lourds et restent ouverts en arrière-plan en consommant des centaines de Mo de mémoire.

**DFWOptimizer fait l'inverse : elle libère automatiquement la RAM dont elle n'a pas besoin dès que vous fermez sa fenêtre.**
- Quand vous fermez la fenêtre (`×`), l'app ne se coupe pas : elle se glisse discrètement dans les **icônes cachées** près de l'horloge.
- Elle **détruit sa fenêtre et son moteur graphique** (`0 Mo` de mémoire vidéo en jeu).
- Elle **vide ses caches internes** et **rend immédiatement sa RAM à Windows**.
- Résultat mesuré : elle passe de **120,6 Mo** (fenêtre ouverte au premier plan, son maximum) à **2,7 Mo** en jeu — soit **−97,8 % de RAM** (à peine **0,017 %** d'un PC 16 Go).

<p align="center">
  <img src="./assets/readme/ram-lifecycle.svg" alt="Libération automatique de la RAM quand DFWOptimizer est fermé" width="100%" />
</p>

### Preuves en direct (Gestionnaire des tâches Windows)

| Minimisée / en jeu *(icônes cachées)* | Fenêtre ouverte *(au premier plan — le maximum)* |
| :---: | :---: |
| <img src="./assets/readme/footprint-minimized.png" alt="DFWOptimizer minimisé : 2,7 MB RAM et 0,1 % CPU" width="320" /> | <img src="./assets/readme/footprint-foreground.png" alt="DFWOptimizer au premier plan : 120,6 MB RAM et 0,1 % CPU" width="320" /> |
| **2,7 Mo de RAM** · **0,1 % CPU** | **120,6 Mo de RAM** · **0,1 % CPU** |
| **0 Mo VRAM** · **3** changements de contexte/s · **0** processus enfant | Interface complète ouverte · **243** changements de contexte/s · **0** processus enfant |

*Relevés pris sur le même processus `DFWOptimizer.exe` (`PID 17208`, architecture 64 bits native, sans WebView2 ni Chromium).*

---

## Comment fonctionne l'application ?

<p align="center">
  <img src="./assets/readme/architecture-flow.svg" alt="Cycle de fonctionnement automatique de DFWOptimizer" width="100%" />
</p>

```mermaid
flowchart TD
    A["Veille discrète (icônes cachées) — 2,7 Mo RAM · 0,1 % CPU"] --> B{"Un jeu se lance ?"}
    B -->|"Non"| A
    B -->|"Oui (Steam, Riot, Epic, Xbox ou plein écran)"| C["Photo de l'état actuel (state.json)"]
    C --> D["Met en pause les applis lourdes (hors Discord, Spotify, Blitz, Overwolf, Valorant Tracker)"]
    C --> E["Met en pause quelques services Windows temporaires"]
    C --> F["Active le mode Performances élevées & purge la RAM"]
    C --> G["Optimise le réseau (optionnel)"]
    D --> H["Session de jeu — 0 Mo VRAM · anti-saccades RAM si libre < 20 %"]
    E --> H
    F --> H
    G --> H
    H --> I{"Jeu fermé ?"}
    I -->|"Non"| H
    I -->|"Oui (ou après un crash)"| J["Restauration automatique : rouvre vos applis, relance les services et remet le mode d'alimentation"]
    J --> A
```

---

## Vrai benchmark Avant / Après (mesuré sur PC réel)

Toutes les mesures ci-dessous proviennent de notre **vrai PC de test** et de l'historique réel enregistré par l'application (`session_history.json` et `lifetime_stats.json`).

**Machine de test :** AMD Ryzen 5 5500 (6 cœurs / 12 threads) · NVIDIA GeForce RTX 4060 · 16 Go RAM (16 276 Mo) · Windows 11 Pro 26H1.

<p align="center">
  <img src="./assets/readme/benchmark-before-after.svg" alt="Vrai benchmark Avant / Après de DFWOptimizer" width="100%" />
</p>

### 1. Gains mesurés sur de vraies sessions de jeu

| Session réelle | RAM libérée | Processus fermés | Services mis en pause | Applis relancées après la partie | Échecs de restauration |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **VALORANT** *(pic multi-apps)* | **+1 434 Mo** | 114 | 31 | 8 | 1 |
| **VALORANT** *(37 min)* | **+1 008 Mo** | 54 | 33 | 5 | **0** |
| **League of Legends** | **+870 Mo** | 103 | 33 | 10 | 1 |

### 2. Exemple réel en direct avant lancement d'un jeu (`--analyze`)

Voici ce qui consommait réellement en arrière-plan sur la machine de test (106 processus au total, 52 non essentiels) — **et ce que DFWOptimizer protège automatiquement** :

| Application | Ce que ça prend en fond | Action par défaut (Configurateur Opti) |
| :--- | :--- | :--- |
| **Wallpaper Engine** | **639 Mo RAM · 981 Mo VRAM · 32,0 % GPU** | Mis en pause puis relancé après le jeu |
| **IDE, Helpers & WebView2** *(Language Server, Antigravity, Edge WebView2)* | **282 Mo RAM · 112 Mo VRAM** | Mis en pause *(WebView2 géré à la demande par Windows)* |
| **Cloudflare WARP & NordSec** | **182 Mo RAM · 94 Mo VRAM** | Configurable selon vos besoins |
| **Medal.tv + Medal Encoder** | **107 Mo RAM · 149 Mo VRAM** | **Protégé — reste ouvert en jeu** |
| **Logitech G HUB (Agent + Tray)** | **85 Mo RAM · 25 Mo VRAM** | **Protégé — reste ouvert en jeu** |
| **Overwolf** | **70 Mo RAM · 5 Mo VRAM** | **Protégé — reste ouvert en jeu** |
| **Discord, Spotify, Blitz, Valorant Tracker** | Variable selon l'usage | **Protégés — jamais fermés par Opti** |

### 3. Rapidité, nettoyage disque & cumul mesuré

| Indicateur | Valeur mesurée |
| :--- | :--- |
| **Disque nettoyé (cumul réel)** | **10,13 Go** *(10 881 587 964 octets)* |
| **RAM libérée (cumul réel)** | **41,1 Go** *(42 103 Mo)* |
| **Applications mises en pause (cumul réel)** | **387** |
| **Scan disque complet** *(4 139 règles Winapp2 + Winsys)* | **7,25 s** *(525,9 Mo récupérables en mode sûr sur ce PC)* |
| **Diagnostic réseau complet** *(ping, DNS, serveurs de jeu, MTU)* | **0,93 s** — score **100/100** *(Ethernet 4,2 ms, perte 0 %, MTU 1500 o, Cloudflare DNS 4,0 ms vs Google 10,0 ms, CS2 EU 7,5 ms)* |
| **Chargement de la base de nettoyage disque** | **0,17 s** *(4 128 règles Winapp2 + 11 règles Winsys2)* |
| **Taille des binaires release** | `DFWOptimizer.exe` : **7,71 Mio** *(8 082 432 o)* · `DFWOptimizer-cli.exe` : **1,34 Mio** *(1 401 856 o)* |
| **Suite de tests automatisés** | **157/157 tests réussis** *(148 unitaires + 9 intégration, 1 générateur visuel ignoré, 0 warning)* |

> **Transparence :** les **FPS** et **1% lows** en jeu ne sont **pas mesurés** par un outil externe (CapFrameX / PresentMon) dans ce dépôt. Le gain réel en fluidité dépend de votre jeu, de votre carte graphique et de ce qui tournait avant le lancement.

---

## Les 6 écrans de l'application (expliqués simplement)

| Onglet | À quoi il sert |
| :--- | :--- |
| **Accueil** *(avec Opti)* | Deux gros boutons : **« Activer le mode jeu »** (prépare tout pour jouer) et **« Optimiser sans fermer d'app »** (nettoie RAM, réseau et disque sans fermer vos fenêtres). Affiche aussi vos gains cumulés et l'assistant **Opti**. |
| **Mes Jeux** | Liste automatiquement vos jeux installés (Steam, Epic, Riot…) et vous permet de choisir des règles sur mesure pour un jeu précis (ex. garder Blitz sur LoL). |
| **Applications** | Montre ce qui consomme le plus sur votre PC en langage clair, permet de choisir quoi fermer en jeu et de protéger vos favoris (Whitelist). |
| **Nettoyage** | **RAM** (libérer la mémoire en 1 clic ou `Ctrl+Shift+M`, mode anti-saccades auto) et **Disque** (nettoyer les fichiers temporaires avec 5 niveaux de prudence). |
| **Système** | **Services Windows** (mis en pause temporairement sans rien dérégler), **Réseau & Ping** (diagnostic rapide + optimisations réversibles) et **Diagnostic Gamer** (vérifications Windows corrigées une par une). |
| **Paramètres** | Langue (Français/English), thème (Sombre/Clair), démarrage auto, mises à jour intégrées, **relance du tutoriel et du configurateur d'Opti**, et journal d'activité. |

---

## Est-ce sans danger pour mes jeux et mes fichiers ?

- **Zéro risque anti-cheat** — DFWOptimizer lit uniquement les informations publiques de Windows. Il n'injecte rien, ne modifie aucun fichier de jeu et ne touche ni à Vanguard, ni à EasyAntiCheat, ni à BattlEye.
- **Vos applis en jeu sont préservées** — Le configurateur automatique **Opti** exclut d'office **Discord, Blitz, Spotify, Overwolf, Valorant Tracker** et vos autres outils de vocal, clips, overlays et périphériques.
- **Vos fichiers personnels restent intacts** — Par défaut, le nettoyeur disque ne coche **ni** vos mots de passe, **ni** vos cookies, **ni** la Corbeille, **ni** vos téléchargements, **ni** vos caches de shaders GPU.
- **Retour en arrière garanti** — Avant chaque modification, DFWOptimizer enregistre un point de restauration (`state.json`). Même si le PC plante ou redémarre brutalement, tout est remis en place automatiquement au lancement suivant.
- **Liste de blocage impossible à contourner** — Windows, l'antivirus (Defender), les pilotes graphiques (NVIDIA/AMD/Intel) et DFWOptimizer lui-même ne peuvent jamais être fermés.

---

## Installation en 2 minutes

1. Allez dans la section **Releases** du dépôt GitHub et téléchargez **`DFWOptimizer-setup.exe`**.
2. Lancez l'installateur (il configure automatiquement le lancement discret au démarrage de Windows, sans fenêtre UAC à chaque allumage).
3. Au premier affichage, **Opti** vous guide et configure tout en **30 secondes** selon votre PC.
4. Fermez la fenêtre : DFWOptimizer veille dans les icônes cachées à **2,7 Mo de RAM**. Vous pouvez oublier qu'il existe !

*Bon à savoir : vous pouvez aussi télécharger `DFWOptimizer.exe` seul (version portable) ou mettre à jour l'app en 1 clic depuis **Paramètres → Installer et redémarrer**.*

---

## Pourquoi DFWOptimizer plutôt qu'un autre outil ?

| Critère | DFWOptimizer | Optimiseurs classiques (ex. Razer Cortex) | Nettoyeurs classiques / Electron |
| :--- | :---: | :---: | :---: |
| **RAM en jeu / veille** | **2,7 Mo** *(mesuré)* | Souvent nettement supérieure *(non mesuré ici)* | Souvent nettement supérieure *(non mesuré ici)* |
| **Publicités / compte obligatoire** | **Aucune** | Fréquentes | Fréquentes / offres « Pro » |
| **Respect anti-cheat** | **100 % passif** | Variable | Non pensé pour le jeu |
| **Nettoyage disque par défaut** | **Strictement sûr** *(explications en français)* | Opaque | Parfois agressif |
| **Restauration après la partie** | **Automatique & atomique (`state.json`)** | Variable | Absente |

**Outils qu'il peut remplacer à lui seul :** *WinMemoryCleaner / ISLC* (RAM), *CCleaner / FluentCleaner* (Disque), *Razer Cortex / Game Boosters* (Mode Jeu), *TCP Optimizer / DNS Jumper / AetherRoute* (Réseau & Ping).

---

<details>
<summary><strong>🔧 Détails techniques, ligne de commande (CLI) et compilation</strong></summary>

### Architecture des binaires

DFWOptimizer est écrit à **100 % en Rust natif** (`iced 0.14` + `wgpu` DX12 avec repli `tiny-skia`, zéro WebView2/Chromium/Electron) et fournit deux binaires partageant le même cœur :
- **`DFWOptimizer.exe`** — interface graphique responsive + daemon System Tray Win32 (destruction complète de la fenêtre à la fermeture vers le tray pour `0 Mo` VRAM et `2,7 Mo` RAM).
- **`DFWOptimizer-cli.exe`** — outil en ligne de commande portable et scriptable.

### Modules techniques principaux

| Module | Détails |
|---|---|
| **Détection passive** | `watch_processes`, Steam (`RunningAppID`), processus enfants des launchers (Steam, Riot, Epic, Battle.net, EA, Ubisoft, Xbox…), plein écran Direct3D (`SHQueryUserNotificationState`). **Zéro `OpenProcess`**. |
| **Fermeture & relance intelligente** | Fermeture par groupe (fenêtres visibles d'abord, puis apps tray). Séparation services Session 0 vs apps bureau. Relance non-Admin via jeton Explorer (`CreateProcessWithTokenW`), activation MSIX/Store (`IApplicationActivationManager`), support Squirrel (`Update.exe --processStart`), exclusions `relaunch_exclusions` et `game_whitelists`. |
| **Nettoyeur RAM (8 zones API Windows)** | *Working Set*, *Standby List*, *Standby List (basse priorité)*, *Cache de fichiers système*, *Pages modifiées*, *Cache de fichiers modifiés*, *Pages combinées*, *Cache du registre*. Anti-stutter en jeu (< 20 % libre, cooldown 3 min), raccourci `Ctrl+Shift+M`. |
| **Nettoyeur Disque (`Winapp2.ini` + COM)** | Parseur `Winapp2.ini` (4 128 règles) + base intégrée de repli + handlers COM `IEmptyVolumeCache` / `IEmptyVolumeCache2` (`Winsys.ini` & `Winsys2.ini`). 5 préréglages : **Défaut**, **Safe**, **Logoff risk**, **Agressif**, **Tout**. |
| **Réseau & Ping** | API Win32 natives (`GetAdaptersAddresses`, `IcmpSendEcho`/`IcmpSendEcho2Ex`, Path MTU DF). Nagle, MMCSS, QoS DSCP 46, DNS (Cloudflare/Google/Quad9/OpenDNS), NIC Power, LSO, WLAN autoconfig, MTU, Split Route (12 CIDRs Riot Direct + sniffer UDP passif) et relais transparent DNS/TLS chiffré DPAPI. |
| **Mises à jour intégrées** | WinHTTP HTTPS restreint à `*.github.com` / `*.githubusercontent.com`, contrôle **SHA-256 pure-Rust** contre `SHA256SUMS.txt` + validation d'en-tête PE, remplacement atomique sans retélécharger l'installeur. |

### Commandes CLI (`DFWOptimizer-cli.exe`)

```powershell
# Initialiser config.json (ajoutez --force pour écraser)
.\DFWOptimizer-cli.exe --init-config

# État courant (élévation, jeu détecté, state.json, RAM/CPU/VRAM)
.\DFWOptimizer-cli.exe --status

# Analyser en temps réel les apps consommant RAM/CPU/GPU/VRAM
.\DFWOptimizer-cli.exe --analyze

# Nettoyer immédiatement la RAM (droits administrateur requis)
.\DFWOptimizer-cli.exe --clean-memory
.\DFWOptimizer-cli.exe --clean-memory --areas standby,working_set,file_cache

# Analyser / nettoyer le disque (Winapp2.ini / Winsys)
.\DFWOptimizer-cli.exe --scan-disk
.\DFWOptimizer-cli.exe --clean-disk --category "Google Chrome"

# Diagnostic & optimisation réseau
.\DFWOptimizer-cli.exe --net-analyze
.\DFWOptimizer-cli.exe --net-optimize --dns cloudflare --route split
.\DFWOptimizer-cli.exe --net-restore

# Relais transparent AetherRoute (clé chiffrée DPAPI)
.\DFWOptimizer-cli.exe --set-relay --render-url https://votre-relais.onrender.com --tunnel-key VOTRE_CLE_32_128_CHARS

# Simulation sans modification / surveillance / activation / restauration
.\DFWOptimizer-cli.exe --dry-run --verbose
.\DFWOptimizer-cli.exe --watch
.\DFWOptimizer-cli.exe --on
.\DFWOptimizer-cli.exe --restore
.\DFWOptimizer-cli.exe --check-update
```

### Tâche de démarrage manuelle (PowerShell)

```powershell
# GUI minimisée au démarrage (administrateur)
powershell -ExecutionPolicy Bypass -File .\register-startup.ps1 -Action Install -ExePath "$PWD\DFWOptimizer.exe" -Arguments "--minimized"

# Désinstaller la tâche
powershell -ExecutionPolicy Bypass -File .\register-startup.ps1 -Action Uninstall
```

### Compilation depuis les sources

```powershell
cargo test --no-fail-fast
cargo build --release
```

Binaires générés :
- `target\release\DFWOptimizer.exe`
- `target\release\DFWOptimizer-cli.exe`

### Vérification PowerShell

```powershell
# Vérifier que le StartType des services n'est jamais modifié
Get-Service DiagTrack, MapsBroker, WSearch, SysMain | Select-Object Name, Status, StartType

# Vérifier le plan d'alimentation actif
powercfg /getactivescheme
```

</details>

---

## Remerciements et projets inspirants

DFWOptimizer n'aurait pas existé sans le travail remarquable de ces projets open source :

- **[iced](https://github.com/iced-rs/iced)** (`0.14`, `wgpu` DX12 + repli `tiny-skia`) — framework GUI pure-Rust (licence MIT).
- **[WinMemoryCleaner](https://github.com/IgorMundstein/WinMemoryCleaner)** par **Igor Mundstein** — référence pour le moteur de nettoyage mémoire natif Windows (réécrit en Rust).
- **[FluentCleaner](https://github.com/builtbybel/FluentCleaner)** par **builtbybel** — inspiration pour le nettoyeur disque moderne et les handlers COM `VolumeCaches` (réécrit en Rust).
- **[AetherRoute](https://github.com/Lakshay-exec/AetherRoute)** par **Lakshay-exec** — inspiration pour le Split Routing, Riot Direct, le sniffer UDP passif et le relais transparent DNS/TLS (réécrits en Rust).
- **[NGXSMK GameNet Optimizer](https://github.com/NGXSMK/ngxsmk-gamenet-optimizer)** par **NGXSMK** — inspiration pour le diagnostic réseau/DNS/MTU/Nagle/MMCSS/QoS (réécrits en Rust sans `OpenProcess`).
- **[Winapp2.ini](https://github.com/MoscaDotTo/Winapp2)** par la communauté **MoscaDotTo / Winapp2** — base communautaire de règles de nettoyage sous licence **[CC-BY-SA-4.0](https://github.com/MoscaDotTo/Winapp2/blob/master/License.md)** (attribution conservée dans `rules/Winapp2.ini`).
- **Écosystème Rust & outillage** : [`windows-sys`](https://github.com/microsoft/windows-rs), [`clap`](https://github.com/clap-rs/clap), [`serde`](https://github.com/serde-rs/serde), [`serde_json`](https://github.com/serde-rs/json), [`ctrlc`](https://github.com/Detegr/rust-ctrlc) et [Inno Setup](https://jrsoftware.org/isinfo.php).

---

## Licence des règles externes

Les règles contenues dans `rules/Winapp2.ini` sont soumises à la licence **[CC-BY-SA-4.0](https://github.com/MoscaDotTo/Winapp2/blob/master/License.md)** du projet Winapp2.

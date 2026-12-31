const LANG_STORAGE_KEY = 'dfw_lang';
const SUPPORTED_LANGUAGES = new Set(['fr', 'en']);

const TRANSLATIONS = {
  fr: {
    // Accessibility
    'a11y.skipLink': 'Aller au contenu principal',

    // Navigation
    'nav.brandAria': 'DFWOptimizer accueil',
    'nav.mainAria': 'Navigation principale',
    'nav.mobileAria': 'Navigation mobile',
    'nav.langAria': 'Changer la langue (FR/EN)',
    'nav.themeAria': 'Basculer le thème clair ou sombre',
    'nav.menuAria': 'Ouvrir le menu',
    'nav.footprint': 'Empreinte',
    'nav.opti': 'Opti',
    'nav.features': 'Modules',
    'nav.why': 'Pourquoi DFW',
    'nav.how': 'Fonctionnement',
    'nav.benchmark': 'Benchmark',
    'nav.faq': 'FAQ',
    'nav.download': 'Télécharger',

    // UI shared
    'ui.zoomHint': 'Agrandir',
    'ui.pause': 'Pause',
    'ui.closeLightbox': 'Fermer l’image',

    // Hero
    'hero.badge': 'Windows 11 x64 · Rust natif',
    'hero.badgeAntiCheat': 'Compatible anti-cheat',
    'hero.title': 'Votre PC prêt pour le jeu, automatiquement.',
    'hero.subtitle': 'Dès qu’un jeu démarre, DFWOptimizer met en pause les applications inutiles, libère la RAM et se retire dans les icônes cachées à 2,7 Mo de RAM et 0 Mo VRAM. Quand vous quittez, tout revient exactement comme avant.',
    'hero.ctaPrimary': 'Télécharger pour Windows 11',
    'hero.ctaPortable': 'Version portable (7,71 Mio)',
    'hero.ctaVideo': 'Voir la démo',
    'hero.trustAria': 'Garanties clés',
    'hero.trustRamVal': '2,7 Mo',
    'hero.trustRam': 'RAM en jeu',
    'hero.trustVramVal': '0 Mo',
    'hero.trustVram': 'VRAM en jeu',
    'hero.trustCpuVal': '0,1 %',
    'hero.trustCpu': 'CPU en veille',
    'hero.trustDropVal': '−97,8 %',
    'hero.trustDrop': 'RAM libérée',
    'hero.screenshotAria': 'Agrandir la capture d’écran du tableau de bord DFWOptimizer',
    'hero.screenshotCaption': 'Interface native Rust (iced 0.14 + wgpu DX12, sans WebView2).',

    // Hero Game Mode Demo
    'demo.title': 'Simulation Mode Jeu',
    'demo.statusIdle': 'Veille · 120,6 Mo UI ouverte',
    'demo.toggleBtn': 'Simuler le Mode Jeu',
    'demo.ramLabel': 'Empreinte RAM de DFWOptimizer',
    'demo.vramLabel': 'VRAM consommée par l’app',
    'demo.cpuLabel': 'CPU',
    'demo.pingLabel': 'Ping Ethernet',

    // Video Showcase
    'video.eyebrow': 'Démonstration 1080p · 60 fps',
    'video.title': 'DFWOptimizer en action',
    'video.desc': 'Découvrez en vidéo le lancement automatique du Mode Jeu, l’assistant Opti, la purge mémoire et la restauration après la partie.',
    'video.aria': 'Vidéo de démonstration de DFWOptimizer',
    'video.fallback': 'Votre navigateur ne lit pas la vidéo HTML5. Téléchargez la démonstration depuis GitHub.',

    // Footprint
    'footprint.eyebrow': 'Ultra-léger en arrière-plan',
    'footprint.title': 'De 120,6 Mo à 2,7 Mo de RAM dès que vous fermez la fenêtre',
    'footprint.desc': 'Contrairement aux optimiseurs lourds basés sur Chromium ou Electron, DFWOptimizer détruit sa fenêtre et son moteur graphique dès qu’elle passe dans les icônes cachées : 0 Mo VRAM et −97,8 % de mémoire vive en jeu.',
    'footprint.switchAria': 'Mode d’affichage de la consommation RAM',
    'footprint.btnMinimized': 'Minimisée / en jeu',
    'footprint.btnForeground': 'Fenêtre ouverte',
    'footprint.captionMinimized': '0,1 % CPU · 0 Mo VRAM · 3 changements de contexte/s · 0 processus enfant (0,017 % d’un PC 16 Go).',
    'footprint.bullet1': 'Fermeture (×) : repli discret dans les icônes cachées près de l’horloge.',
    'footprint.bullet2': 'Destruction complète de la fenêtre et du rendu DX12 (0 Mo de VRAM).',
    'footprint.bullet3': 'Architecture 64 bits native en Rust : sans WebView2, sans Chromium, sans service lourd.',
    'footprint.minAria': 'Agrandir la capture Gestionnaire des tâches en mode minimisé',
    'footprint.fgAria': 'Agrandir la capture Gestionnaire des tâches au premier plan',
    'footprint.proofMinTitle': 'Minimisée / en jeu',
    'footprint.proofMinMeta': '2,7 Mo RAM · 0,1 % CPU · 0 Mo VRAM · 3 ctx/s',
    'footprint.proofFgTitle': 'Fenêtre ouverte (maximum)',
    'footprint.proofFgMeta': '120,6 Mo RAM · 0,1 % CPU · 243 ctx/s · 0 enfant',

    // Opti Assistant
    'opti.eyebrow': 'Assistant intégré & Configurateur Auto',
    'opti.title': 'Opti configure tout pour vous',
    'opti.desc': 'Au premier lancement, Opti scanne votre PC et règle tout en 30 secondes. Il met en pause les applications gourmandes tout en protégeant vos outils de jeu favoris.',
    'opti.speechHappy': 'Salut ! Dès que tu fermes ma fenêtre, je veille dans les icônes cachées à 2,7 Mo de RAM et 0 Mo de VRAM.',
    'opti.moodsAria': 'Changer l’humeur d’Opti',
    'opti.autoplayAria': 'Mettre en pause ou reprendre le défilement des humeurs d’Opti',
    'opti.moodHappy': 'Accueil',
    'opti.moodScanning': 'Scan',
    'opti.moodGaming': 'En jeu',
    'opti.moodProud': 'Restauré',
    'opti.moodAlert': 'Alerte',
    'opti.moodThinking': 'Réflexion',
    'opti.moodSleepy': 'Veille',
    'opti.pokeHint': 'Bougez le curseur ou cliquez sur Opti ✨',
    'opti.pokeAria': 'Assistant Opti animé et interactif',
    'opti.presetsAria': 'Profils rapides Opti',
    'opti.presetSoft': 'Doux / Safe',
    'opti.presetBalanced': 'Équilibré ★',
    'opti.presetCompetitive': 'Compétitif',
    'opti.chatTitle': 'Chat Opti — donnez-lui des ordres directs',
    'opti.chatDesc': 'Testez en direct : demandez « quelle app consomme le plus ? », « vire les apps inutiles », « active le mode jeu » ou même une limite (ex. « overclock mon GPU »).',
    'opti.chatAria': 'Conversation avec Opti',
    'opti.chatStartersAria': 'Exemples de commandes',
    'opti.promptTopApp': 'Quelle app consomme le plus ?',
    'opti.promptKillUseless': 'Vire les apps inutiles',
    'opti.promptGameMode': 'Active le mode jeu',
    'opti.promptStutters': 'J’ai des saccades',
    'opti.chatPlaceholder': 'Ex. « quelle app consomme le plus ? », « vire ce qui sert à rien »…',
    'opti.chatSend': 'Envoyer',
    'opti.simTitle': 'Simulateur de pause intelligente',
    'opti.simDesc': 'Choisissez un profil Opti ou cochez vos apps pour voir la mémoire libérée instantanément.',
    'opti.simPauseLabel': 'Applications à mettre en pause',
    'opti.appBrowsers': 'Navigateurs',
    'opti.appWidgets': 'Widgets Windows 11',
    'opti.appOnedrive': 'OneDrive & Updaters',
    'opti.simProtectedLabel': 'Compagnons protégés (jamais fermés par Opti)',
    'opti.totalRam': 'RAM libérée',
    'opti.totalVram': 'VRAM libérée',
    'opti.totalCount': 'Applis sélectionnées',

    // 6 Modules Bento Grid
    'features.eyebrow': 'Tout dans une seule app',
    'features.title': '6 outils essentiels, zéro surcharge',
    'features.desc': 'DFWOptimizer réunit les fonctions essentielles de quatre outils distincts dans une seule application native sans publicité.',
    'features.m1Title': 'Accueil & assistant Opti',
    'features.m1Desc': 'Opti animé et présent dans les 6 onglets : score santé /100, diagnostic par symptôme, profils 1-clic (Doux, Équilibré, Compétitif) et actions directes « Activer le mode jeu » ou « Optimiser sans fermer d’app ».',
    'features.m1Tag': 'Configurateur 30 s',
    'features.m2Title': 'Mes Jeux',
    'features.m2Desc': 'Détecte automatiquement vos jeux Steam, Riot, Epic, Xbox et plein écran Direct3D. Définissez des exceptions propres à chaque jeu (ex. garder Blitz sur League of Legends).',
    'features.m3Title': 'Applications',
    'features.m3Desc': 'Affiche en langage clair ce qui consomme RAM, CPU et VRAM. Choisissez librement ce qui se met en pause et ce qui reste protégé dans votre whitelist.',
    'features.m4Title': 'Nettoyage RAM & Disque',
    'features.m4Desc': 'Purge 8 zones mémoire Windows (Standby List, Working Set, cache système) avec mode anti-saccades automatique sous 20 % libre. Nettoyeur disque basé sur 4 139 règles (Winapp2 + Winsys) et 5 niveaux de prudence, sans toucher aux mots de passe ni aux shaders GPU par défaut.',
    'features.m4Tag1': '8 zones API Windows',
    'features.m4Tag2': '4 139 règles · 7,25 s',
    'features.m5Title': 'Système, Réseau & Ping',
    'features.m5Desc': 'Services Windows mis en pause temporairement sans modifier leur démarrage. Diagnostic réseau complet en 0,93 s (ping, DNS, MTU, serveurs de jeu) et optimisations réversibles (Nagle, MMCSS, QoS DSCP 46, Split Route).',
    'features.m6Title': 'Paramètres & Mises à jour',
    'features.m6Desc': 'FR/EN, thème sombre ou clair, démarrage auto discret, relance d’Opti et mises à jour intégrées vérifiées en SHA-256 depuis GitHub Releases.',

    // Why DFWOptimizer
    'why.eyebrow': 'Pourquoi DFWOptimizer',
    'why.title': 'Une seule app légère à la place de quatre',
    'why.desc': 'Sélectionnez les utilitaires que vous utilisez déjà pour voir ce que DFWOptimizer remplace au quotidien, sans publicité ni surcouche lourde.',
    'why.replaceAria': 'Calculateur d’applications remplacées',
    'why.repBoosterTitle': 'Mode Jeu automatique',
    'why.repBoosterDesc': 'Met en pause vos applis lourdes dès le lancement du jeu et restaure tout à la fermeture.',
    'why.repRamTitle': 'Nettoyage RAM natif',
    'why.repRamDesc': 'Purge 8 zones mémoire Windows et évite les saccades sous 20 % de RAM libre.',
    'why.repDiskTitle': 'Nettoyage disque sûr',
    'why.repDiskDesc': '4 139 règles communautaires avec 5 niveaux de prudence et explications claires.',
    'why.repNetTitle': 'Diagnostic Réseau & Ping',
    'why.repNetDesc': 'Analyse ping, DNS, MTU et serveurs de jeu en 0,93 s avec réglages réversibles.',
    'why.summaryDefault': '4 logiciels remplacés → 1 seule app · 2,7 Mo en jeu',
    'why.tagBooster': 'Mode Jeu',
    'why.tagRam': 'RAM 8 zones',
    'why.tagDisk': 'Disque 4 139 règles',
    'why.tagNetwork': 'Réseau 0,93 s',
    'why.compareTitle': 'Comparaison rapide',
    'why.filterAria': 'Filtrer les critères de comparaison',
    'why.filterAll': 'Tous',
    'why.filterLight': 'Légèreté',
    'why.filterSafety': 'Sécurité',
    'why.filterComfort': 'Confort',
    'why.colCriteria': 'Critère',
    'why.colBoosters': 'Optimiseurs gaming classiques',
    'why.colCleaners': 'Nettoyeurs classiques / Electron',
    'why.rowFootprint': 'Empreinte en jeu',
    'why.dfwFootprint': '2,7 Mo RAM · 0 Mo VRAM',
    'why.boostersFootprint': 'Souvent nettement supérieure',
    'why.cleanersFootprint': 'Souvent nettement supérieure',
    'why.rowAds': 'Publicités & offres Pro',
    'why.dfwAds': 'Aucune',
    'why.boostersAds': 'Fréquentes',
    'why.cleanersAds': 'Fréquentes',
    'why.rowTelemetry': 'Télémétrie',
    'why.dfwTelemetry': 'Aucune, 100 % local',
    'why.boostersTelemetry': 'Compte souvent requis',
    'why.cleanersTelemetry': 'Variable selon l’éditeur',
    'why.rowAnticheat': 'Respect anti-cheat',
    'why.dfwAnticheat': '100 % passif',
    'why.boostersAnticheat': 'Variable',
    'why.cleanersAnticheat': 'Non pensé pour le jeu',
    'why.rowRestore': 'Restauration après crash',
    'why.dfwRestore': 'Automatique (state.json)',
    'why.boostersRestore': 'Variable',
    'why.cleanersRestore': 'Absente',
    'why.rowDisk': 'Nettoyage disque par défaut',
    'why.dfwDisk': 'Strictement sûr',
    'why.boostersDisk': 'Opaque',
    'why.cleanersDisk': 'Parfois agressif',

    // How it works (5 steps)
    'how.eyebrow': 'Cycle automatique et réversible',
    'how.title': 'Comment ça marche en 5 étapes',
    'how.desc': 'Aucun réglage complexe après l’installation : tout s’exécute automatiquement, puis revient à l’état exact d’origine — même après un redémarrage brutal.',
    'how.tablistAria': 'Étapes du cycle automatique',
    'how.autoplayAria': 'Mettre en pause ou reprendre le défilement des étapes',
    'how.step0Label': 'Veille discrète',
    'how.step1Label': 'Détection du jeu',
    'how.step2Label': 'Photo state.json',
    'how.step3Label': 'Session optimisée',
    'how.step4Label': 'Restauration auto',
    'how.step0Title': '01 · Veille silencieuse dans les icônes cachées',
    'how.step0Badge': '2,7 Mo RAM · 0,1 % CPU',
    'how.step0Body': 'Lorsque vous fermez la fenêtre (×), DFWOptimizer détruit son moteur graphique et reste en veille dans la zone de notification Windows. Zéro VRAM utilisée, zéro pop-up, prêt à réagir dès le lancement d’un jeu.',

    // Benchmark
    'bench.eyebrow': 'Benchmarks',
    'bench.title': 'Performances en conditions réelles',
    'bench.desc': 'Machine de test : AMD Ryzen 5 5500 (6 cœurs / 12 threads) · NVIDIA GeForce RTX 4060 · 16 Go RAM (16 276 Mo) · Windows 11 Pro 26H1.',
    'bench.kpiDisk': 'Disque nettoyé',
    'bench.kpiRam': 'RAM libérée',
    'bench.kpiApps': 'Applis mises en pause',
    'bench.kpiNet': 'Diagnostic réseau (100/100)',
    'bench.kpiScan': 'Scan disque (4 139 règles)',
    'bench.kpiPing': 'Ping Ethernet',
    'bench.sessionsTitle': 'RAM libérée par session',
    'bench.sessionsDesc': 'Relevés enregistrés sur de vraies parties.',
    'bench.sessionsTabsAria': 'Choisir une session de jeu',
    'bench.tab0': 'VALORANT · Multi-apps',
    'bench.tab1': 'VALORANT · 37 min',
    'bench.tab2': 'League of Legends',
    'bench.focusRam': 'RAM libérée',
    'bench.focusProcs': 'Processus fermés',
    'bench.focusServices': 'Services en pause',
    'bench.focusRelaunch': 'Applis relancées',
    'bench.focusStatus': 'Restauration',
    'bench.focusStatus0': '1 échec',
    'bench.s1Sub': '(multi-apps)',
    'bench.s1Meta': '114 processus fermés · 31 services · 8 applis relancées · 1 échec',
    'bench.s2Sub': '(37 min)',
    'bench.s2Meta': '54 processus fermés · 33 services · 5 applis relancées · 0 échec',
    'bench.s3Meta': '103 processus fermés · 33 services · 10 applis relancées · 1 échec',
    'bench.analyzeTitle': 'Ce qui tourne en fond avant de jouer',
    'bench.analyzeDesc': 'Applications détectées en arrière-plan sur la machine de test.',
    'bench.a1Action': 'Action : mis en pause puis relancé après le jeu',
    'bench.a2Action': 'Action : mis en pause (WebView2 géré à la demande)',
    'bench.a3Action': 'Action : configurable selon vos besoins',
    'bench.aProtected': 'Protégé — reste ouvert en jeu',
    'bench.disclaimerTitle': 'Note :',
    'bench.disclaimerBody': 'le gain en jeu dépend de votre matériel, du jeu lancé et des applications ouvertes avant la partie.',

    // Download Center
    'dl.eyebrow': 'Gratuit · Open source · Zéro publicité',
    'dl.title': 'Centre de téléchargement',
    'dl.desc': 'Téléchargez directement la dernière version officielle depuis GitHub Releases. Les liens fonctionnent en téléchargement direct et la somme SHA-256 est vérifiable.',
    'dl.versionLabel': 'Version',
    'dl.dateLabel': 'Publication',
    'dl.downloadsLabel': 'Téléchargements',
    'dl.notesLink': 'Voir les notes de version →',
    'dl.recommended': 'Recommandé',
    'dl.setupTitle': 'Installateur Windows 11',
    'dl.setupDesc': 'Configure automatiquement le lancement discret au démarrage sans fenêtre UAC à chaque allumage. Opti vous guide ensuite en 30 secondes.',
    'dl.setupBtn': 'Télécharger l’installateur',
    'dl.portableBadge': 'Portable',
    'dl.guiTitle': 'Application graphique seule',
    'dl.guiDesc': 'Binaire natif autonome avec interface graphique et icône dans la zone de notification, sans installation requise.',
    'dl.guiBtn': 'Télécharger la GUI',
    'dl.cliBadge': 'Scriptable',
    'dl.cliTitle': 'Ligne de commande (CLI)',
    'dl.cliDesc': 'Idéal pour automatiser les diagnostics (--analyze, --net-analyze, --scan-disk) et la purge mémoire depuis PowerShell.',
    'dl.cliBtn': 'Télécharger la CLI',
    'dl.shaTitle': 'Vérification d’intégrité SHA-256',
    'dl.shaDesc': 'Comparez l’empreinte du fichier téléchargé avec le fichier officiel SHA256SUMS.txt.',
    'dl.shaDownload': 'SHA256SUMS.txt',
    'dl.shaCopy': 'Copier la commande PowerShell',

    // FAQ
    'faq.eyebrow': 'Sécurité & réponses claires',
    'faq.title': 'Questions fréquentes',
    'faq.desc': 'Tout ce qu’il faut savoir avant d’installer DFWOptimizer sur votre PC de jeu.',
    'faq.q1': 'Est-ce sans risque pour les anti-cheats (Vanguard, EAC, BattlEye) ?',
    'faq.a1': 'Oui. DFWOptimizer est 100 % passif : il lit uniquement les informations publiques de Windows (aucun OpenProcess, aucune injection, aucune modification de fichier de jeu) et ne touche ni à Vanguard, ni à EasyAntiCheat, ni à BattlEye.',
    'faq.q2': 'Est-ce que Discord, Spotify ou mes overlays vont être fermés ?',
    'faq.a2': 'Non. Le configurateur automatique d’Opti exclut d’office Discord, Spotify, Blitz.gg, Overwolf, Valorant Tracker, Medal.tv, OBS et vos outils de périphériques. Vous pouvez ajuster la liste à tout moment.',
    'faq.q3': 'Que se passe-t-il si mon PC plante pendant une partie ?',
    'faq.a3': 'Avant toute modification, DFWOptimizer enregistre un point de restauration dans state.json. Même après une coupure de courant ou un redémarrage brutal, vos services et votre plan d’alimentation sont remis en place automatiquement au lancement suivant.',
    'faq.q4': 'Le nettoyeur disque peut-il supprimer mes mots de passe ou mes téléchargements ?',
    'faq.a4': 'Non. Par défaut, le mode sûr ne coche ni vos mots de passe, ni vos cookies, ni la Corbeille, ni vos téléchargements, ni vos caches de shaders GPU.',
    'faq.q5': 'L’application collecte-t-elle des données personnelles ou affiche-t-elle de la pub ?',
    'faq.a5': 'Aucune publicité, aucun compte obligatoire et zéro télémétrie. Le seul appel réseau optionnel sert à vérifier les mises à jour sur GitHub Releases avec contrôle SHA-256.',
    'faq.q6': 'Windows peut-il empêcher DFWOptimizer de fermer des composants critiques ?',
    'faq.a6': 'Une liste de blocage interne impossible à contourner protège Windows, l’antivirus Defender, les pilotes graphiques (NVIDIA, AMD, Intel) et DFWOptimizer lui-même.',

    // Footer
    'footer.tagline': 'Rust natif (iced 0.14 + wgpu DX12). Gratuit, local, sans publicité et respectueux des anti-cheats.',
    'footer.linksTitle': 'Liens',
    'footer.repo': 'Dépôt GitHub',
    'footer.releases': 'Dernière release',
    'footer.issues': 'Signaler un bug',
    'footer.creditsTitle': 'Remerciements open source',
    'footer.creditsBody': 'Écrit en Rust avec iced 0.14. Inspiré par WinMemoryCleaner (Igor Mundstein), FluentCleaner (builtbybel), AetherRoute (Lakshay-exec) et NGXSMK GameNet Optimizer (réécrits en Rust). Règles de nettoyage disque issues de Winapp2.ini sous licence CC-BY-SA-4.0.',
    'footer.copy': 'DFWOptimizer · DualsFWShield · Windows 11 x64'
  },

  en: {
    // Accessibility
    'a11y.skipLink': 'Skip to main content',

    // Navigation
    'nav.brandAria': 'DFWOptimizer home',
    'nav.mainAria': 'Main navigation',
    'nav.mobileAria': 'Mobile navigation',
    'nav.langAria': 'Switch language (FR/EN)',
    'nav.themeAria': 'Toggle light or dark theme',
    'nav.menuAria': 'Open navigation menu',
    'nav.footprint': 'Footprint',
    'nav.opti': 'Opti',
    'nav.features': 'Modules',
    'nav.why': 'Why DFW',
    'nav.how': 'How it works',
    'nav.benchmark': 'Benchmark',
    'nav.faq': 'FAQ',
    'nav.download': 'Download',

    // UI shared
    'ui.zoomHint': 'Zoom',
    'ui.pause': 'Pause',
    'ui.closeLightbox': 'Close image',

    // Hero
    'hero.badge': 'Windows 11 x64 · Native Rust',
    'hero.badgeAntiCheat': 'Anti-cheat safe',
    'hero.title': 'Your PC ready to game, automatically.',
    'hero.subtitle': 'As soon as a game launches, DFWOptimizer pauses unnecessary apps, frees RAM and slips into the system tray at 2.7 MB RAM and 0 MB VRAM. When you quit, everything comes back exactly as before.',
    'hero.ctaPrimary': 'Download for Windows 11',
    'hero.ctaPortable': 'Portable build (7.71 MiB)',
    'hero.ctaVideo': 'Watch demo',
    'hero.trustAria': 'Key guarantees',
    'hero.trustRamVal': '2.7 MB',
    'hero.trustRam': 'RAM in game',
    'hero.trustVramVal': '0 MB',
    'hero.trustVram': 'VRAM in game',
    'hero.trustCpuVal': '0.1%',
    'hero.trustCpu': 'Idle CPU',
    'hero.trustDropVal': '−97.8%',
    'hero.trustDrop': 'RAM reduced',
    'hero.screenshotAria': 'Enlarge DFWOptimizer dashboard screenshot',
    'hero.screenshotCaption': 'Native Rust interface (iced 0.14 + wgpu DX12, no WebView2).',

    // Hero Game Mode Demo
    'demo.title': 'Game Mode Simulation',
    'demo.statusIdle': 'Idle · 120.6 MB UI open',
    'demo.toggleBtn': 'Simulate Game Mode',
    'demo.ramLabel': 'DFWOptimizer RAM footprint',
    'demo.vramLabel': 'App VRAM usage',
    'demo.cpuLabel': 'CPU',
    'demo.pingLabel': 'Ethernet Ping',

    // Video Showcase
    'video.eyebrow': '1080p · 60 fps showcase',
    'video.title': 'DFWOptimizer in action',
    'video.desc': 'Watch automatic Game Mode activation, the Opti assistant, memory purging and full restore after exiting a game.',
    'video.aria': 'DFWOptimizer showcase video',
    'video.fallback': 'Your browser does not support HTML5 video. Download the demo directly from GitHub.',

    // Footprint
    'footprint.eyebrow': 'Ultra-light in the background',
    'footprint.title': 'From 120.6 MB down to 2.7 MB RAM when you close the window',
    'footprint.desc': 'Unlike heavy Chromium or Electron optimizers, DFWOptimizer destroys its window and graphics engine the moment it minimizes to the tray: 0 MB VRAM and −97.8% RAM in game.',
    'footprint.switchAria': 'Switch RAM usage view',
    'footprint.btnMinimized': 'Minimized / in game',
    'footprint.btnForeground': 'Window open',
    'footprint.captionMinimized': '0.1% CPU · 0 MB VRAM · 3 context switches/s · 0 child processes (0.017% of a 16 GB PC).',
    'footprint.bullet1': 'Close button (×): folds silently into the hidden tray icons near the clock.',
    'footprint.bullet2': 'Full destruction of the window and DX12 renderer (0 MB VRAM).',
    'footprint.bullet3': 'Native 64-bit Rust binary: no WebView2, no Chromium, no heavy background service.',
    'footprint.minAria': 'Enlarge Windows Task Manager screenshot (minimized)',
    'footprint.fgAria': 'Enlarge Windows Task Manager screenshot (foreground)',
    'footprint.proofMinTitle': 'Minimized / in game',
    'footprint.proofMinMeta': '2.7 MB RAM · 0.1% CPU · 0 MB VRAM · 3 ctx/s',
    'footprint.proofFgTitle': 'Window open (peak)',
    'footprint.proofFgMeta': '120.6 MB RAM · 0.1% CPU · 243 ctx/s · 0 child',

    // Opti Assistant
    'opti.eyebrow': 'Built-in Assistant & Auto Configurator',
    'opti.title': 'Opti configures everything for you',
    'opti.desc': 'On first launch, Opti scans your PC and configures everything in 30 seconds — pausing heavy background apps while protecting your in-game companions.',
    'opti.speechHappy': 'Hi! The moment you close my window, I wait silently in the system tray using 2.7 MB RAM and 0 MB VRAM.',
    'opti.moodsAria': 'Change Opti mood',
    'opti.autoplayAria': 'Pause or resume Opti mood rotation',
    'opti.moodHappy': 'Welcome',
    'opti.moodScanning': 'Scan',
    'opti.moodGaming': 'In game',
    'opti.moodProud': 'Restored',
    'opti.moodAlert': 'Alert',
    'opti.moodThinking': 'Thinking',
    'opti.moodSleepy': 'Standby',
    'opti.pokeHint': 'Move your cursor or click Opti ✨',
    'opti.pokeAria': 'Animated interactive Opti assistant',
    'opti.presetsAria': 'Quick Opti presets',
    'opti.presetSoft': 'Soft / Safe',
    'opti.presetBalanced': 'Balanced ★',
    'opti.presetCompetitive': 'Competitive',
    'opti.chatTitle': 'Opti Chat — give direct commands',
    'opti.chatDesc': 'Try it live: ask "which app uses the most?", "kill useless apps", "enable game mode", or even an out-of-scope task (e.g. "overclock my GPU").',
    'opti.chatAria': 'Conversation with Opti',
    'opti.chatStartersAria': 'Example commands',
    'opti.promptTopApp': 'Which app uses the most?',
    'opti.promptKillUseless': 'Kill useless apps',
    'opti.promptGameMode': 'Enable game mode',
    'opti.promptStutters': 'My game is stuttering',
    'opti.chatPlaceholder': 'e.g. "which app uses the most?", "kill useless apps"…',
    'opti.chatSend': 'Send',
    'opti.simTitle': 'Smart Pause Simulator',
    'opti.simDesc': 'Pick an Opti preset or toggle apps to immediately see how much memory is freed.',
    'opti.simPauseLabel': 'Apps to pause during games',
    'opti.appBrowsers': 'Browsers',
    'opti.appWidgets': 'Windows 11 Widgets',
    'opti.appOnedrive': 'OneDrive & Updaters',
    'opti.simProtectedLabel': 'Protected companions (never closed by Opti)',
    'opti.totalRam': 'RAM freed',
    'opti.totalVram': 'VRAM freed',
    'opti.totalCount': 'Selected apps',

    // 6 Modules Bento Grid
    'features.eyebrow': 'Everything in one app',
    'features.title': '6 essential tools, zero bloat',
    'features.desc': 'DFWOptimizer brings together the core features of four separate utilities inside a single ad-free native app.',
    'features.m1Title': 'Home & Opti assistant',
    'features.m1Desc': 'Animated Opti across all 6 tabs: health score /100, symptom Q&A, 1-click presets (Soft, Balanced, Competitive), plus direct "Enable Game Mode" and "Optimize without closing apps" actions.',
    'features.m1Tag': '30 s configurator',
    'features.m2Title': 'My Games',
    'features.m2Desc': 'Automatically detects Steam, Riot, Epic, Xbox and fullscreen Direct3D games. Set per-game exceptions (e.g. keep Blitz running for League of Legends).',
    'features.m3Title': 'Applications',
    'features.m3Desc': 'Shows in plain language what uses RAM, CPU and VRAM. Choose freely what pauses during games and what stays protected on your whitelist.',
    'features.m4Title': 'RAM & Disk Cleaner',
    'features.m4Desc': 'Purges 8 Windows memory areas (Standby List, Working Set, system cache) with automatic anti-stutter below 20% free. Disk cleaner powered by 4,139 rules (Winapp2 + Winsys) and 5 safety tiers, never touching passwords or GPU shaders by default.',
    'features.m4Tag1': '8 Windows API areas',
    'features.m4Tag2': '4,139 rules · 7.25 s',
    'features.m5Title': 'System, Network & Ping',
    'features.m5Desc': 'Windows services paused temporarily without changing their Startup Type. Full network diagnostic in 0.93 s (ping, DNS, MTU, game servers) and reversible tweaks (Nagle, MMCSS, QoS DSCP 46, Split Route).',
    'features.m6Title': 'Settings & Updates',
    'features.m6Desc': 'EN/FR, dark or light theme, silent autostart, relaunch Opti anytime and built-in updates verified with SHA-256 from GitHub Releases.',

    // Why DFWOptimizer
    'why.eyebrow': 'Why DFWOptimizer',
    'why.title': 'One lightweight app instead of four',
    'why.desc': 'Select the utilities you already use to see what DFWOptimizer replaces every day — with zero ads and zero heavy overlay.',
    'why.replaceAria': 'Replaced applications calculator',
    'why.repBoosterTitle': 'Automatic Game Mode',
    'why.repBoosterDesc': 'Pauses heavy background apps as soon as your game launches and restores everything when you exit.',
    'why.repRamTitle': 'Native RAM cleaner',
    'why.repRamDesc': 'Purges 8 Windows memory areas and prevents stutters below 20% free RAM.',
    'why.repDiskTitle': 'Safe disk cleanup',
    'why.repDiskDesc': '4,139 community rules across 5 safety tiers with plain-language explanations.',
    'why.repNetTitle': 'Network & Ping diagnostic',
    'why.repNetDesc': 'Checks ping, DNS, MTU and game servers in 0.93 s with fully reversible tweaks.',
    'why.summaryDefault': '4 apps replaced → 1 single app · 2.7 MB in game',
    'why.tagBooster': 'Game Mode',
    'why.tagRam': 'RAM 8 areas',
    'why.tagDisk': 'Disk 4,139 rules',
    'why.tagNetwork': 'Network 0.93 s',
    'why.compareTitle': 'Quick comparison',
    'why.filterAria': 'Filter comparison criteria',
    'why.filterAll': 'All',
    'why.filterLight': 'Lightweight',
    'why.filterSafety': 'Safety',
    'why.filterComfort': 'Comfort',
    'why.colCriteria': 'Criteria',
    'why.colBoosters': 'Classic game boosters',
    'why.colCleaners': 'Classic / Electron cleaners',
    'why.rowFootprint': 'In-game footprint',
    'why.dfwFootprint': '2.7 MB RAM · 0 MB VRAM',
    'why.boostersFootprint': 'Often much higher',
    'why.cleanersFootprint': 'Often much higher',
    'why.rowAds': 'Ads & Pro upsells',
    'why.dfwAds': 'None',
    'why.boostersAds': 'Frequent',
    'why.cleanersAds': 'Frequent',
    'why.rowTelemetry': 'Telemetry',
    'why.dfwTelemetry': 'None, 100% local',
    'why.boostersTelemetry': 'Account often required',
    'why.cleanersTelemetry': 'Varies by vendor',
    'why.rowAnticheat': 'Anti-cheat safety',
    'why.dfwAnticheat': '100% passive',
    'why.boostersAnticheat': 'Variable',
    'why.cleanersAnticheat': 'Not built for gaming',
    'why.rowRestore': 'Crash recovery',
    'why.dfwRestore': 'Automatic (state.json)',
    'why.boostersRestore': 'Variable',
    'why.cleanersRestore': 'None',
    'why.rowDisk': 'Default disk cleaning',
    'why.dfwDisk': 'Strictly safe',
    'why.boostersDisk': 'Opaque',
    'why.cleanersDisk': 'Sometimes aggressive',

    // How it works (5 steps)
    'how.eyebrow': 'Automatic & reversible cycle',
    'how.title': 'How it works in 5 steps',
    'how.desc': 'Zero complex setup after install: everything runs automatically and restores to the exact original state — even after a hard reboot.',
    'how.tablistAria': 'Automatic cycle steps',
    'how.autoplayAria': 'Pause or resume automatic step rotation',
    'how.step0Label': 'Tray standby',
    'how.step1Label': 'Game detected',
    'how.step2Label': 'state.json snapshot',
    'how.step3Label': 'Optimized session',
    'how.step4Label': 'Auto restore',
    'how.step0Title': '01 · Silent standby in the system tray',
    'how.step0Badge': '2.7 MB RAM · 0.1% CPU',
    'how.step0Body': 'When you close the window (×), DFWOptimizer destroys its graphics engine and stays quiet in the Windows notification area. Zero VRAM used, zero pop-ups, ready the instant a game launches.',

    // Benchmark
    'bench.eyebrow': 'Benchmarks',
    'bench.title': 'Real-world performance',
    'bench.desc': 'Test machine: AMD Ryzen 5 5500 (6 cores / 12 threads) · NVIDIA GeForce RTX 4060 · 16 GB RAM (16,276 MB) · Windows 11 Pro 26H1.',
    'bench.kpiDisk': 'Disk cleaned',
    'bench.kpiRam': 'RAM freed',
    'bench.kpiApps': 'Apps paused',
    'bench.kpiNet': 'Network diag (100/100)',
    'bench.kpiScan': 'Disk scan (4,139 rules)',
    'bench.kpiPing': 'Ethernet Ping',
    'bench.sessionsTitle': 'RAM freed per session',
    'bench.sessionsDesc': 'Recorded across real gameplay sessions.',
    'bench.sessionsTabsAria': 'Select a game session',
    'bench.tab0': 'VALORANT · Multi-app',
    'bench.tab1': 'VALORANT · 37 min',
    'bench.tab2': 'League of Legends',
    'bench.focusRam': 'RAM freed',
    'bench.focusProcs': 'Processes closed',
    'bench.focusServices': 'Services paused',
    'bench.focusRelaunch': 'Apps relaunched',
    'bench.focusStatus': 'Restore',
    'bench.focusStatus0': '1 failure',
    'bench.s1Sub': '(multi-app)',
    'bench.s1Meta': '114 processes closed · 31 services · 8 apps relaunched · 1 failure',
    'bench.s2Sub': '(37 min)',
    'bench.s2Meta': '54 processes closed · 33 services · 5 apps relaunched · 0 failures',
    'bench.s3Meta': '103 processes closed · 33 services · 10 apps relaunched · 1 failure',
    'bench.analyzeTitle': 'What runs in the background before you play',
    'bench.analyzeDesc': 'Background apps detected on the test machine.',
    'bench.a1Action': 'Action: paused, then relaunched after the game',
    'bench.a2Action': 'Action: paused (WebView2 handled on demand)',
    'bench.a3Action': 'Action: configurable to your needs',
    'bench.aProtected': 'Protected — stays open in game',
    'bench.disclaimerTitle': 'Note:',
    'bench.disclaimerBody': 'in-game gains depend on your hardware, the game, and what was running beforehand.',

    // Download Center
    'dl.eyebrow': 'Free · Open source · Zero ads',
    'dl.title': 'Download Center',
    'dl.desc': 'Download the latest official release directly from GitHub Releases. Links are direct downloads with verifiable SHA-256 checksums.',
    'dl.versionLabel': 'Version',
    'dl.dateLabel': 'Released',
    'dl.downloadsLabel': 'Downloads',
    'dl.notesLink': 'View release notes →',
    'dl.recommended': 'Recommended',
    'dl.setupTitle': 'Windows 11 Installer',
    'dl.setupDesc': 'Automatically configures silent launch at startup with no UAC prompt on boot. Opti then guides you through setup in 30 seconds.',
    'dl.setupBtn': 'Download installer',
    'dl.portableBadge': 'Portable',
    'dl.guiTitle': 'Standalone GUI binary',
    'dl.guiDesc': 'Self-contained native binary with graphical interface and system tray icon, no installation required.',
    'dl.guiBtn': 'Download GUI',
    'dl.cliBadge': 'Scriptable',
    'dl.cliTitle': 'Command-line tool (CLI)',
    'dl.cliDesc': 'Ideal for automating diagnostics (--analyze, --net-analyze, --scan-disk) and memory purges from PowerShell.',
    'dl.cliBtn': 'Download CLI',
    'dl.shaTitle': 'SHA-256 integrity check',
    'dl.shaDesc': 'Compare the downloaded file hash against the official SHA256SUMS.txt file.',
    'dl.shaDownload': 'SHA256SUMS.txt',
    'dl.shaCopy': 'Copy PowerShell command',

    // FAQ
    'faq.eyebrow': 'Safety & straight answers',
    'faq.title': 'Frequently Asked Questions',
    'faq.desc': 'Everything you should know before installing DFWOptimizer on your gaming PC.',
    'faq.q1': 'Is it safe with anti-cheats (Vanguard, EAC, BattlEye)?',
    'faq.a1': 'Yes. DFWOptimizer is 100% passive: it only reads public Windows information (no OpenProcess, no injection, no game file changes) and never touches Vanguard, EasyAntiCheat or BattlEye.',
    'faq.q2': 'Will Discord, Spotify or my overlays be closed?',
    'faq.a2': 'No. Opti’s auto configurator excludes Discord, Spotify, Blitz.gg, Overwolf, Valorant Tracker, Medal.tv, OBS and peripheral tools by default. You can customize the list anytime.',
    'faq.q3': 'What happens if my PC crashes mid-game?',
    'faq.a3': 'Before making any change, DFWOptimizer saves a restore point to state.json. Even after a power loss or hard reboot, your services and power plan are automatically restored on the next launch.',
    'faq.q4': 'Can the disk cleaner delete my passwords or downloads?',
    'faq.a4': 'No. By default, safe mode never checks passwords, cookies, Recycle Bin, downloads or GPU shader caches.',
    'faq.q5': 'Does the app collect personal data or show ads?',
    'faq.a5': 'Zero ads, no mandatory account and zero telemetry. The only optional network request checks GitHub Releases for updates with SHA-256 verification.',
    'faq.q6': 'Can DFWOptimizer accidentally close critical Windows components?',
    'faq.a6': 'A hardcoded non-bypassable blocklist protects Windows, Defender antivirus, GPU drivers (NVIDIA, AMD, Intel) and DFWOptimizer itself.',

    // Footer
    'footer.tagline': 'Native Rust (iced 0.14 + wgpu DX12). Free, local, ad-free and anti-cheat safe.',
    'footer.linksTitle': 'Links',
    'footer.repo': 'GitHub repository',
    'footer.releases': 'Latest release',
    'footer.issues': 'Report a bug',
    'footer.creditsTitle': 'Open-source credits',
    'footer.creditsBody': 'Written in Rust with iced 0.14. Inspired by WinMemoryCleaner (Igor Mundstein), FluentCleaner (builtbybel), AetherRoute (Lakshay-exec) and NGXSMK GameNet Optimizer (rewritten in Rust). Disk cleaning rules from Winapp2.ini under CC-BY-SA-4.0.',
    'footer.copy': 'DFWOptimizer · DualsFWShield · Windows 11 x64'
  }
};

const normalizeLanguage = (lang) => (SUPPORTED_LANGUAGES.has(lang) ? lang : 'fr');

const readStoredLanguage = () => {
  try {
    const saved = globalThis.localStorage?.getItem(LANG_STORAGE_KEY);
    if (SUPPORTED_LANGUAGES.has(saved)) {
      return saved;
    }
  } catch {
    // Ignore storage access errors.
  }
  return null;
};

let currentLanguage = readStoredLanguage() || 'fr';

export const getLanguage = () => currentLanguage;

export const t = (key, lang = currentLanguage) => {
  const normalized = normalizeLanguage(lang);
  return TRANSLATIONS[normalized]?.[key]
    ?? TRANSLATIONS.fr?.[key]
    ?? key;
};

export const applyTranslations = (lang = currentLanguage) => {
  const normalized = normalizeLanguage(lang);
  currentLanguage = normalized;

  document.documentElement.lang = normalized;

  document.title = normalized === 'en'
    ? 'DFWOptimizer — Your PC ready to game, automatically (2.7 MB RAM)'
    : 'DFWOptimizer — Votre PC prêt pour le jeu, automatiquement (2,7 Mo RAM)';

  document.querySelectorAll('[data-i18n]').forEach((el) => {
    const key = el.getAttribute('data-i18n');
    if (!key) return;
    const value = t(key, normalized);
    if (typeof value === 'string') {
      el.textContent = value;
    }
  });

  document.querySelectorAll('[data-i18n-aria]').forEach((el) => {
    const key = el.getAttribute('data-i18n-aria');
    if (!key) return;
    const value = t(key, normalized);
    if (typeof value === 'string') {
      el.setAttribute('aria-label', value);
    }
  });

  document.querySelectorAll('[data-i18n-placeholder]').forEach((el) => {
    const key = el.getAttribute('data-i18n-placeholder');
    if (!key) return;
    const value = t(key, normalized);
    if (typeof value === 'string') {
      el.setAttribute('placeholder', value);
    }
  });

  const toggleBtn = document.getElementById('btn-lang-toggle');
  if (toggleBtn) {
    toggleBtn.textContent = normalized.toUpperCase();
    toggleBtn.setAttribute('aria-label', t('nav.langAria', normalized));
  }
};

export const setLanguage = (lang, onChange) => {
  const normalized = normalizeLanguage(lang);
  currentLanguage = normalized;

  try {
    globalThis.localStorage?.setItem(LANG_STORAGE_KEY, normalized);
  } catch {
    // Ignore storage access errors.
  }

  applyTranslations(normalized);

  if (typeof onChange === 'function') {
    onChange(normalized);
  }
};

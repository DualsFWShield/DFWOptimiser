import { OptiLiveCanvas } from './opti-canvas.js';

const SITE_DATA_URL = './data/site-data.json';
const TIMELINE_INTERVAL_MS = 4500;
const OPTI_INTERVAL_MS = 3800;

const BUILTIN_SIM_APPS = [
  {
    id: 'wallpaper-engine',
    labelFr: 'Wallpaper Engine',
    labelEn: 'Wallpaper Engine',
    ramMb: 639,
    vramMb: 981,
    defaultSelected: true
  },
  {
    id: 'browsers',
    labelFr: 'Navigateurs',
    labelEn: 'Browsers',
    ramMb: 480,
    vramMb: 180,
    defaultSelected: true
  },
  {
    id: 'ide-webview2',
    labelFr: 'IDE & WebView2',
    labelEn: 'IDE & WebView2',
    ramMb: 282,
    vramMb: 112,
    defaultSelected: true
  },
  {
    id: 'widgets-win11',
    labelFr: 'Widgets Windows 11',
    labelEn: 'Windows 11 Widgets',
    ramMb: 110,
    vramMb: 45,
    defaultSelected: false
  },
  {
    id: 'onedrive-updaters',
    labelFr: 'OneDrive & Updaters',
    labelEn: 'OneDrive & Updaters',
    ramMb: 145,
    vramMb: 0,
    defaultSelected: false
  }
];

const BUILTIN_PROTECTED = [
  'Discord',
  'Spotify',
  'Blitz.gg',
  'Overwolf',
  'Valorant Tracker',
  'Medal.tv'
];

const BUILTIN_REPLACE_TAGS = {
  booster: { fr: 'Mode Jeu', en: 'Game Mode' },
  ram: { fr: 'RAM 8 zones', en: 'RAM 8 areas' },
  disk: { fr: 'Disque 4 139 règles', en: 'Disk 4,139 rules' },
  network: { fr: 'Réseau 0,93 s', en: 'Network 0.93 s' }
};

const BUILTIN_SESSIONS = [
  {
    ramFreedMb: 1434,
    processesClosed: 114,
    servicesPaused: 31,
    appsRelaunched: 8,
    restoreFailures: 1
  },
  {
    ramFreedMb: 1008,
    processesClosed: 54,
    servicesPaused: 33,
    appsRelaunched: 5,
    restoreFailures: 0
  },
  {
    ramFreedMb: 870,
    processesClosed: 103,
    servicesPaused: 33,
    appsRelaunched: 10,
    restoreFailures: 1
  }
];

const OPTI_MOOD_ORDER = ['happy', 'scanning', 'gaming', 'proud', 'alert', 'thinking', 'sleepy'];

const OPTI_MOODS = {
  happy: {
    asset: './assets/opti-happy.svg',
    fr: 'Salut ! Dès que tu fermes ma fenêtre, je veille dans les icônes cachées à 2,7 Mo de RAM et 0 Mo de VRAM.',
    en: 'Hi! The moment you close my window, I wait silently in the system tray using 2.7 MB RAM and 0 MB VRAM.'
  },
  scanning: {
    asset: './assets/opti-scanning.svg',
    fr: 'Analyse terminée en 0,93 s (réseau) et 7,25 s (4 139 règles disque). Je repère ce qui consomme sans toucher à tes outils en jeu.',
    en: 'Scan complete in 0.93 s (network) and 7.25 s (4,139 disk rules). I spot heavy apps without touching your in-game tools.'
  },
  gaming: {
    asset: './assets/opti-gaming.svg',
    fr: 'Mode jeu actif : 0 Mo de VRAM réservé par DFWOptimizer, anti-saccades RAM armé et Discord / Blitz / Medal.tv protégés.',
    en: 'Game mode active: 0 MB VRAM used by DFWOptimizer, RAM anti-stutter armed, and Discord / Blitz / Medal.tv protected.'
  },
  proud: {
    asset: './assets/opti-proud.svg',
    fr: '41,1 Go de RAM libérés et 10,13 Go nettoyés sur la machine de test, avec restauration automatique après chaque partie.',
    en: '41.1 GB RAM freed and 10.13 GB disk cleaned on the test PC, with automatic restore after every session.'
  },
  alert: {
    asset: './assets/opti-happy.svg',
    fr: 'Attention : RAM > 80 % ou droits Admin manquants détectés ! Je te propose une action directe en 1 clic dans le bandeau.',
    en: 'Heads up: RAM > 80% or missing Admin rights detected! I surface a direct 1-click fix right in the tab banner.'
  },
  thinking: {
    asset: './assets/opti-scanning.svg',
    fr: 'Dis-moi ton symptôme (ping, saccades, RAM, Discord…) : je croise ta config réelle en local pour te guider.',
    en: 'Tell me your symptom (ping, stutters, RAM, Discord…): I inspect your live setup locally to guide you.'
  },
  sleepy: {
    asset: './assets/opti-happy.svg',
    fr: 'Surveillance en pause ou fenêtre fermée : mes animations passent à 0 Hz et l’app consomme 0 % CPU en veille.',
    en: 'Monitoring paused or window closed: my animations drop to 0 Hz and the app idles at 0% CPU.'
  }
};

const OPTI_POKE_QUIPS = [
  { fr: 'Hé ! Prêt à booster tes FPS ✨', en: 'Hey! Ready to boost your FPS ✨' },
  { fr: 'Discord et Spotify sont en sécurité, promis !', en: 'Discord and Spotify are safe, I promise!' },
  { fr: 'Je passe à 0 Hz quand la fenêtre est fermée.', en: 'I drop to 0 Hz whenever the window closes.' },
  { fr: 'Psst : Ctrl+Shift+M libère la RAM même en plein jeu !', en: 'Psst: Ctrl+Shift+M frees RAM even mid-match!' }
];

const OPTI_PRESET_APPS = {
  soft: ['widgets-win11', 'onedrive-updaters'],
  balanced: ['wallpaper-engine', 'browsers', 'ide-webview2'],
  competitive: ['wallpaper-engine', 'browsers', 'ide-webview2', 'widgets-win11', 'onedrive-updaters']
};

const OPTI_SYMPTOMS = {
  stutters: {
    mood: 'alert',
    tabFr: 'Nettoyage · RAM & Diagnostic Gamer',
    tabEn: 'Cleaning · RAM & Gaming Diagnostics',
    fr: 'Opti vérifie en direct la pression RAM, active l’anti-saccades auto (< 20 % libre) et propose le premier correctif Windows sûr en 1 clic.',
    en: 'Opti checks live RAM pressure, enables auto anti-stutter (< 20% free), and offers the top safe Windows fix in 1 click.'
  },
  ping: {
    mood: 'scanning',
    tabFr: 'Système · Réseau & Ping',
    tabEn: 'System · Network & Ping',
    fr: 'Opti compare Ethernet et Wi-Fi, repère la perte de paquets et recommande le DNS mesuré le plus rapide — le tout sauvegardé et réversible.',
    en: 'Opti compares Ethernet vs Wi-Fi, spots packet loss, and recommends the fastest measured DNS — backed up and fully reversible.'
  },
  ram: {
    mood: 'alert',
    tabFr: 'Nettoyage · Mémoire RAM',
    tabEn: 'Cleaning · RAM Memory',
    fr: 'Purge immédiate en 1 clic (ou Ctrl+Shift+M en plein écran) et prévisualisation des gains des applis armées en arrière-plan.',
    en: '1-click instant purge (or Ctrl+Shift+M fullscreen) plus live memory savings preview from armed background apps.'
  },
  companions: {
    mood: 'proud',
    tabFr: 'Applications · Whitelist & Mes Jeux',
    tabEn: 'Apps · Whitelist & My Games',
    fr: 'Discord, Spotify, Blitz.gg, Overwolf, Valorant Tracker et Medal.tv sont protégés par une double garde backend — impossible de les armer par erreur.',
    en: 'Discord, Spotify, Blitz.gg, Overwolf, Valorant Tracker and Medal.tv are shielded by a backend double guard — never closed by mistake.'
  },
  disk: {
    mood: 'happy',
    tabFr: 'Nettoyage · Disque',
    tabEn: 'Cleaning · Disk',
    fr: 'Opti vous alerte si un preset avancé est actif et protège par défaut vos mots de passe, cookies, Corbeille et caches de shaders GPU.',
    en: 'Opti alerts you if an advanced preset is active and keeps passwords, cookies, Recycle Bin and GPU shader caches safe by default.'
  },
  tray: {
    mood: 'sleepy',
    tabFr: 'Paramètres · Opti & Veille',
    tabEn: 'Settings · Opti & Tray',
    fr: 'À la fermeture (×), la fenêtre et le rendu graphique sont détruits : animations à 0 Hz, 2,7 Mo de RAM et 0 Mo VRAM pendant vos parties.',
    en: 'When closed (×), window and graphics surface are destroyed: 0 Hz animations, 2.7 MB RAM and 0 MB VRAM while gaming.'
  }
};

const TIMELINE_STEPS = [
  {
    badgeFr: '2,7 Mo RAM · 0,1 % CPU',
    badgeEn: '2.7 MB RAM · 0.1% CPU',
    titleFr: '01 · Veille silencieuse dans les icônes cachées',
    titleEn: '01 · Silent standby in the system tray',
    bodyFr: 'Lorsque vous fermez la fenêtre (×), DFWOptimizer détruit son moteur graphique et reste en veille dans la zone de notification Windows. Zéro VRAM utilisée, zéro pop-up, prêt à réagir dès le lancement d’un jeu.',
    bodyEn: 'When you close the window (×), DFWOptimizer destroys its graphics engine and stays quiet in the Windows notification area. Zero VRAM used, zero pop-ups, ready the instant a game launches.'
  },
  {
    badgeFr: 'Passive · Anti-cheat safe',
    badgeEn: 'Passive · Anti-cheat safe',
    titleFr: '02 · Détection passive du jeu lancé',
    titleEn: '02 · Passive game launch detection',
    bodyFr: 'Repère vos jeux Steam, Riot, Epic, Battle.net, EA, Ubisoft, Xbox ou plein écran Direct3D. Zéro injection, zéro OpenProcess, zéro risque anti-cheat.',
    bodyEn: 'Detects Steam, Riot, Epic, Battle.net, EA, Ubisoft, Xbox or fullscreen Direct3D games. Zero injection, zero OpenProcess, zero anti-cheat risk.'
  },
  {
    badgeFr: 'Point de restauration',
    badgeEn: 'Restore point',
    titleFr: '03 · Sauvegarde atomique de votre PC (state.json)',
    titleEn: '03 · Atomic snapshot of your PC (state.json)',
    bodyFr: 'Avant de modifier quoi que ce soit, DFWOptimizer enregistre les applis ouvertes, les services concernés et le plan d’alimentation actif pour garantir un retour exact.',
    bodyEn: 'Before changing anything, DFWOptimizer records open apps, targeted services and your active power plan to guarantee an exact rollback.'
  },
  {
    badgeFr: 'Compagnons protégés',
    badgeEn: 'Companions protected',
    titleFr: '04 · RAM libérée, réseau prêt, outils en jeu intacts',
    titleEn: '04 · RAM freed, network ready, in-game tools intact',
    bodyFr: 'Wallpaper Engine, IDE et applis lourdes sont mis en pause pendant que Discord, Spotify, Blitz.gg, Overwolf, Valorant Tracker et Medal.tv restent ouverts.',
    bodyEn: 'Wallpaper Engine, IDEs and heavy apps pause while Discord, Spotify, Blitz.gg, Overwolf, Valorant Tracker and Medal.tv stay open.'
  },
  {
    badgeFr: 'Retour exact',
    badgeEn: 'Exact rollback',
    titleFr: '05 · Tout revient exactement comme avant',
    titleEn: '05 · Everything comes back exactly as before',
    bodyFr: 'Dès la fermeture du jeu (ou au redémarrage après un crash), vos applications se rouvrent, les services repartent et le plan d’alimentation est restauré.',
    bodyEn: 'As soon as the game exits (or on restart after a crash), your apps reopen, services resume and your original power plan is restored.'
  }
];

const prefersReducedMotion = () => Boolean(
  globalThis.matchMedia?.('(prefers-reduced-motion: reduce)').matches
);

const state = {
  getLang: () => 'fr',
  gameModeActive: false,
  ramMode: 'minimized',
  optiMood: 'happy',
  optiPreset: 'balanced',
  chatMessages: [],
  pokeIndex: 0,
  optiMainCanvas: null,
  optiMiniCanvas: null,
  activeStepIndex: 0,
  activeSessionIndex: 0,
  compareFilter: 'all',
  simApps: structuredClone(BUILTIN_SIM_APPS),
  selectedAppIds: new Set(
    BUILTIN_SIM_APPS.filter((app) => app.defaultSelected).map((app) => app.id)
  ),
  protectedApps: [...BUILTIN_PROTECTED],
  selectedReplaceIds: new Set(['booster', 'ram', 'disk', 'network']),
  replaceTags: structuredClone(BUILTIN_REPLACE_TAGS),
  sessions: structuredClone(BUILTIN_SESSIONS),
  kpiSpecs: [],
  timelineAuto: {
    enabled: !prefersReducedMotion(),
    visible: false,
    hovered: false,
    timerId: null
  },
  optiAuto: {
    enabled: !prefersReducedMotion(),
    visible: false,
    hovered: false,
    timerId: null
  }
};

const formatInt = (value, lang) => {
  try {
    return new Intl.NumberFormat(lang === 'en' ? 'en-US' : 'fr-FR').format(Math.round(value));
  } catch {
    return String(Math.round(value));
  }
};

const formatDecimal = (value, lang, digits = 1) => {
  try {
    return new Intl.NumberFormat(lang === 'en' ? 'en-US' : 'fr-FR', {
      minimumFractionDigits: digits,
      maximumFractionDigits: digits
    }).format(value);
  } catch {
    return value.toFixed(digits);
  }
};

const retriggerClass = (el, className, durationMs = 450) => {
  if (!el || prefersReducedMotion()) return;
  el.classList.remove(className);
  // Force reflow to restart CSS keyframe animation cleanly.
  void el.offsetWidth;
  el.classList.add(className);
  globalThis.setTimeout(() => {
    el.classList.remove(className);
  }, durationMs);
};

const normalizeSiteData = (siteData) => {
  const rawApps = siteData?.optiSim?.apps;
  if (Array.isArray(rawApps) && rawApps.length > 0) {
    const normalized = rawApps
      .map((item, idx) => {
        const ramMb = Number(item?.ramMb ?? item?.ram ?? 0);
        const vramMb = Number(item?.vramMb ?? item?.vram ?? 0);
        if (!Number.isFinite(ramMb) || ramMb <= 0) return null;
        const fallback = BUILTIN_SIM_APPS[idx];
        const id = String(item?.id || fallback?.id || `app-${idx}`);
        return {
          id,
          labelFr: String(item?.nameFr || item?.labelFr || item?.name || item?.label || fallback?.labelFr || id),
          labelEn: String(item?.nameEn || item?.labelEn || item?.name || item?.label || fallback?.labelEn || id),
          ramMb,
          vramMb: Number.isFinite(vramMb) && vramMb >= 0 ? vramMb : 0,
          defaultSelected: typeof item?.defaultSelected === 'boolean'
            ? item.defaultSelected
            : (fallback ? fallback.defaultSelected : idx < 3)
        };
      })
      .filter(Boolean);

    if (normalized.length > 0) {
      state.simApps = normalized;
      state.selectedAppIds = new Set(
        normalized.filter((app) => app.defaultSelected).map((app) => app.id)
      );
    }
  }

  const rawProtected = siteData?.optiSim?.protectedCompanions ?? siteData?.optiSim?.protected;
  if (Array.isArray(rawProtected) && rawProtected.length > 0) {
    const names = rawProtected
      .map((entry) => (typeof entry === 'string' ? entry : entry?.name || entry?.label))
      .filter((name) => typeof name === 'string' && name.trim().length > 0);
    if (names.length > 0) {
      state.protectedApps = names;
    }
  }

  const rawSessions = siteData?.benchmarks?.sessions;
  if (Array.isArray(rawSessions) && rawSessions.length >= 3) {
    state.sessions = rawSessions.slice(0, 3).map((item, idx) => {
      const fb = BUILTIN_SESSIONS[idx];
      return {
        ramFreedMb: Number.isFinite(Number(item?.ramFreedMb)) ? Number(item.ramFreedMb) : fb.ramFreedMb,
        processesClosed: Number.isFinite(Number(item?.processesClosed)) ? Number(item.processesClosed) : fb.processesClosed,
        servicesPaused: Number.isFinite(Number(item?.servicesPaused)) ? Number(item.servicesPaused) : fb.servicesPaused,
        appsRelaunched: Number.isFinite(Number(item?.appsRelaunched)) ? Number(item.appsRelaunched) : fb.appsRelaunched,
        restoreFailures: Number.isFinite(Number(item?.restoreFailures)) ? Number(item.restoreFailures) : fb.restoreFailures
      };
    });
  }

  const rawReplaced = siteData?.whyDfw?.replacedApps;
  if (Array.isArray(rawReplaced) && rawReplaced.length > 0) {
    for (const item of rawReplaced) {
      if (!item?.id) continue;
      if (item.id === 'booster' || item.id === 'ram' || item.id === 'disk' || item.id === 'network') {
        state.replaceTags[item.id] = {
          fr: String(item.tagFr || BUILTIN_REPLACE_TAGS[item.id].fr),
          en: String(item.tagEn || BUILTIN_REPLACE_TAGS[item.id].en)
        };
      }
    }
  }
};

const loadSiteData = async () => {
  try {
    const response = await fetch(SITE_DATA_URL);
    if (!response.ok) return;
    const data = await response.json();
    normalizeSiteData(data);
  } catch {
    // Keep built-in fallback data.
  }
};

const renderGameMode = (lang) => {
  const active = state.gameModeActive;
  document.documentElement.dataset.gamemode = active ? 'active' : 'idle';

  const button = document.getElementById('btn-demo-gamemode');
  if (button) {
    button.setAttribute('aria-pressed', String(active));
    button.classList.toggle('is-active', active);
    const labelTarget = button.querySelector('[data-i18n="demo.toggleBtn"]')
      || button.querySelector('span:last-of-type')
      || button;
    labelTarget.textContent = active
      ? (lang === 'en' ? 'Exit Game Mode' : 'Quitter le Mode Jeu')
      : (lang === 'en' ? 'Simulate Game Mode' : 'Simuler le Mode Jeu');
  }

  const pill = document.getElementById('demo-status-pill');
  if (pill) {
    pill.textContent = active
      ? (lang === 'en' ? 'Game Mode · 2.7 MB RAM' : 'Mode Jeu · 2,7 Mo RAM')
      : (lang === 'en' ? 'Idle · 120.6 MB UI open' : 'Veille · 120,6 Mo UI ouverte');
    pill.classList.toggle('is-active', active);
  }

  const ramVal = document.getElementById('demo-ram-val');
  const ramBar = document.getElementById('demo-ram-bar');
  const vramVal = document.getElementById('demo-vram-val');
  const vramBar = document.getElementById('demo-vram-bar');
  const cpuVal = document.getElementById('demo-cpu-val');
  const pingVal = document.getElementById('demo-ping-val');
  const miniOpti = document.getElementById('demo-opti-mini');

  const unitMb = lang === 'en' ? 'MB' : 'Mo';

  if (ramVal) {
    ramVal.textContent = active
      ? `${formatDecimal(2.7, lang)} ${unitMb}`
      : `${formatDecimal(120.6, lang)} ${unitMb}`;
  }
  if (ramBar) {
    ramBar.style.width = active ? '2.24%' : '100%';
  }

  if (vramVal) {
    vramVal.textContent = active ? `0 ${unitMb}` : 'UI DX12';
  }
  if (vramBar) {
    vramBar.style.width = active ? '0%' : '18%';
  }

  if (cpuVal) {
    cpuVal.textContent = `${formatDecimal(0.1, lang)} %`;
  }
  if (pingVal) {
    pingVal.textContent = `${formatDecimal(4.2, lang)} ms`;
  }
  if (miniOpti) {
    if (state.optiMiniCanvas) {
      state.optiMiniCanvas.setMood(active ? 'gaming' : 'happy');
      if (active) state.optiMiniCanvas.triggerReaction('celebrate');
    }
    miniOpti.setAttribute(
      'aria-label',
      active
        ? (lang === 'en' ? 'Opti in Game Mode' : 'Opti en mode jeu')
        : (lang === 'en' ? 'Opti in standby' : 'Opti en veille')
    );
  }
};

const renderRamMode = (lang) => {
  const isMin = state.ramMode === 'minimized';
  const unitMb = lang === 'en' ? 'MB' : 'Mo';

  document.querySelectorAll('[data-ram-mode]').forEach((btn) => {
    const selected = btn.getAttribute('data-ram-mode') === state.ramMode;
    btn.setAttribute('aria-pressed', String(selected));
    btn.classList.toggle('is-active', selected);
  });

  const bar = document.getElementById('ram-live-bar');
  const value = document.getElementById('ram-live-value');
  const delta = document.getElementById('ram-live-delta');
  const caption = document.getElementById('ram-live-caption');

  if (bar) {
    bar.style.width = isMin ? '2.24%' : '100%';
  }
  if (value) {
    value.textContent = isMin
      ? `${formatDecimal(2.7, lang)} ${unitMb}`
      : `${formatDecimal(120.6, lang)} ${unitMb}`;
  }
  if (delta) {
    delta.textContent = isMin
      ? (lang === 'en' ? '−97.8%' : '−97,8 %')
      : (lang === 'en' ? 'UI peak' : 'Pic UI');
  }
  if (caption) {
    caption.textContent = isMin
      ? (lang === 'en'
          ? '0.1% CPU · 0 MB VRAM · 3 context switches/s · 0 child processes (0.017% of a 16 GB PC).'
          : '0,1 % CPU · 0 Mo VRAM · 3 changements de contexte/s · 0 processus enfant (0,017 % d’un PC 16 Go).')
      : (lang === 'en'
          ? 'Full native interface open: 0.1% CPU · 243 context switches/s · 0 child processes.'
          : 'Interface native complète ouverte : 0,1 % CPU · 243 changements de contexte/s · 0 processus enfant.');
  }
};

const renderOptiMood = (lang, animate = false) => {
  const moodConfig = OPTI_MOODS[state.optiMood] || OPTI_MOODS.happy;

  document.querySelectorAll('[data-opti-mood]').forEach((btn) => {
    const isActive = btn.getAttribute('data-opti-mood') === state.optiMood;
    btn.setAttribute('aria-pressed', String(isActive));
    btn.classList.toggle('is-active', isActive);
    if (isActive && animate && !prefersReducedMotion()) {
      const prog = btn.querySelector('.mood-progress');
      if (prog) {
        prog.style.animation = 'none';
        void prog.offsetWidth;
        prog.style.animation = '';
      }
    }
  });

  if (state.optiMainCanvas) {
    state.optiMainCanvas.setMood(state.optiMood);
    if (animate) state.optiMainCanvas.triggerReaction(state.optiMood === 'proud' ? 'celebrate' : 'nudge');
  }

  const speech = document.getElementById('opti-speech-text');
  if (speech) {
    speech.textContent = lang === 'en' ? moodConfig.en : moodConfig.fr;
    if (animate) retriggerClass(speech, 'is-switching', 360);
  }
};

const normalizeChatText = (raw) => raw
  .toLowerCase()
  .normalize('NFD')
  .replaceAll(/[\u0300-\u036f]/g, '')
  .replaceAll(/[’`]/g, '\'')
  .replaceAll(/\bbcp\b|\bbc[qk]\b/g, 'beaucoup')
  .trim();

const collapseDoubleLetters = (text) => text.replaceAll(/([a-z])\1+/g, '$1');

const getSimAppLabel = (app, lang) => {
  if (app.id === 'browsers') return lang === 'en' ? 'Browsers' : 'Navigateurs';
  if (app.id === 'widgets') return lang === 'en' ? 'Windows 11 Widgets' : 'Widgets Windows 11';
  if (app.id === 'onedrive') return 'OneDrive & Updaters';
  if (app.id === 'ide') return 'IDE & WebView2';
  return 'Wallpaper Engine';
};

const applyDemoPreset = (preset) => {
  if (!Object.hasOwn(OPTI_PRESET_APPS, preset)) return;
  state.optiPreset = preset;
  document.querySelectorAll('[data-opti-preset]').forEach((b) => {
    const active = b.getAttribute('data-opti-preset') === preset;
    b.setAttribute('aria-pressed', String(active));
    b.classList.toggle('is-active', active);
  });
  const wanted = new Set(OPTI_PRESET_APPS[preset]);
  state.selectedAppIds = new Set(
    state.simApps.filter((a) => wanted.has(a.id)).map((a) => a.id)
  );
  renderOptiSimChips(state.getLang());
  renderOptiSimTotals(state.getLang(), true);
  state.optiMainCanvas?.triggerReaction('celebrate');
};

const renderOptiChat = () => {
  const feed = document.getElementById('opti-chat-feed');
  if (!feed) return;
  const fragment = document.createDocumentFragment();
  for (const msg of state.chatMessages) {
    const bubble = document.createElement('div');
    bubble.className = `chat-msg ${msg.sender === 'user' ? 'chat-msg--user' : 'chat-msg--opti'}`;
    if (msg.badge) {
      const badge = document.createElement('span');
      badge.className = 'chat-exec-badge';
      badge.textContent = `✓ ${msg.badge}`;
      bubble.appendChild(badge);
    }
    const p = document.createElement('span');
    p.textContent = msg.text;
    bubble.appendChild(p);
    fragment.appendChild(bubble);
  }
  feed.replaceChildren(fragment);
  feed.scrollTop = feed.scrollHeight;
};

const resetChatWelcome = (lang) => {
  state.chatMessages = [{
    sender: 'opti',
    badge: null,
    text: lang === 'en'
      ? 'Hey! Talk naturally to test live: "which app uses the most?", "optimize my RAM and clean disk", "remove Freecode, Antigravity and OBS from Valorant whitelist", or even "overclock my GPU".'
      : 'Salut ! Parle-moi naturellement : « quelle app consomme le plus ? », « optimise ma RAM et nettoie le disque », « retire Freecode, Antigravity et OBS de la whitelist Valorant » ou « overclock mon GPU ».'
  }];
  state.lastChatContext = null;
  renderOptiChat();
};

const detectDemoUnsupported = (norm, loose, en) => {
  if (/(overclok|overclock|undervolt|xmp|expo|bios|uefi|vcore|voltage)/.test(loose)) {
    return en
      ? 'I can’t overclock, undervolt, or edit BIOS/XMP settings — DFWOptimizer stays 100% safe and reversible on Windows. I can free RAM/VRAM and pause background apps instead!'
      : 'Je ne peux pas faire d’overclocking, d’undervolt ni modifier le BIOS / XMP — DFWOptimizer reste 100 % sûr et réversible côté Windows. Par contre, je peux libérer RAM/VRAM et mettre les applis inutiles en pause !';
  }
  if (/(temperature|temprature|degres|chaufe|ventilo|ventilateur|fan speed|rgb|hwinfo)/.test(loose)) {
    return en
      ? 'I can’t read CPU/GPU temperatures or control fans/RGB (no kernel driver, to stay 100% passive & anti-cheat safe). Use HWiNFO64 or FanControl for sensors!'
      : 'Je ne peux pas lire les températures CPU/GPU ni piloter les ventilateurs/RGB (aucun pilote noyau pour rester 100 % passif anti-cheat). Utilise HWiNFO64 ou FanControl pour ça !';
  }
  if (/(pilote|driver|nvidia|geforce|amd|radeon|windows update)/.test(loose) && /(maj|update|instal|telecharg|verif)/.test(loose)) {
    return en
      ? 'I can’t update GPU drivers (NVIDIA/AMD/Intel) or Windows Update — DFWOptimizer only handles its own SHA-256 verified updates.'
      : 'Je ne peux pas mettre à jour tes pilotes GPU (NVIDIA/AMD/Intel) ni Windows Update : DFWOptimizer gère uniquement ses propres mises à jour SHA-256.';
  }
  if (/(virus|antivirus|malware|registre|registry|sfc|dism|defender|pare.?feu|firewall)/.test(loose)) {
    return en
      ? 'I’m not an antivirus, registry cleaner, or OS repair tool, and I never touch Windows Defender. I only clean safe temporary files!'
      : 'Je ne suis ni un antivirus, ni un nettoyeur de registre, ni un outil SFC/DISM, et je ne touche jamais à Windows Defender.';
  }
  if (/(desinstal|uninstal|format|defrag|partition)/.test(loose)) {
    return en
      ? 'I can’t uninstall programs, format, or defragment drives — DFWOptimizer only pauses apps temporarily during games.'
      : 'Je ne peux pas désinstaller des programmes, formater ni défragmenter un disque : je mets seulement les apps en pause pendant tes jeux.';
  }
  if (/(graphisme|graphic|dlss|fsr|fov|compteur fps|fps counter|reshade|aimbot|wallhack|mod)/.test(loose) && !/(anticheat|anti-cheat|vanguard|eac|battleye)/.test(norm)) {
    return en
      ? 'I can’t alter in-game graphics, inject an FPS overlay, or edit game files — zero injection keeps DFWOptimizer 100% anti-cheat safe.'
      : 'Je ne peux pas changer les graphismes en jeu, afficher un compteur FPS en overlay ni modifier les fichiers d’un jeu (zéro injection = 100 % sûr anti-cheat).';
  }
  if (/(spedtest|speedtest|test de debit|routeur|router|port forward|vpn|mot de passe wifi)/.test(loose)) {
    return en
      ? 'I can’t run an ISP bandwidth speedtest, open router ports, or act as a VPN — I measure ping/jitter/loss, DNS, MTU, and apply reversible TCP/IP tweaks.'
      : 'Je ne peux pas faire un speedtest FAI, ouvrir les ports du routeur ni servir de VPN : je mesure ping, gigue, perte, DNS et MTU avec tweaks TCP/IP réversibles.';
  }
  if (/(meteo|weather|blague|joke|recete|wikipedia|chatgpt|envoie un message|ecris un code)/.test(loose)) {
    return en
      ? 'I’m a 100% local PC optimization assistant (no internet or cloud AI) — I can’t answer weather/web/coding requests.'
      : 'Je suis un assistant PC 100 % local (zéro internet, zéro IA cloud) : je ne peux pas donner la météo, chercher sur le web ni écrire du code.';
  }
  return null;
};

const DEMO_CLAUSE_STARTER = /^(optimis|netoi|purge|vide|liber|boost|activ|desactiv|aret|coup|bais|redui|pas|met|chang|test|analys|scan|verif|lanc|ouvr|restaur|remet|rouvr|proteg|whitelist|retir|enlev|supprim|ajout|ferm|tue|vir|degag|arm|desarm|appliq|fais|clean|optimiz|enabl|disabl|start|stop|restor|set|switch|check|run|open|protect|remov|add|clos|kil)/;

const splitDemoCompound = (raw) => {
  const parts = raw
    .replaceAll('\n', ';')
    .split(/\s*(?:;|\bet puis\b|\bpuis\b|\bensuite\b|\band then\b|\bthen\b)\s*/i)
    .map((s) => s.trim())
    .filter(Boolean);
  const out = [];
  for (const part of parts) {
    let remaining = part;
    while (out.length < 4) {
      const m = remaining.match(/\s+(?:et|and)\s+|,\s*/i);
      if (!m || m.index === undefined) break;
      const left = remaining.slice(0, m.index).trim();
      const right = remaining.slice(m.index + m[0].length).trim();
      const rightLoose = collapseDoubleLetters(normalizeChatText(right));
      const leftLoose = collapseDoubleLetters(normalizeChatText(left));
      if (left.split(/\s+/).length >= 2 && DEMO_CLAUSE_STARTER.test(rightLoose)) {
        out.push(left);
        remaining = right;
      } else if (/(optimis|netoi|purge|vide|liber|clean)/.test(leftLoose) && /^(?:ma |mon |mes |la |le |les |my |the )?(?:ram|memoire|memory|disque|disk|cache|vram|reseau|network|ping|services?)$/.test(rightLoose) && !/whitelist/.test(leftLoose)) {
        const leadVerb = left.split(/\s+/)[0];
        out.push(left);
        remaining = `${leadVerb} ${right}`;
      } else {
        break;
      }
    }
    if (remaining.trim()) out.push(remaining.trim());
  }
  return out.slice(0, 5);
};

const evaluateDemoClause = (trimmed, lang, en) => {
  const norm = normalizeChatText(trimmed);
  const loose = collapseDoubleLetters(norm);

  // Suivi anaphorique ("Retire Antigravity aussi", "Et OBS aussi")
  if (state.lastChatContext?.type === 'game_whitelist'
    && !/(whitelist|liste blanche|ram|vram|disque|disk|reseau|ping|dns|mode jeu|service)/.test(loose)
    && (/\b(aussi|egalement|pareil|also|too|same)\b/.test(norm) || /^(et|and)\s+/i.test(norm))) {
    const cleaned = norm
      .replaceAll(/\b(retire|enleve|supprime|remove|ajoute|add|protege|protect|aussi|egalement|pareil|also|too|same|et|and)\b/g, ' ')
      .replaceAll(/\s+/g, ' ')
      .trim();
    if (cleaned.length >= 2) {
      const gameLabel = state.lastChatContext.gameLabel;
      const isAdd = /\b(ajoute|add|protege|protect)\b/.test(norm);
      return {
        mood: 'proud',
        badge: en ? `Whitelist ${gameLabel}` : `Whitelist ${gameLabel}`,
        text: isAdd
          ? (en
            ? `Added ${cleaned} to ${gameLabel}'s whitelist too (in the Windows app, saved directly to config.json)!`
            : `Ajouté ${cleaned} à la whitelist de ${gameLabel} aussi (dans l’app Windows, enregistré directement dans config.json) !`)
          : (en
            ? `Follow-up understood! Removed ${cleaned} from ${gameLabel}'s whitelist too (verified live in the Windows app)!`
            : `Suivi compris ! Retiré ${cleaned} de la whitelist de ${gameLabel} aussi (vérifié en direct dans l’app Windows) !`)
      };
    }
  }

  const isKillVerb = /(vire|tue|degage|bute|ferme|stope|coupe|enleve|kill|close|nuke|menage)/.test(loose);
  const isBulkUseless = /(inutile|sert a rien|servent a rien|superflu|tout ce qui|toutes? les? ap|bloat|junk|useles|unecesary|menage|gourmand|lourd)/.test(loose);
  const isQuestion = norm.includes('?') || /(quel|quelle|quels|quelles|qui|quoi|combien|top|montre|liste|what|which|who|beaucoup|le plus|consom|bouf|mang|suc|utilis)/.test(loose);

  const unsupported = detectDemoUnsupported(norm, loose, en);

  let reply = { mood: 'happy', badge: null, text: '' };
  if (/(anticheat|anti.?cheat|vanguard|eac|battleye|faceit)/.test(norm)) {
    reply = {
      mood: 'proud',
      badge: en ? '100% passive' : '100 % passif',
      text: en
        ? 'Zero injection, zero game memory reads, zero game file edits. Vanguard, EAC, BattlEye, and FACEIT are never touched.'
        : 'Zéro injection, zéro lecture mémoire jeu, zéro modification de fichier jeu. Vanguard, EAC, BattlEye et FACEIT ne sont jamais touchés.'
    };
  } else if (unsupported) {
    reply = { mood: 'thinking', badge: null, text: unsupported };
  } else if (isKillVerb && isBulkUseless) {
    applyDemoPreset('competitive');
    state.gameModeActive = true;
    renderGameMode(lang);
    const ramSum = state.simApps.reduce((acc, a) => acc + (state.selectedAppIds.has(a.id) ? a.ramMb : 0), 0);
    const vramSum = state.simApps.reduce((acc, a) => acc + (state.selectedAppIds.has(a.id) ? a.vramMb : 0), 0);
    const unitMb = en ? 'MB' : 'Mo';
    reply = {
      mood: 'gaming',
      badge: en ? 'Useless apps paused' : 'Applis inutiles fermées',
      text: en
        ? `Done! Competitive preset + Game Mode simulated: ~${formatInt(ramSum, lang)} ${unitMb} RAM & ~${formatInt(vramSum, lang)} ${unitMb} VRAM freed. Discord, Spotify & overlays stay protected!`
        : `C’est fait ! Profil Compétitif + Mode Jeu simulés : ~${formatInt(ramSum, lang)} ${unitMb} RAM et ~${formatInt(vramSum, lang)} ${unitMb} VRAM libérés. Discord, Spotify et tes overlays restent protégés !`
    };
  } else if (!isKillVerb && isQuestion && /(ram|memoir|memory)/.test(loose) && /(consom|bouf|mang|suc|beaucoup|plus|lourd|gourmand|utilis|quel|what|which|eat|use|heavy)/.test(loose)) {
    const sorted = [...state.simApps].sort((a, b) => b.ramMb - a.ramMb);
    const unitMb = en ? 'MB' : 'Mo';
    const lines = sorted.slice(0, 4).map((a) => `• ${getSimAppLabel(a, lang)} — ${formatInt(a.ramMb, lang)} ${unitMb} RAM`);
    reply = {
      mood: 'happy',
      badge: null,
      text: (en ? 'Top RAM apps in the simulator above:\n' : 'Applis les plus gourmandes en RAM (simulateur ci-dessus) :\n') + lines.join('\n')
    };
  } else if (!isKillVerb && isQuestion && /(vram|gpu|carte graphique)/.test(loose)) {
    const sorted = [...state.simApps].filter((a) => a.vramMb > 0).sort((a, b) => b.vramMb - a.vramMb);
    const unitMb = en ? 'MB' : 'Mo';
    const lines = sorted.slice(0, 4).map((a) => `• ${getSimAppLabel(a, lang)} — ${formatInt(a.vramMb, lang)} ${unitMb} VRAM`);
    reply = {
      mood: 'happy',
      badge: null,
      text: (en ? 'Top VRAM apps in the simulator above:\n' : 'Applis les plus gourmandes en VRAM (simulateur ci-dessus) :\n') + lines.join('\n')
    };
  } else if (!isKillVerb && isQuestion && /(consom|bouf|mang|suc|le plus|most|heaviest|lourd|gourmand|tourne|running)/.test(loose)) {
    const sorted = [...state.simApps].sort((a, b) => (b.ramMb + b.vramMb * 1.5) - (a.ramMb + a.vramMb * 1.5));
    const unitMb = en ? 'MB' : 'Mo';
    const lines = sorted.slice(0, 4).map((a) => `• ${getSimAppLabel(a, lang)} — ${formatInt(a.ramMb, lang)} ${unitMb} RAM${a.vramMb ? ` · ${formatInt(a.vramMb, lang)} ${unitMb} VRAM` : ''}`);
    reply = {
      mood: 'happy',
      badge: null,
      text: (en
        ? 'Heaviest apps right now (simulator above):\n'
        : 'Applis qui consomment le plus (simulateur ci-dessus) :\n') + lines.join('\n')
        + (en ? '\nSay "kill useless apps" to pause them safely!' : '\nDis « vire les apps inutiles » pour les mettre en pause !')
    };
  } else if (/(mode jeu|game mode)/.test(norm) && /(desactiv|arret|stop|off|disable|restaure|restore)/.test(norm)) {
    state.gameModeActive = false;
    renderGameMode(lang);
    reply = {
      mood: 'proud',
      badge: en ? 'Game Mode OFF' : 'Mode Jeu restauré',
      text: en ? 'Restored! Everything is back to standby (2.7 MB RAM).' : 'Restauré ! Tout revient en veille (2,7 Mo RAM).'
    };
  } else if (/(mode jeu|game mode)/.test(norm)) {
    state.gameModeActive = true;
    renderGameMode(lang);
    reply = {
      mood: 'gaming',
      badge: en ? 'Game Mode ON' : 'Mode Jeu activé',
      text: en ? 'Game Mode simulated! Hero demo switched to 2.7 MB RAM & 0 MB VRAM.' : 'Mode Jeu simulé ! La démo passe à 2,7 Mo RAM et 0 Mo VRAM.'
    };
  } else if (/(competitif|competitive|max fps|tryhard)/.test(loose)) {
    applyDemoPreset('competitive');
    reply = {
      mood: 'gaming',
      badge: en ? 'Competitive preset' : 'Profil Compétitif',
      text: en ? 'Applied Competitive preset in the simulator above!' : 'Profil Compétitif appliqué dans le simulateur ci-dessus !'
    };
  } else if (/(doux|soft|safe)/.test(norm)) {
    applyDemoPreset('soft');
    reply = {
      mood: 'proud',
      badge: en ? 'Soft preset' : 'Profil Doux',
      text: en ? 'Applied Soft preset: browsers stay open!' : 'Profil Doux appliqué : vos navigateurs restent ouverts !'
    };
  } else if (/(equilibr|balanced)/.test(norm)) {
    applyDemoPreset('balanced');
    reply = {
      mood: 'proud',
      badge: en ? 'Balanced preset' : 'Profil Équilibré',
      text: en ? 'Applied Balanced preset: best mix of safety and gains.' : 'Profil Équilibré appliqué : meilleur compromis sécurité/gains.'
    };
  } else if (/(optimis|boost|ameliore|aleg|netoi|purge|vide|liber|clean|free|flush)/.test(loose) && /\b(ram|memoire|memory)\b/.test(norm)) {
    reply = {
      mood: 'scanning',
      badge: en ? 'RAM purge simulated' : 'Purge RAM simulée',
      text: en
        ? 'In the Windows app, I flush Standby List & Working Sets across 8 Windows memory areas instantly (Admin required)!'
        : 'Dans l’app Windows, je purge instantanément la Standby List et les Working Sets sur 8 zones mémoire Windows (Admin requis) !'
    };
  } else if (/(optimis|boost|aceler|ameliore|gagne|plus de fps)/.test(loose) && /(pc|ordi|tout|fps|perf|valorant|lol|cs2|fortnite|minecraft|jeu|game)/.test(loose)) {
    applyDemoPreset('balanced');
    reply = {
      mood: 'gaming',
      badge: en ? 'PC optimization simulated' : 'Optimisation PC simulée',
      text: en
        ? 'Balanced preset applied! In the Windows app, I also run live RAM, VRAM, service, power plan & network optimization without closing your windows.'
        : 'Profil Équilibré appliqué ! Dans l’app Windows, j’optimise aussi RAM, VRAM, services, alimentation et réseau en direct sans fermer tes fenêtres.'
    };
  } else if (/(coupe|vire|optimis|arme|desactiv)/.test(loose) && /service/.test(norm)) {
    reply = {
      mood: 'proud',
      badge: en ? 'Safe services armed' : 'Services sûrs armés',
      text: en
        ? 'In the Windows app, I temporarily pause recommended Windows services during games without ever changing their Startup Type.'
        : 'Dans l’app Windows, je mets temporairement en pause les services Windows sûrs pendant le jeu sans jamais modifier leur type de démarrage.'
    };
  } else if (/(libere|vide|netoi|optimis|fais de la place|clean|free)/.test(loose) && /(espace|place|cache|disque|disk|stockage)/.test(loose)) {
    reply = {
      mood: 'scanning',
      badge: null,
      text: en
        ? 'In the Windows app, I run a safe disk scan (Default rules — passwords, cookies & GPU shaders protected) and ask confirmation before deleting anything.'
        : 'Dans l’app Windows, je lance d’abord un scan sûr (mode Défaut — mots de passe, cookies et shaders GPU protégés) et je te demande confirmation avant suppression.'
    };
  } else if (/(sacade|stuter|lag|freeze|rame|pc est lent|lenteur)/.test(loose)) {
    reply = {
      mood: 'alert',
      badge: null,
      text: en
        ? 'In the Windows app, I check live RAM/CPU pressure, pinpoint the heaviest safe app, and offer 1-click PC optimization + RAM anti-stutter (< 20% free).'
        : 'Dans l’app Windows, je vérifie RAM/CPU en direct, j’identifie la plus grosse appli sûre et je propose l’optimisation PC en 1 clic + anti-saccades RAM (< 20 % libre).'
    };
  } else if (/(baisse|reduis|optimis|ameliore|fix)/.test(loose) && /(ping|reseau|network|connexion|latence|\bco\b)/.test(norm)) {
    reply = {
      mood: 'gaming',
      badge: en ? 'Network tweaks ready' : 'Réseau optimisé',
      text: en
        ? 'In the Windows app, I apply reversible TCP/IP tweaks (Nagle, MMCSS, QoS DSCP 46, DNS) with automatic rollback backup.'
        : 'Dans l’app Windows, j’applique les tweaks TCP/IP réversibles (Nagle, MMCSS, QoS DSCP 46, DNS) avec sauvegarde rollback automatique.'
    };
  } else if (/(ping|reseau|network|dns|connexion)/.test(norm)) {
    reply = {
      mood: 'scanning',
      badge: null,
      text: en
        ? 'In the app, ask "set DNS to Cloudflare" or "test my network" — I run the ICMP scan (< 1 s) and apply reversible tweaks.'
        : 'Dans l’app, dis « passe le DNS sur Cloudflare » ou « teste mon réseau » : scan ICMP (< 1 s) et tweaks réversibles.'
    };
  } else if (/(retire|enleve|supprime|remove|ajoute|add|protege|protect)/.test(loose) && /(whitelist|liste blanche)/.test(loose) && /(du jeux?|de jeu|for |from |valorant|lol|league|cs2|fortnite|minecraft|roblox|apex)/.test(norm)) {
    const gameMatch = norm.match(/\b(valorant|league of legends|league|lol|cs2|fortnite|minecraft|roblox|apex)\b/);
    const gameLabel = gameMatch ? gameMatch[1].toUpperCase() : (en ? 'GAME' : 'JEU');
    const itemsPart = norm
      .replaceAll(/\b(de la|dans la|a la|from the|from|to the|to|du jeux?|de jeu|whitelist|liste blanche|retire|enleve|supprime|remove|ajoute|add|protege|protect|pour|for|valorant|league of legends|league|lol|cs2|fortnite|minecraft|roblox|apex)\b/g, ' ')
      .split(/\s*(?:,|\bet\b|\band\b|\+|&|\/)\s*/)
      .map((s) => s.trim())
      .filter((s) => s.length >= 2);
    state.lastChatContext = { type: 'game_whitelist', gameLabel };
    const listLabel = itemsPart.length > 0 ? itemsPart.join(', ') : (en ? 'selected apps' : 'applis sélectionnées');
    reply = {
      mood: 'proud',
      badge: en ? `Whitelist ${gameLabel}` : `Whitelist ${gameLabel}`,
      text: en
        ? `Batch per-game whitelist understood (${gameLabel}): ${listLabel}. In the Windows app, each entry is verified live — and follow-ups like "remove Antigravity too" keep the same game!`
        : `Whitelist par jeu comprise (${gameLabel}) : ${listLabel}. Dans l’app Windows, chaque entrée est vérifiée en direct — et un suivi comme « retire Antigravity aussi » garde le même jeu !`
    };
  } else if (/(discord|spotify|blitz|overwolf|medal|proteg)/.test(norm)) {
    reply = {
      mood: 'proud',
      badge: en ? 'Double guard active' : 'Double garde active',
      text: en
        ? 'Companions are never closed by Auto Config. In the app, "protect OBS for Valorant" pins it to the game whitelist immediately.'
        : 'Les compagnons ne sont jamais fermés par la Config Auto. Dans l’app, « protège OBS pour Valorant » l’ajoute aussitôt à la whitelist du jeu.'
    };
  } else if (/(tu peux faire quoi|que sais tu faire|what can you do|aide|help)/.test(norm)) {
    reply = {
      mood: 'happy',
      badge: null,
      text: en
        ? 'Try: "optimize my RAM and clean disk", "remove Freecode, Antigravity and OBS from Valorant whitelist", "remove X too", or ask "overclock my GPU" to see how I report limits.'
        : 'Essaie : « optimise ma RAM et nettoie le disque », « retire Freecode, Antigravity et OBS de la whitelist Valorant », « retire X aussi », ou « overclock mon GPU » pour tester mes limites.'
    };
  } else if (/\b(salut|bonjour|coucou|yo|hello|hey|hi)\b/.test(norm)) {
    reply = {
      mood: 'happy',
      badge: null,
      text: en
        ? 'Hey! Ask me what uses the most resources, chain multiple actions ("optimize my RAM and clean disk"), or test a limit like "overclock my GPU"!'
        : 'Salut ! Demande-moi quelle app consomme le plus, enchaîne plusieurs actions (« optimise ma RAM et nettoie le disque »), ou teste une limite comme « overclock mon GPU » !'
    };
  } else if (/\b(merci|thanks|thank|top|super|genial|parfait)\b/.test(norm)) {
    reply = {
      mood: 'proud',
      badge: null,
      text: en ? 'Anytime! Have fun gaming ✨' : 'Avec plaisir ! Bon jeu ✨'
    };
  } else {
    reply = {
      mood: 'thinking',
      badge: null,
      text: en
        ? 'I can’t do that (either unrecognized phrasing or outside DFWOptimizer’s scope). Try "which app uses the most?", "optimize my RAM and clean disk", "enable game mode", or "ping"!'
        : 'Je ne peux pas faire cette demande (formulation non reconnue ou hors périmètre de DFWOptimizer). Essaie « quelle app consomme le plus ? », « optimise ma RAM et nettoie le disque », « active le mode jeu » ou « ping » !'
    };
  }
  return reply;
};

const handleDemoChatPrompt = (rawPrompt) => {
  const trimmed = rawPrompt.trim();
  if (!trimmed) return;
  const lang = state.getLang();
  const en = lang === 'en';

  state.chatMessages.push({ sender: 'user', badge: null, text: trimmed });

  const clauses = splitDemoCompound(trimmed);
  let reply;
  if (clauses.length <= 1) {
    reply = evaluateDemoClause(trimmed, lang, en);
  } else {
    const subReplies = clauses.map((c) => evaluateDemoClause(c, lang, en));
    const badges = [...new Set(subReplies.map((r) => r.badge).filter(Boolean))];
    reply = {
      mood: subReplies.some((r) => r.mood === 'alert') ? 'alert'
        : subReplies.some((r) => r.mood === 'gaming') ? 'gaming'
          : subReplies.some((r) => r.mood === 'scanning') ? 'scanning' : 'proud',
      badge: badges.length ? badges.join(' · ') : null,
      text: subReplies.map((r) => `• ${r.text}`).join('\n')
    };
  }

  state.chatMessages.push({ sender: 'opti', badge: reply.badge, text: reply.text });
  if (state.chatMessages.length > 24) {
    state.chatMessages = state.chatMessages.slice(-24);
  }
  renderOptiChat();
  state.optiMood = reply.mood;
  renderOptiMood(lang, true);
  if (reply.badge) {
    state.optiMainCanvas?.triggerReaction('celebrate');
  }
};

const renderOptiSymptom = (lang) => {
  if (state.chatMessages.length <= 1) {
    resetChatWelcome(lang);
  } else {
    renderOptiChat();
  }
};

const bindOptiPresetsAndAsk = () => {
  document.querySelectorAll('[data-opti-preset]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const preset = btn.getAttribute('data-opti-preset');
      if (preset) applyDemoPreset(preset);
    });
  });

  document.querySelectorAll('[data-chat-prompt]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const prompt = btn.textContent?.trim() || btn.getAttribute('data-chat-prompt') || '';
      handleDemoChatPrompt(prompt);
    });
  });

  const form = document.getElementById('opti-chat-form');
  const input = document.getElementById('opti-chat-input');
  if (form && input) {
    form.addEventListener('submit', (event) => {
      event.preventDefault();
      handleDemoChatPrompt(input.value);
      input.value = '';
    });
  }
};

const initOptiCanvases = () => {
  const mainEl = document.getElementById('opti-avatar-canvas');
  const stageEl = document.getElementById('opti') || mainEl;
  if (mainEl) {
    state.optiMainCanvas = new OptiLiveCanvas(mainEl, {
      size: 140,
      mood: state.optiMood,
      interactiveEyes: true,
      trackContainer: stageEl,
      onPoke: () => {
        const quip = OPTI_POKE_QUIPS[state.pokeIndex % OPTI_POKE_QUIPS.length];
        state.pokeIndex += 1;
        const speech = document.getElementById('opti-speech-text');
        if (speech) {
          speech.textContent = state.getLang() === 'en' ? quip.en : quip.fr;
          retriggerClass(speech, 'is-switching', 320);
        }
      }
    });
  }

  const miniEl = document.getElementById('demo-opti-mini');
  const heroEl = document.querySelector('.hero-visual') || miniEl;
  if (miniEl) {
    state.optiMiniCanvas = new OptiLiveCanvas(miniEl, {
      size: 38,
      mood: state.gameModeActive ? 'gaming' : 'happy',
      interactiveEyes: true,
      trackContainer: heroEl,
      onPoke: () => {
        state.optiMiniCanvas?.triggerReaction('celebrate');
      }
    });
  }
};

const renderOptiSimTotals = (lang, animate = false) => {
  let ramTotal = 0;
  let vramTotal = 0;
  let count = 0;

  for (const app of state.simApps) {
    if (state.selectedAppIds.has(app.id)) {
      ramTotal += app.ramMb;
      vramTotal += app.vramMb;
      count += 1;
    }
  }

  const unitMb = lang === 'en' ? 'MB' : 'Mo';
  const ramEl = document.getElementById('opti-sim-ram-total');
  const vramEl = document.getElementById('opti-sim-vram-total');
  const countEl = document.getElementById('opti-sim-count');

  if (ramEl) {
    ramEl.textContent = `${formatInt(ramTotal, lang)} ${unitMb}`;
    if (animate) retriggerClass(ramEl, 'is-switching', 280);
  }
  if (vramEl) {
    vramEl.textContent = `${formatInt(vramTotal, lang)} ${unitMb}`;
    if (animate) retriggerClass(vramEl, 'is-switching', 280);
  }
  if (countEl) {
    countEl.textContent = `${count} / ${state.simApps.length}`;
  }
};

const renderOptiSimChips = (lang) => {
  const appsContainer = document.getElementById('opti-sim-apps');
  if (appsContainer) {
    const fragment = document.createDocumentFragment();
    const unitMb = lang === 'en' ? 'MB' : 'Mo';

    for (const app of state.simApps) {
      const selected = state.selectedAppIds.has(app.id);
      const chip = document.createElement('button');
      chip.type = 'button';
      chip.className = 'app-chip';
      chip.dataset.appId = app.id;
      chip.dataset.ram = String(app.ramMb);
      chip.dataset.vram = String(app.vramMb);
      chip.setAttribute('aria-pressed', String(selected));
      if (selected) chip.classList.add('is-active');

      const nameSpan = document.createElement('span');
      nameSpan.className = 'app-chip-name';
      nameSpan.textContent = lang === 'en' ? app.labelEn : app.labelFr;

      const metaSpan = document.createElement('span');
      metaSpan.className = 'app-chip-meta';
      const vramPart = app.vramMb > 0 ? ` · ${formatInt(app.vramMb, lang)} ${unitMb} VRAM` : '';
      metaSpan.textContent = `${formatInt(app.ramMb, lang)} ${unitMb} RAM${vramPart}`;

      chip.append(nameSpan, metaSpan);
      chip.addEventListener('click', () => {
        if (state.selectedAppIds.has(app.id)) {
          state.selectedAppIds.delete(app.id);
        } else {
          state.selectedAppIds.add(app.id);
        }
        const nowSelected = state.selectedAppIds.has(app.id);
        chip.setAttribute('aria-pressed', String(nowSelected));
        chip.classList.toggle('is-active', nowSelected);
        renderOptiSimTotals(state.getLang(), true);
      });

      fragment.appendChild(chip);
    }

    appsContainer.replaceChildren(fragment);
  }

  const protectedContainer = document.getElementById('opti-sim-protected');
  if (protectedContainer) {
    const fragment = document.createDocumentFragment();
    for (const appName of state.protectedApps) {
      const badge = document.createElement('span');
      badge.className = 'protected-chip';
      badge.textContent = appName;
      fragment.appendChild(badge);
    }
    protectedContainer.replaceChildren(fragment);
  }

  renderOptiSimTotals(lang, false);
};

const renderTimelineStep = (lang, animate = false) => {
  const safeIndex = Math.max(0, Math.min(state.activeStepIndex, TIMELINE_STEPS.length - 1));
  const step = TIMELINE_STEPS[safeIndex];

  document.querySelectorAll('[data-step-index]').forEach((btn) => {
    const idx = Number(btn.getAttribute('data-step-index'));
    const active = idx === safeIndex;
    btn.setAttribute('aria-pressed', String(active));
    btn.classList.toggle('is-active', active);
    if (active && animate && !prefersReducedMotion()) {
      const prog = btn.querySelector('.step-progress');
      if (prog) {
        prog.style.animation = 'none';
        void prog.offsetWidth;
        prog.style.animation = '';
      }
    }
  });

  const panel = document.querySelector('.step-detail');
  const badge = document.getElementById('step-detail-badge');
  const title = document.getElementById('step-detail-title');
  const body = document.getElementById('step-detail-body');

  if (badge) badge.textContent = lang === 'en' ? step.badgeEn : step.badgeFr;
  if (title) title.textContent = lang === 'en' ? step.titleEn : step.titleFr;
  if (body) body.textContent = lang === 'en' ? step.bodyEn : step.bodyFr;
  if (animate) {
    retriggerClass(panel || title, 'is-switching', 360);
  }
};

const syncAutoplayUi = () => {
  const lang = state.getLang();
  const timelineBtn = document.getElementById('btn-timeline-autoplay');
  const timelineWrap = document.querySelector('.timeline');
  const timelinePaused = !state.timelineAuto.enabled || !state.timelineAuto.visible || state.timelineAuto.hovered;

  if (timelineBtn) {
    timelineBtn.setAttribute('aria-pressed', String(state.timelineAuto.enabled));
    timelineBtn.textContent = state.timelineAuto.enabled
      ? 'Pause'
      : (lang === 'en' ? 'Resume' : 'Reprendre');
  }
  if (timelineWrap) {
    timelineWrap.classList.toggle('is-paused', timelinePaused);
  }
  document.querySelectorAll('.step-btn').forEach((btn) => {
    btn.classList.toggle('is-paused', timelinePaused);
  });

  const optiBtn = document.getElementById('btn-opti-autoplay');
  const optiWrap = document.querySelector('.opti-moods');
  const optiPaused = !state.optiAuto.enabled || !state.optiAuto.visible || state.optiAuto.hovered;

  if (optiBtn) {
    optiBtn.setAttribute('aria-pressed', String(state.optiAuto.enabled));
    optiBtn.textContent = state.optiAuto.enabled
      ? 'Pause'
      : (lang === 'en' ? 'Resume' : 'Reprendre');
  }
  if (optiWrap) {
    optiWrap.classList.toggle('is-paused', optiPaused);
  }
  document.querySelectorAll('.mood-btn').forEach((btn) => {
    btn.classList.toggle('is-paused', optiPaused);
  });
};

const clearTimelineTimer = () => {
  if (state.timelineAuto.timerId !== null) {
    globalThis.clearInterval(state.timelineAuto.timerId);
    state.timelineAuto.timerId = null;
  }
};

const refreshTimelineTimer = () => {
  clearTimelineTimer();
  syncAutoplayUi();
  if (!state.timelineAuto.enabled || !state.timelineAuto.visible || state.timelineAuto.hovered) {
    return;
  }
  state.timelineAuto.timerId = globalThis.setInterval(() => {
    state.activeStepIndex = (state.activeStepIndex + 1) % TIMELINE_STEPS.length;
    renderTimelineStep(state.getLang(), true);
  }, TIMELINE_INTERVAL_MS);
};

const clearOptiTimer = () => {
  if (state.optiAuto.timerId !== null) {
    globalThis.clearInterval(state.optiAuto.timerId);
    state.optiAuto.timerId = null;
  }
};

const refreshOptiTimer = () => {
  clearOptiTimer();
  syncAutoplayUi();
  if (!state.optiAuto.enabled || !state.optiAuto.visible || state.optiAuto.hovered) {
    return;
  }
  state.optiAuto.timerId = globalThis.setInterval(() => {
    const currentIdx = OPTI_MOOD_ORDER.indexOf(state.optiMood);
    const nextIdx = (currentIdx + 1) % OPTI_MOOD_ORDER.length;
    state.optiMood = OPTI_MOOD_ORDER[nextIdx];
    renderOptiMood(state.getLang(), true);
  }, OPTI_INTERVAL_MS);
};

const renderReplaceSummary = (lang) => {
  const count = state.selectedReplaceIds.size;
  document.querySelectorAll('[data-replace-id]').forEach((btn) => {
    const id = btn.getAttribute('data-replace-id');
    const selected = id ? state.selectedReplaceIds.has(id) : false;
    btn.setAttribute('aria-pressed', String(selected));
    btn.classList.toggle('is-active', selected);
  });

  const countEl = document.getElementById('replace-summary-count');
  if (countEl) {
    if (count === 0) {
      countEl.textContent = lang === 'en'
        ? 'Select the tools you want to replace with DFWOptimizer'
        : 'Sélectionnez les logiciels à remplacer par DFWOptimizer';
    } else {
      countEl.textContent = lang === 'en'
        ? `${count} ${count > 1 ? 'apps' : 'app'} replaced → 1 single app · 2.7 MB in game`
        : `${count} ${count > 1 ? 'logiciels remplacés' : 'logiciel remplacé'} → 1 seule app · 2,7 Mo en jeu`;
    }
  }

  const badgesEl = document.getElementById('replace-summary-badges');
  if (badgesEl) {
    const fragment = document.createDocumentFragment();
    for (const id of ['booster', 'ram', 'disk', 'network']) {
      if (!state.selectedReplaceIds.has(id)) continue;
      const badge = document.createElement('span');
      badge.className = 'badge badge--accent';
      badge.textContent = lang === 'en'
        ? state.replaceTags[id].en
        : state.replaceTags[id].fr;
      fragment.appendChild(badge);
    }
    badgesEl.replaceChildren(fragment);
  }
};

const renderCompareFilter = () => {
  const activeFilter = state.compareFilter;
  document.querySelectorAll('[data-compare-filter]').forEach((btn) => {
    const isActive = btn.getAttribute('data-compare-filter') === activeFilter;
    btn.setAttribute('aria-pressed', String(isActive));
    btn.classList.toggle('is-active', isActive);
  });

  document.querySelectorAll('tr[data-compare-cat]').forEach((row) => {
    const cat = row.getAttribute('data-compare-cat');
    const hidden = activeFilter !== 'all' && cat !== activeFilter;
    row.classList.toggle('is-filtered-out', hidden);
  });
};

const renderSessionFocus = (lang, animate = false) => {
  const idx = Math.max(0, Math.min(state.activeSessionIndex, state.sessions.length - 1));
  const session = state.sessions[idx];
  const unitMb = lang === 'en' ? 'MB' : 'Mo';

  document.querySelectorAll('[data-session-index]').forEach((btn) => {
    const isActive = Number(btn.getAttribute('data-session-index')) === idx;
    btn.setAttribute('aria-pressed', String(isActive));
    btn.classList.toggle('is-active', isActive);
  });

  const ramEl = document.getElementById('session-focus-ram');
  const procsEl = document.getElementById('session-focus-procs');
  const servicesEl = document.getElementById('session-focus-services');
  const relaunchEl = document.getElementById('session-focus-relaunch');
  const statusEl = document.getElementById('session-focus-status');

  if (ramEl) ramEl.textContent = `+${formatInt(session.ramFreedMb, lang)} ${unitMb}`;
  if (procsEl) procsEl.textContent = formatInt(session.processesClosed, lang);
  if (servicesEl) servicesEl.textContent = formatInt(session.servicesPaused, lang);
  if (relaunchEl) relaunchEl.textContent = formatInt(session.appsRelaunched, lang);
  if (statusEl) {
    if (session.restoreFailures === 0) {
      statusEl.textContent = lang === 'en' ? '0 failures' : '0 échec';
    } else if (session.restoreFailures === 1) {
      statusEl.textContent = lang === 'en' ? '1 failure' : '1 échec';
    } else {
      statusEl.textContent = lang === 'en'
        ? `${session.restoreFailures} failures`
        : `${session.restoreFailures} échecs`;
    }
  }

  if (animate) {
    retriggerClass(document.querySelector('.session-focus'), 'is-switching', 320);
  }
};

const bindGameMode = () => {
  const button = document.getElementById('btn-demo-gamemode');
  if (!button) return;

  button.addEventListener('click', () => {
    state.gameModeActive = !state.gameModeActive;
    renderGameMode(state.getLang());
  });
};

const bindRamToggle = () => {
  document.querySelectorAll('[data-ram-mode]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const mode = btn.getAttribute('data-ram-mode');
      if (mode === 'minimized' || mode === 'foreground') {
        state.ramMode = mode;
        renderRamMode(state.getLang());
      }
    });
  });
};

const bindOptiMoods = () => {
  document.querySelectorAll('[data-opti-mood]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const mood = btn.getAttribute('data-opti-mood');
      if (mood && Object.hasOwn(OPTI_MOODS, mood)) {
        state.optiMood = mood;
        renderOptiMood(state.getLang(), true);
        refreshOptiTimer();
      }
    });
  });

  const autoplayBtn = document.getElementById('btn-opti-autoplay');
  if (autoplayBtn) {
    autoplayBtn.addEventListener('click', () => {
      state.optiAuto.enabled = !state.optiAuto.enabled;
      refreshOptiTimer();
    });
  }

  const stage = document.querySelector('.opti-stage');
  if (stage) {
    stage.addEventListener('mouseenter', () => {
      state.optiAuto.hovered = true;
      refreshOptiTimer();
    });
    stage.addEventListener('mouseleave', () => {
      state.optiAuto.hovered = false;
      refreshOptiTimer();
    });
    stage.addEventListener('focusin', () => {
      state.optiAuto.hovered = true;
      refreshOptiTimer();
    });
    stage.addEventListener('focusout', (event) => {
      if (!stage.contains(event.relatedTarget)) {
        state.optiAuto.hovered = false;
        refreshOptiTimer();
      }
    });
  }

  const section = document.getElementById('opti');
  if (section && typeof IntersectionObserver === 'function') {
    const observer = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          state.optiAuto.visible = entry.isIntersecting;
          refreshOptiTimer();
        }
      },
      { threshold: 0.2 }
    );
    observer.observe(section);
  }
};

const bindTimeline = () => {
  document.querySelectorAll('[data-step-index]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const idx = Number(btn.getAttribute('data-step-index'));
      if (Number.isInteger(idx) && idx >= 0 && idx < TIMELINE_STEPS.length) {
        state.activeStepIndex = idx;
        renderTimelineStep(state.getLang(), true);
        refreshTimelineTimer();
      }
    });
  });

  const autoplayBtn = document.getElementById('btn-timeline-autoplay');
  if (autoplayBtn) {
    autoplayBtn.addEventListener('click', () => {
      state.timelineAuto.enabled = !state.timelineAuto.enabled;
      refreshTimelineTimer();
    });
  }

  const section = document.getElementById('how-it-works');
  if (section) {
    section.addEventListener('mouseenter', () => {
      state.timelineAuto.hovered = true;
      refreshTimelineTimer();
    });
    section.addEventListener('mouseleave', () => {
      state.timelineAuto.hovered = false;
      refreshTimelineTimer();
    });
    section.addEventListener('focusin', () => {
      state.timelineAuto.hovered = true;
      refreshTimelineTimer();
    });
    section.addEventListener('focusout', (event) => {
      if (!section.contains(event.relatedTarget)) {
        state.timelineAuto.hovered = false;
        refreshTimelineTimer();
      }
    });

    if (typeof IntersectionObserver === 'function') {
      const observer = new IntersectionObserver(
        (entries) => {
          for (const entry of entries) {
            state.timelineAuto.visible = entry.isIntersecting;
            refreshTimelineTimer();
          }
        },
        { threshold: 0.2 }
      );
      observer.observe(section);
    }
  }
};

const bindWhyDfw = () => {
  document.querySelectorAll('[data-replace-id]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const id = btn.getAttribute('data-replace-id');
      if (!id) return;
      if (state.selectedReplaceIds.has(id)) {
        state.selectedReplaceIds.delete(id);
      } else {
        state.selectedReplaceIds.add(id);
      }
      renderReplaceSummary(state.getLang());
    });
  });

  document.querySelectorAll('[data-compare-filter]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const filter = btn.getAttribute('data-compare-filter');
      if (filter === 'all' || filter === 'light' || filter === 'safety' || filter === 'comfort') {
        state.compareFilter = filter;
        renderCompareFilter();
      }
    });
  });
};

const bindBenchmarkTabs = () => {
  document.querySelectorAll('[data-session-index]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const idx = Number(btn.getAttribute('data-session-index'));
      if (Number.isInteger(idx) && idx >= 0 && idx < state.sessions.length) {
        state.activeSessionIndex = idx;
        renderSessionFocus(state.getLang(), true);
      }
    });
  });
};

const bindExclusiveFaq = () => {
  const items = Array.from(document.querySelectorAll('.faq-item'));
  if (items.length <= 1) return;

  for (const item of items) {
    item.addEventListener('toggle', () => {
      if (!item.open) return;
      for (const other of items) {
        if (other !== item && other.open) {
          other.open = false;
        }
      }
    });
  }
};

const bindWatchVideo = () => {
  const button = document.getElementById('hero-watch-video');
  const section = document.getElementById('video-showcase');
  const video = document.getElementById('showcase-video');
  if (!button || !section) return;

  button.addEventListener('click', () => {
    section.scrollIntoView({ behavior: prefersReducedMotion() ? 'auto' : 'smooth', block: 'center' });
    if (video && typeof video.play === 'function') {
      const playPromise = video.play();
      if (playPromise && typeof playPromise.catch === 'function') {
        playPromise.catch(() => {});
      }
    }
  });
};

const bindLightbox = () => {
  const dialog = document.getElementById('image-lightbox');
  const img = document.getElementById('lightbox-img');
  const caption = document.getElementById('lightbox-caption');
  const closeBtn = document.getElementById('lightbox-close');
  if (!dialog || !img || typeof dialog.showModal !== 'function') return;

  const openLightbox = (trigger) => {
    const src = trigger.getAttribute('data-lightbox');
    if (!src) return;
    const innerImg = trigger.querySelector('img');
    const altText = trigger.getAttribute('data-lightbox-caption')
      || innerImg?.getAttribute('alt')
      || '';

    img.setAttribute('src', src);
    img.setAttribute('alt', altText);
    if (caption) caption.textContent = altText;
    dialog.showModal();
  };

  document.querySelectorAll('[data-lightbox]').forEach((trigger) => {
    trigger.addEventListener('click', (event) => {
      event.preventDefault();
      openLightbox(trigger);
    });
  });

  if (closeBtn) {
    closeBtn.addEventListener('click', () => {
      if (dialog.open) dialog.close();
    });
  }

  dialog.addEventListener('click', (event) => {
    if (event.target === dialog && dialog.open) {
      dialog.close();
    }
  });

  dialog.addEventListener('close', () => {
    img.removeAttribute('src');
  });
};

const parseKpiSpec = (el) => {
  const raw = (el.textContent || '').trim();
  const match = raw.match(/^(\d[\d\s.,]*?)(\s*[^\d\s.,].*)?$/);
  if (!match) return null;
  const numPart = match[1].replace(/\s/g, '');
  const suffix = match[2] || '';
  const hasDecimal = numPart.includes(',') || numPart.includes('.');
  const digits = hasDecimal ? (numPart.split(/[,.]/)[1]?.length ?? 1) : 0;
  const normalized = Number(numPart.replace(',', '.'));
  if (!Number.isFinite(normalized)) return null;
  return { el, value: normalized, digits, suffix };
};

const formatKpiValue = (spec, current, lang) => {
  const localizedNum = spec.digits > 0
    ? formatDecimal(current, lang, spec.digits)
    : formatInt(current, lang);
  let suffix = spec.suffix;
  if (lang === 'en') {
    suffix = suffix.replace('Go', 'GB').replace('Mo', 'MB');
  } else {
    suffix = suffix.replace('GB', 'Go').replace('MB', 'Mo');
  }
  return `${localizedNum}${suffix}`;
};

const animateKpiCountUp = (strip) => {
  if (!strip || prefersReducedMotion()) return;
  const specs = state.kpiSpecs;
  if (specs.length === 0) return;

  const durationMs = 900;
  const start = performance.now();

  const tick = (now) => {
    const t = Math.min(1, (now - start) / durationMs);
    const eased = 1 - (1 - t) ** 3;
    const lang = state.getLang();
    for (const spec of specs) {
      spec.el.textContent = formatKpiValue(spec, spec.value * eased, lang);
    }
    if (t < 1) {
      globalThis.requestAnimationFrame(tick);
    }
  };

  globalThis.requestAnimationFrame(tick);
};

const refreshKpiLocalization = (lang) => {
  for (const spec of state.kpiSpecs) {
    spec.el.textContent = formatKpiValue(spec, spec.value, lang);
  }
};

const initScrollRevealAndBars = () => {
  const reveals = Array.from(document.querySelectorAll('.reveal'));
  const bars = Array.from(document.querySelectorAll('.bench-bar-fill[data-fill-pct]'));
  const kpiStrip = document.querySelector('.kpi-strip');

  state.kpiSpecs = Array.from(document.querySelectorAll('.kpi-value'))
    .map(parseKpiSpec)
    .filter(Boolean);

  const applyBarFill = (bar) => {
    const pct = Number(bar.getAttribute('data-fill-pct'));
    if (Number.isFinite(pct) && pct >= 0 && pct <= 100) {
      bar.style.width = `${pct}%`;
    }
  };

  if (prefersReducedMotion() || typeof IntersectionObserver !== 'function') {
    reveals.forEach((el) => el.classList.add('is-visible'));
    bars.forEach(applyBarFill);
    return;
  }

  const revealObserver = new IntersectionObserver(
    (entries, observer) => {
      for (const entry of entries) {
        if (!entry.isIntersecting) continue;
        entry.target.classList.add('is-visible');
        entry.target.querySelectorAll('.bench-bar-fill[data-fill-pct]').forEach(applyBarFill);
        if (kpiStrip && entry.target === kpiStrip) {
          animateKpiCountUp(kpiStrip);
        }
        observer.unobserve(entry.target);
      }
    },
    { threshold: 0.14, rootMargin: '0px 0px -32px 0px' }
  );

  reveals.forEach((el) => revealObserver.observe(el));

  const barObserver = new IntersectionObserver(
    (entries, observer) => {
      for (const entry of entries) {
        if (!entry.isIntersecting) continue;
        applyBarFill(entry.target);
        observer.unobserve(entry.target);
      }
    },
    { threshold: 0.2 }
  );

  bars.forEach((bar) => barObserver.observe(bar));
};

export const refreshDemoLocalization = (lang) => {
  const currentLang = lang === 'en' ? 'en' : 'fr';
  renderGameMode(currentLang);
  renderRamMode(currentLang);
  renderOptiMood(currentLang, false);
  renderOptiSimChips(currentLang);
  renderOptiSymptom(currentLang);
  renderTimelineStep(currentLang, false);
  renderReplaceSummary(currentLang);
  renderCompareFilter();
  renderSessionFocus(currentLang, false);
  refreshKpiLocalization(currentLang);
  syncAutoplayUi();
};

export const initDemos = async (getLang = () => 'fr') => {
  state.getLang = getLang;

  bindGameMode();
  bindRamToggle();
  initOptiCanvases();
  bindOptiMoods();
  bindOptiPresetsAndAsk();
  bindTimeline();
  bindWhyDfw();
  bindBenchmarkTabs();
  bindExclusiveFaq();
  bindWatchVideo();
  bindLightbox();
  initScrollRevealAndBars();

  const lang = state.getLang();
  renderGameMode(lang);
  renderRamMode(lang);
  renderOptiMood(lang, false);
  renderOptiSimChips(lang);
  renderOptiSymptom(lang);
  renderTimelineStep(lang, false);
  renderReplaceSummary(lang);
  renderCompareFilter();
  renderSessionFocus(lang, false);
  refreshKpiLocalization(lang);
  syncAutoplayUi();

  await loadSiteData();
  const updatedLang = state.getLang();
  renderOptiSimChips(updatedLang);
  renderReplaceSummary(updatedLang);
  renderSessionFocus(updatedLang, false);
};

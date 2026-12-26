const GITHUB_REPO = 'DualsFWShield/DFWOptimiser';
const LATEST_RELEASE_API = `https://api.github.com/repos/${GITHUB_REPO}/releases/latest`;
const FALLBACK_DATA_URL = './data/site-data.json';
const RELEASES_PAGE_URL = `https://github.com/${GITHUB_REPO}/releases/latest`;
const BASE_DOWNLOAD_URL = `https://github.com/${GITHUB_REPO}/releases/latest/download`;
const POWERSHELL_SHA_CMD = 'Get-FileHash -Algorithm SHA256 .\\DFWOptimizer-setup.exe';
const FETCH_TIMEOUT_MS = 6000;

const BUILTIN_FALLBACK = {
  tag_name: 'v0.1.0',
  published_at: null,
  html_url: RELEASES_PAGE_URL,
  total_downloads: null,
  assets: {
    setup: {
      name: 'DFWOptimizer-setup.exe',
      url: `${BASE_DOWNLOAD_URL}/DFWOptimizer-setup.exe`,
      sizeBytes: null,
      sizeLabelFr: 'Installateur Windows x64',
      sizeLabelEn: 'Windows x64 installer'
    },
    gui: {
      name: 'DFWOptimizer.exe',
      url: `${BASE_DOWNLOAD_URL}/DFWOptimizer.exe`,
      sizeBytes: 8082432,
      sizeLabelFr: '7,71 Mio',
      sizeLabelEn: '7.71 MiB'
    },
    cli: {
      name: 'DFWOptimizer-cli.exe',
      url: `${BASE_DOWNLOAD_URL}/DFWOptimizer-cli.exe`,
      sizeBytes: 1401856,
      sizeLabelFr: '1,34 Mio',
      sizeLabelEn: '1.34 MiB'
    },
    sha256: {
      name: 'SHA256SUMS.txt',
      url: `${BASE_DOWNLOAD_URL}/SHA256SUMS.txt`
    }
  }
};

const state = {
  release: structuredClone(BUILTIN_FALLBACK),
  isFallback: true,
  shaText: null,
  shaStatus: 'loading',
  getLang: () => 'fr',
  copyResetTimer: null
};

const formatNumber = (value, lang) => {
  try {
    return new Intl.NumberFormat(lang === 'en' ? 'en-US' : 'fr-FR').format(value);
  } catch {
    return String(value);
  }
};

const formatMiB = (bytes, lang) => {
  if (typeof bytes !== 'number' || !Number.isFinite(bytes) || bytes <= 0) {
    return null;
  }
  const mib = bytes / (1024 * 1024);
  try {
    const formatted = new Intl.NumberFormat(lang === 'en' ? 'en-US' : 'fr-FR', {
      minimumFractionDigits: 2,
      maximumFractionDigits: 2
    }).format(mib);
    return `${formatted} ${lang === 'en' ? 'MiB' : 'Mio'}`;
  } catch {
    return `${mib.toFixed(2)} ${lang === 'en' ? 'MiB' : 'Mio'}`;
  }
};

const formatDate = (isoString, lang) => {
  if (!isoString) {
    return lang === 'en' ? 'Latest GitHub release' : 'Dernière release GitHub';
  }
  const parsed = new Date(isoString);
  if (Number.isNaN(parsed.getTime())) {
    return lang === 'en' ? 'Latest GitHub release' : 'Dernière release GitHub';
  }
  try {
    return new Intl.DateTimeFormat(lang === 'en' ? 'en-US' : 'fr-FR', {
      day: 'numeric',
      month: 'short',
      year: 'numeric'
    }).format(parsed);
  } catch {
    return isoString.slice(0, 10);
  }
};

const createTimeoutSignal = (timeoutMs) => {
  if (typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function') {
    return AbortSignal.timeout(timeoutMs);
  }
  const controller = new AbortController();
  globalThis.setTimeout(() => controller.abort(), timeoutMs);
  return controller.signal;
};

const setText = (selector, text) => {
  const el = document.querySelector(selector);
  if (el && typeof text === 'string') {
    el.textContent = text;
  }
};

const setHref = (selector, url) => {
  const el = document.querySelector(selector);
  if (el && typeof url === 'string' && url.startsWith('https://')) {
    el.setAttribute('href', url);
  }
};

const resolveAssetSizeLabel = (asset, lang) => {
  const dynamicSize = formatMiB(asset.sizeBytes, lang);
  if (dynamicSize) {
    return dynamicSize;
  }
  return lang === 'en'
    ? (asset.sizeLabelEn || asset.sizeLabelFr || '')
    : (asset.sizeLabelFr || asset.sizeLabelEn || '');
};

const renderShaBox = (lang) => {
  const container = document.getElementById('sha256-content');
  if (!container) return;

  if (state.shaStatus === 'loaded' && state.shaText) {
    container.textContent = state.shaText.trim();
    return;
  }

  const shaUrl = state.release.assets.sha256.url;
  if (state.shaStatus === 'loading') {
    container.textContent = lang === 'en'
      ? `Loading SHA256SUMS.txt…\n${POWERSHELL_SHA_CMD}`
      : `Chargement de SHA256SUMS.txt…\n${POWERSHELL_SHA_CMD}`;
    return;
  }

  container.textContent = lang === 'en'
    ? `# Direct reading unavailable (CORS or offline).\n# Verify locally with PowerShell:\n${POWERSHELL_SHA_CMD}\n# Official file: ${shaUrl}`
    : `# Lecture directe indisponible (CORS ou hors ligne).\n# Vérifiez localement avec PowerShell :\n${POWERSHELL_SHA_CMD}\n# Fichier officiel : ${shaUrl}`;
};

const renderRelease = (lang) => {
  const currentLang = lang === 'en' ? 'en' : 'fr';
  const { release } = state;
  const version = release.tag_name || 'v0.1.0';
  const dateLabel = formatDate(release.published_at, currentLang);

  setText('#nav-version-badge', version);
  setText('#release-version', version);
  setText('#release-date', dateLabel);

  if (typeof release.total_downloads === 'number' && Number.isFinite(release.total_downloads)) {
    const countText = formatNumber(release.total_downloads, currentLang);
    setText(
      '#release-downloads-total',
      currentLang === 'en' ? `${countText} downloads` : `${countText} téléchargements`
    );
  } else {
    setText(
      '#release-downloads-total',
      currentLang === 'en' ? 'GitHub Releases' : 'GitHub Releases'
    );
  }

  setHref('#release-notes-link', release.html_url || RELEASES_PAGE_URL);

  const setupSize = resolveAssetSizeLabel(release.assets.setup, currentLang);
  const guiSize = resolveAssetSizeLabel(release.assets.gui, currentLang);
  const cliSize = resolveAssetSizeLabel(release.assets.cli, currentLang);

  setHref('#dl-setup-link', release.assets.setup.url);
  setHref('#hero-download-primary', release.assets.setup.url);
  setText('#dl-setup-size', setupSize);

  setHref('#dl-gui-link', release.assets.gui.url);
  setHref('#hero-download-portable', release.assets.gui.url);
  setText('#dl-gui-size', guiSize);

  setHref('#dl-cli-link', release.assets.cli.url);
  setText('#dl-cli-size', cliSize);

  const setupByteLabel = formatMiB(release.assets.setup.sizeBytes, currentLang);
  const heroMeta = `${version} · ${setupByteLabel || 'setup.exe'}`;
  setText('#hero-download-meta', heroMeta);

  renderShaBox(currentLang);
};

const applySiteDataFallback = (siteData) => {
  const fallback = siteData?.releaseFallback;
  if (!fallback || typeof fallback !== 'object') return;

  if (typeof fallback.version === 'string' && fallback.version.trim()) {
    state.release.tag_name = fallback.version.trim();
  }
  if (typeof fallback.notesUrl === 'string' && fallback.notesUrl.startsWith('https://')) {
    state.release.html_url = fallback.notesUrl;
  } else if (typeof fallback.htmlUrl === 'string' && fallback.htmlUrl.startsWith('https://')) {
    state.release.html_url = fallback.htmlUrl;
  } else if (typeof fallback.releasesUrl === 'string' && fallback.releasesUrl.startsWith('https://')) {
    state.release.html_url = fallback.releasesUrl;
  }

  const assetMap = fallback.assets;
  if (assetMap && typeof assetMap === 'object') {
    const pickUrl = (entry) => (typeof entry?.url === 'string' && entry.url.startsWith('https://') ? entry.url : null);
    if (pickUrl(assetMap.setup)) state.release.assets.setup.url = pickUrl(assetMap.setup);
    if (pickUrl(assetMap.gui)) state.release.assets.gui.url = pickUrl(assetMap.gui);
    if (pickUrl(assetMap.cli)) state.release.assets.cli.url = pickUrl(assetMap.cli);
    const shaEntry = assetMap.checksums || assetMap.sha256;
    if (pickUrl(shaEntry)) state.release.assets.sha256.url = pickUrl(shaEntry);

    if (typeof assetMap.gui?.sizeBytes === 'number') state.release.assets.gui.sizeBytes = assetMap.gui.sizeBytes;
    if (typeof assetMap.cli?.sizeBytes === 'number') state.release.assets.cli.sizeBytes = assetMap.cli.sizeBytes;
    if (typeof assetMap.setup?.sizeBytes === 'number') state.release.assets.setup.sizeBytes = assetMap.setup.sizeBytes;
    if (typeof assetMap.gui?.sizeLabel === 'string') {
      state.release.assets.gui.sizeLabelFr = assetMap.gui.sizeLabel;
    }
    if (typeof assetMap.gui?.sizeLabelEn === 'string') {
      state.release.assets.gui.sizeLabelEn = assetMap.gui.sizeLabelEn;
    }
    if (typeof assetMap.cli?.sizeLabel === 'string') {
      state.release.assets.cli.sizeLabelFr = assetMap.cli.sizeLabel;
    }
    if (typeof assetMap.cli?.sizeLabelEn === 'string') {
      state.release.assets.cli.sizeLabelEn = assetMap.cli.sizeLabelEn;
    }
  }
};

const loadFallbackData = async () => {
  try {
    const response = await fetch(FALLBACK_DATA_URL, {
      signal: createTimeoutSignal(4000)
    });
    if (!response.ok) return;
    const data = await response.json();
    applySiteDataFallback(data);
  } catch {
    // Silent fallback to built-in constants.
  }
};

const mapGithubReleasePayload = (payload) => {
  if (!payload || typeof payload !== 'object') return false;

  const assetsList = Array.isArray(payload.assets) ? payload.assets : [];
  let totalDownloads = 0;

  for (const asset of assetsList) {
    if (typeof asset?.download_count === 'number' && Number.isFinite(asset.download_count)) {
      totalDownloads += asset.download_count;
    }
    const name = String(asset?.name ?? '');
    const url = typeof asset?.browser_download_url === 'string' && asset.browser_download_url.startsWith('https://')
      ? asset.browser_download_url
      : null;
    const sizeBytes = typeof asset?.size === 'number' && asset.size > 0 ? asset.size : null;

    if (name === 'DFWOptimizer-setup.exe') {
      if (url) state.release.assets.setup.url = url;
      if (sizeBytes) state.release.assets.setup.sizeBytes = sizeBytes;
    } else if (name === 'DFWOptimizer.exe') {
      if (url) state.release.assets.gui.url = url;
      if (sizeBytes) state.release.assets.gui.sizeBytes = sizeBytes;
    } else if (name === 'DFWOptimizer-cli.exe') {
      if (url) state.release.assets.cli.url = url;
      if (sizeBytes) state.release.assets.cli.sizeBytes = sizeBytes;
    } else if (name === 'SHA256SUMS.txt') {
      if (url) state.release.assets.sha256.url = url;
    }
  }

  if (typeof payload.tag_name === 'string' && payload.tag_name.trim()) {
    state.release.tag_name = payload.tag_name.trim();
  }
  if (typeof payload.published_at === 'string' && payload.published_at.trim()) {
    state.release.published_at = payload.published_at.trim();
  }
  if (typeof payload.html_url === 'string' && payload.html_url.startsWith('https://')) {
    state.release.html_url = payload.html_url;
  }
  state.release.total_downloads = assetsList.length > 0 ? totalDownloads : null;
  state.isFallback = false;
  return true;
};

const fetchSha256Sums = async () => {
  const shaUrl = state.release.assets.sha256.url;
  try {
    const response = await fetch(shaUrl, {
      signal: createTimeoutSignal(FETCH_TIMEOUT_MS),
      cache: 'no-store'
    });
    if (!response.ok) {
      state.shaStatus = 'fallback';
      return;
    }
    const text = await response.text();
    const trimmed = text.trim();
    const looksValid = trimmed.length > 0 && !trimmed.startsWith('<!DOCTYPE') && /[a-fA-F0-9]{64}/.test(trimmed);
    if (looksValid) {
      state.shaText = trimmed;
      state.shaStatus = 'loaded';
    } else {
      state.shaStatus = 'fallback';
    }
  } catch {
    state.shaStatus = 'fallback';
  }
};

const copyTextWithFallback = async (text) => {
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    await navigator.clipboard.writeText(text);
    return;
  }
  const textarea = document.createElement('textarea');
  textarea.value = text;
  textarea.setAttribute('readonly', '');
  textarea.style.position = 'fixed';
  textarea.style.opacity = '0';
  document.body.appendChild(textarea);
  textarea.select();
  const succeeded = document.execCommand('copy');
  textarea.remove();
  if (!succeeded) {
    throw new Error('Clipboard copy failed');
  }
};

const bindCopyShaButton = () => {
  const button = document.getElementById('btn-copy-sha-cmd');
  const feedback = document.getElementById('sha-copy-feedback');
  if (!button) return;

  button.addEventListener('click', async () => {
    const lang = state.getLang();
    if (state.copyResetTimer) {
      globalThis.clearTimeout(state.copyResetTimer);
      state.copyResetTimer = null;
    }
    try {
      await copyTextWithFallback(POWERSHELL_SHA_CMD);
      if (feedback) {
        feedback.textContent = lang === 'en' ? 'PowerShell command copied.' : 'Commande PowerShell copiée.';
        feedback.classList.add('is-visible');
      }
    } catch {
      if (feedback) {
        feedback.textContent = lang === 'en'
          ? 'Copy manually from the box above.'
          : 'Copiez manuellement depuis le bloc ci-dessus.';
        feedback.classList.add('is-visible');
      }
    }
    state.copyResetTimer = globalThis.setTimeout(() => {
      if (feedback) {
        feedback.textContent = '';
        feedback.classList.remove('is-visible');
      }
    }, 2600);
  });
};

export const refreshReleaseLocalization = (lang) => {
  renderRelease(lang === 'en' ? 'en' : 'fr');
};

export const initReleases = async (getLang = () => 'fr') => {
  state.getLang = getLang;
  bindCopyShaButton();

  await loadFallbackData();
  renderRelease(state.getLang());

  try {
    const response = await fetch(LATEST_RELEASE_API, {
      headers: { Accept: 'application/vnd.github+json' },
      signal: createTimeoutSignal(FETCH_TIMEOUT_MS)
    });
    if (response.ok) {
      const payload = await response.json();
      mapGithubReleasePayload(payload);
    }
  } catch {
    // Graceful fallback to site-data.json when offline or rate-limited.
  }

  renderRelease(state.getLang());
  await fetchSha256Sums();
  renderShaBox(state.getLang());
};

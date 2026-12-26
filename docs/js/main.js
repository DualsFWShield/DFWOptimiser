import { getLanguage, setLanguage, applyTranslations } from './i18n.js';
import { initDemos, refreshDemoLocalization } from './demos.js';
import { initReleases, refreshReleaseLocalization } from './releases.js';

const THEME_STORAGE_KEY = 'dfw_theme';

const getStoredTheme = () => {
  try {
    const saved = globalThis.localStorage?.getItem(THEME_STORAGE_KEY);
    if (saved === 'light' || saved === 'dark') {
      return saved;
    }
  } catch {
    // Ignore storage access errors.
  }
  return null;
};

const resolveInitialTheme = () => {
  const stored = getStoredTheme();
  if (stored) return stored;
  const prefersLight = globalThis.matchMedia?.('(prefers-color-scheme: light)').matches;
  return prefersLight ? 'light' : 'dark';
};

const applyTheme = (theme) => {
  const normalized = theme === 'light' ? 'light' : 'dark';
  document.documentElement.dataset.theme = normalized;

  const button = document.getElementById('btn-theme-toggle');
  if (button) {
    const lang = getLanguage();
    const label = normalized === 'dark'
      ? (lang === 'en' ? 'Switch to light theme' : 'Passer au thème clair')
      : (lang === 'en' ? 'Switch to dark theme' : 'Passer au thème sombre');
    button.setAttribute('aria-label', label);
    button.setAttribute('aria-pressed', String(normalized === 'light'));
    button.dataset.activeTheme = normalized;
  }
};

const initThemeToggle = () => {
  applyTheme(resolveInitialTheme());

  const button = document.getElementById('btn-theme-toggle');
  if (!button) return;

  button.addEventListener('click', () => {
    const next = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
    applyTheme(next);
    try {
      globalThis.localStorage?.setItem(THEME_STORAGE_KEY, next);
    } catch {
      // Ignore storage access errors.
    }
  });
};

const initMobileMenu = () => {
  const toggleBtn = document.getElementById('btn-mobile-menu');
  const drawer = document.getElementById('mobile-nav-drawer');
  if (!toggleBtn || !drawer) return;

  const setOpen = (isOpen) => {
    toggleBtn.setAttribute('aria-expanded', String(isOpen));
    drawer.classList.toggle('is-open', isOpen);
    drawer.hidden = !isOpen;
  };

  setOpen(false);

  toggleBtn.addEventListener('click', () => {
    const expanded = toggleBtn.getAttribute('aria-expanded') === 'true';
    setOpen(!expanded);
  });

  drawer.querySelectorAll('a[href^="#"]').forEach((link) => {
    link.addEventListener('click', () => setOpen(false));
  });

  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && toggleBtn.getAttribute('aria-expanded') === 'true') {
      setOpen(false);
      toggleBtn.focus();
    }
  });

  const desktopQuery = globalThis.matchMedia?.('(min-width: 960px)');
  if (desktopQuery && typeof desktopQuery.addEventListener === 'function') {
    desktopQuery.addEventListener('change', (event) => {
      if (event.matches) setOpen(false);
    });
  }
};

const initScrollSpy = () => {
  const navLinks = Array.from(document.querySelectorAll('header nav a[href^="#"], #mobile-nav-drawer a[href^="#"]'));
  if (navLinks.length === 0) return;

  const sectionIds = [...new Set(
    navLinks
      .map((link) => link.getAttribute('href')?.slice(1))
      .filter((id) => typeof id === 'string' && id.length > 0)
  )];

  const sections = sectionIds
    .map((id) => document.getElementById(id))
    .filter(Boolean);

  if (sections.length === 0 || typeof IntersectionObserver !== 'function') return;

  const setActiveLink = (activeId) => {
    for (const link of navLinks) {
      const targetId = link.getAttribute('href')?.slice(1);
      const isActive = targetId === activeId;
      link.classList.toggle('is-active', isActive);
      if (isActive) {
        link.setAttribute('aria-current', 'page');
      } else {
        link.removeAttribute('aria-current');
      }
    }
  };

  const observer = new IntersectionObserver(
    (entries) => {
      const visible = entries
        .filter((entry) => entry.isIntersecting)
        .sort((a, b) => b.intersectionRatio - a.intersectionRatio);

      if (visible.length > 0) {
        setActiveLink(visible[0].target.id);
      }
    },
    { rootMargin: '-25% 0px -55% 0px', threshold: [0.1, 0.25, 0.5] }
  );

  sections.forEach((section) => observer.observe(section));
};

const initLanguageToggle = () => {
  const handleLanguageChange = (nextLang) => {
    applyTheme(document.documentElement.dataset.theme || 'dark');
    refreshDemoLocalization(nextLang);
    refreshReleaseLocalization(nextLang);
  };

  applyTranslations(getLanguage());

  const button = document.getElementById('btn-lang-toggle');
  if (!button) return;

  button.addEventListener('click', () => {
    const next = getLanguage() === 'fr' ? 'en' : 'fr';
    setLanguage(next, handleLanguageChange);
  });
};

const initScrollProgress = () => {
  const bar = document.getElementById('scroll-progress');
  if (!bar) return;

  let rafPending = false;
  const update = () => {
    rafPending = false;
    const doc = document.documentElement;
    const scrollable = Math.max(doc.scrollHeight - globalThis.innerHeight, 1);
    const ratio = Math.min(1, Math.max(0, globalThis.scrollY / scrollable));
    bar.style.setProperty('--scroll-pct', ratio.toFixed(4));
  };

  const schedule = () => {
    if (rafPending) return;
    rafPending = true;
    globalThis.requestAnimationFrame(update);
  };

  update();
  globalThis.addEventListener('scroll', schedule, { passive: true });
  globalThis.addEventListener('resize', schedule, { passive: true });
};

const initPointerEffects = () => {
  const prefersReduced = globalThis.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
  const supportsHover = globalThis.matchMedia?.('(hover: hover) and (pointer: fine)').matches;
  if (prefersReduced || !supportsHover) return;

  const spotlightCards = document.querySelectorAll('.bento-card, .dl-card, .replace-card, .kpi-card');
  spotlightCards.forEach((card) => {
    card.addEventListener('pointermove', (event) => {
      const rect = card.getBoundingClientRect();
      const x = ((event.clientX - rect.left) / Math.max(rect.width, 1)) * 100;
      const y = ((event.clientY - rect.top) / Math.max(rect.height, 1)) * 100;
      card.style.setProperty('--mx', `${x.toFixed(1)}%`);
      card.style.setProperty('--my', `${y.toFixed(1)}%`);
    }, { passive: true });

    card.addEventListener('pointerleave', () => {
      card.style.removeProperty('--mx');
      card.style.removeProperty('--my');
    }, { passive: true });
  });

  const frame = document.querySelector('.app-frame');
  if (frame) {
    let rafId = null;
    let targetRx = 0;
    let targetRy = 0;

    const flushTilt = () => {
      rafId = null;
      frame.style.setProperty('--rx', `${targetRx.toFixed(2)}deg`);
      frame.style.setProperty('--ry', `${targetRy.toFixed(2)}deg`);
    };

    frame.addEventListener('pointermove', (event) => {
      const rect = frame.getBoundingClientRect();
      const px = (event.clientX - rect.left) / Math.max(rect.width, 1) - 0.5;
      const py = (event.clientY - rect.top) / Math.max(rect.height, 1) - 0.5;
      targetRy = px * 8; // ±4deg max
      targetRx = -py * 8; // ±4deg max
      if (rafId === null) {
        rafId = globalThis.requestAnimationFrame(flushTilt);
      }
    }, { passive: true });

    frame.addEventListener('pointerleave', () => {
      targetRx = 0;
      targetRy = 0;
      if (rafId !== null) {
        globalThis.cancelAnimationFrame(rafId);
        rafId = null;
      }
      frame.style.setProperty('--rx', '0deg');
      frame.style.setProperty('--ry', '0deg');
    }, { passive: true });
  }
};

const bootstrap = async () => {
  initThemeToggle();
  initLanguageToggle();
  initMobileMenu();
  initScrollSpy();
  initScrollProgress();

  await Promise.all([
    initDemos(getLanguage),
    initReleases(getLanguage)
  ]);

  initPointerEffects();
};

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', () => {
    void bootstrap();
  }, { once: true });
} else {
  void bootstrap();
}

/* ==========================================================================
   Opti Live Canvas — Animated Vector Mascot (7 Moods, Eye-Tracking, Poke)
   Matches src/gui/opti/avatar.rs faithfully with zero external dependencies.
   ========================================================================== */

const MAX_EYE_OFFSET_X = 2.8;
const MAX_EYE_OFFSET_Y = 1.8;

const MOOD_PALETTES = {
  happy: {
    bodyTop: '#1E293B',
    bodyBot: '#0F172A',
    accent: '#38BDF8',
    accent2: '#0EA5E9',
    visorBg: '#060B14',
    visorBorder: '#1E3A5F',
    spark: '#E0F2FE'
  },
  scanning: {
    bodyTop: '#1E293B',
    bodyBot: '#0F172A',
    accent: '#38BDF8',
    accent2: '#7DD3FC',
    visorBg: '#050C18',
    visorBorder: '#0EA5E9',
    spark: '#BAE6FD'
  },
  gaming: {
    bodyTop: '#1A2636',
    bodyBot: '#0B131E',
    accent: '#4ADE80',
    accent2: '#16A34A',
    visorBg: '#041309',
    visorBorder: '#166534',
    spark: '#DCFCE7'
  },
  proud: {
    bodyTop: '#1E293B',
    bodyBot: '#0F172A',
    accent: '#4ADE80',
    accent2: '#38BDF8',
    visorBg: '#060E14',
    visorBorder: '#1E3A5F',
    spark: '#BBF7D0'
  },
  alert: {
    bodyTop: '#28211B',
    bodyBot: '#14100B',
    accent: '#F59E0B',
    accent2: '#FBBF24',
    visorBg: '#140D04',
    visorBorder: '#92400E',
    spark: '#FEF3C7'
  },
  thinking: {
    bodyTop: '#221E33',
    bodyBot: '#110E1C',
    accent: '#A855F7',
    accent2: '#38BDF8',
    visorBg: '#0B0716',
    visorBorder: '#5B21B6',
    spark: '#F3E8FF'
  },
  sleepy: {
    bodyTop: '#1E2530',
    bodyBot: '#111722',
    accent: '#94A3B8',
    accent2: '#64748B',
    visorBg: '#090E17',
    visorBorder: '#334155',
    spark: '#CBD5E1'
  }
};

const drawRoundedRect = (ctx, x, y, w, h, r) => {
  const rad = Math.min(r, w / 2, h / 2);
  ctx.beginPath();
  if (typeof ctx.roundRect === 'function') {
    ctx.roundRect(x, y, w, h, rad);
  } else {
    ctx.moveTo(x + rad, y);
    ctx.arcTo(x + w, y, x + w, y + h, rad);
    ctx.arcTo(x + w, y + h, x, y + h, rad);
    ctx.arcTo(x, y + h, x, y, rad);
    ctx.arcTo(x, y, x + w, y, rad);
    ctx.closePath();
  }
};

const drawSparkle = (ctx, cx, cy, r, color, alpha = 1) => {
  const inner = r * 0.28;
  ctx.save();
  ctx.globalAlpha = Math.max(0, Math.min(1, alpha));
  ctx.fillStyle = color;
  ctx.beginPath();
  ctx.moveTo(cx, cy - r);
  ctx.lineTo(cx + inner, cy - inner);
  ctx.lineTo(cx + r, cy);
  ctx.lineTo(cx + inner, cy + inner);
  ctx.lineTo(cx, cy + r);
  ctx.lineTo(cx - inner, cy + inner);
  ctx.lineTo(cx - r, cy);
  ctx.lineTo(cx - inner, cy - inner);
  ctx.closePath();
  ctx.fill();
  ctx.restore();
};

const drawRoundEye = (ctx, cx, cy, radius, openFactor, ex, ey, color) => {
  const open = Math.max(0.08, Math.min(1, openFactor));
  if (open <= 0.22) {
    ctx.save();
    ctx.strokeStyle = color;
    ctx.lineWidth = 2.8;
    ctx.lineCap = 'round';
    ctx.beginPath();
    ctx.moveTo(cx - radius, cy + 0.5);
    ctx.lineTo(cx + radius, cy + 0.5);
    ctx.stroke();
    ctx.restore();
    return;
  }
  ctx.save();
  ctx.fillStyle = color;
  ctx.beginPath();
  ctx.ellipse(cx + ex * 0.65, cy + ey * 0.65, radius, radius * open, 0, 0, Math.PI * 2);
  ctx.fill();
  if (open > 0.55) {
    ctx.fillStyle = '#FFFFFF';
    ctx.beginPath();
    ctx.arc(cx - 1.6 + ex * 0.95, cy - 1.9 + ey * 0.9, Math.max(1.2, radius * 0.33), 0, Math.PI * 2);
    ctx.fill();
  }
  ctx.restore();
};

const drawArcEye = (ctx, cx, cy, w, h, color, width) => {
  ctx.save();
  ctx.strokeStyle = color;
  ctx.lineWidth = width;
  ctx.lineCap = 'round';
  ctx.beginPath();
  ctx.moveTo(cx - w, cy + 1.5);
  ctx.quadraticCurveTo(cx, cy - h, cx + w, cy + 1.5);
  ctx.stroke();
  ctx.restore();
};

const prefersReducedMotion = () => Boolean(
  globalThis.matchMedia?.('(prefers-reduced-motion: reduce)').matches
);

export class OptiLiveCanvas {
  constructor(canvas, options = {}) {
    this.canvas = canvas;
    this.ctx = canvas.getContext('2d');
    this.logicalSize = Number(options.size) || 140;
    this.mood = options.mood || 'happy';
    this.interactiveEyes = options.interactiveEyes !== false;
    this.trackContainer = options.trackContainer || canvas;
    this.onPoke = typeof options.onPoke === 'function' ? options.onPoke : null;

    this.elapsed = 0;
    this.blinkCycle = 0;
    this.blinkCount = 0;
    this.blinkAmount = 0;
    this.reaction = 'none';
    this.reactionProgress = 0;
    this.eyeOffsetX = 0;
    this.eyeOffsetY = 0;
    this.targetEyeX = 0;
    this.targetEyeY = 0;
    this.hovered = false;
    this.visible = true;
    this.rafId = null;
    this.lastFrameTime = 0;
    this.reducedMotion = prefersReducedMotion();

    this.resize();
    this.bindEvents();
    this.draw();
    this.syncLoop();
  }

  resize() {
    const dpr = Math.min(2, globalThis.devicePixelRatio || 1);
    const px = Math.round(this.logicalSize * dpr);
    if (this.canvas.width !== px || this.canvas.height !== px) {
      this.canvas.width = px;
      this.canvas.height = px;
    }
    this.dpr = dpr;
  }

  setMood(mood) {
    if (MOOD_PALETTES[mood]) {
      this.mood = mood;
      this.draw();
      this.syncLoop();
    }
  }

  triggerReaction(reaction) {
    if (this.reducedMotion) return;
    this.reaction = reaction;
    this.reactionProgress = 0;
    this.syncLoop();
  }

  updateEyeTarget(clientX, clientY) {
    if (!this.interactiveEyes) return;
    const rect = this.canvas.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    const cx = rect.left + rect.width / 2;
    const cy = rect.top + rect.height / 2;
    const denom = Math.max(80, Math.max(rect.width, rect.height) * 1.45);
    const nx = Math.max(-1, Math.min(1, (clientX - cx) / denom));
    const ny = Math.max(-1, Math.min(1, (clientY - cy) / denom));
    this.targetEyeX = nx * MAX_EYE_OFFSET_X;
    this.targetEyeY = ny * MAX_EYE_OFFSET_Y;
    if (this.reducedMotion) {
      this.eyeOffsetX = this.targetEyeX;
      this.eyeOffsetY = this.targetEyeY;
      this.draw();
    }
  }

  bindEvents() {
    this.handlePointerMove = (event) => {
      this.updateEyeTarget(event.clientX, event.clientY);
    };
    this.handlePointerLeave = () => {
      this.targetEyeX = 0;
      this.targetEyeY = 0;
      this.hovered = false;
    };
    this.handleEnter = () => {
      this.hovered = true;
    };
    this.handleClick = () => {
      this.triggerReaction('poke');
      if (this.onPoke) this.onPoke();
    };

    if (this.interactiveEyes && this.trackContainer) {
      this.trackContainer.addEventListener('pointermove', this.handlePointerMove, { passive: true });
      this.trackContainer.addEventListener('pointerleave', this.handlePointerLeave, { passive: true });
    }
    this.canvas.addEventListener('pointerenter', this.handleEnter, { passive: true });
    this.canvas.addEventListener('pointerleave', () => {
      this.hovered = false;
    }, { passive: true });
    if (this.onPoke) {
      this.canvas.addEventListener('click', this.handleClick);
      this.canvas.addEventListener('keydown', (event) => {
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault();
          this.handleClick();
        }
      });
    }

    if (typeof IntersectionObserver === 'function') {
      this.observer = new IntersectionObserver((entries) => {
        for (const entry of entries) {
          this.visible = entry.isIntersecting;
          this.syncLoop();
        }
      }, { threshold: 0.05 });
      this.observer.observe(this.canvas);
    }

    document.addEventListener('visibilitychange', () => this.syncLoop());
  }

  syncLoop() {
    const shouldRun = this.visible && !this.reducedMotion && !document.hidden;
    if (shouldRun && this.rafId === null) {
      this.lastFrameTime = performance.now();
      this.rafId = globalThis.requestAnimationFrame((t) => this.tick(t));
    } else if (!shouldRun && this.rafId !== null) {
      globalThis.cancelAnimationFrame(this.rafId);
      this.rafId = null;
    }
  }

  tick(now) {
    this.rafId = null;
    if (!this.visible || this.reducedMotion || document.hidden) return;

    const dt = Math.min(0.08, Math.max(0.001, (now - this.lastFrameTime) / 1000));
    this.lastFrameTime = now;
    this.advance(dt);
    this.draw();
    this.rafId = globalThis.requestAnimationFrame((t) => this.tick(t));
  }

  advance(dt) {
    this.elapsed = (this.elapsed + dt) % 3600;

    // Smooth eye-tracking interpolation
    const lerp = Math.min(1, dt * 10);
    this.eyeOffsetX += (this.targetEyeX - this.eyeOffsetX) * lerp;
    this.eyeOffsetY += (this.targetEyeY - this.eyeOffsetY) * lerp;

    // Natural blinking (~4.2 s cycle, occasional double-blink)
    const period = 4.2;
    this.blinkCycle += dt;
    if (this.blinkCycle >= period) {
      this.blinkCycle -= period;
      this.blinkCount += 1;
    }
    const singleBlink = (local) => (local >= 0 && local < 0.14 ? Math.sin((local / 0.14) * Math.PI) : 0);
    let blink = singleBlink(this.blinkCycle - 3.7);
    if (this.blinkCount % 3 === 2) {
      blink = Math.max(blink, singleBlink(this.blinkCycle - 3.92));
    }
    this.blinkAmount = blink;

    if (this.reaction !== 'none') {
      const dur = this.reaction === 'celebrate' ? 1.35 : this.reaction === 'poke' ? 0.9 : 0.7;
      this.reactionProgress += dt / dur;
      if (this.reactionProgress >= 1) {
        this.reaction = 'none';
        this.reactionProgress = 0;
      }
    }
  }

  draw() {
    const ctx = this.ctx;
    if (!ctx) return;
    const c = MOOD_PALETTES[this.mood] || MOOD_PALETTES.happy;
    const t = this.reducedMotion ? 0 : this.elapsed;
    const rp = this.reducedMotion ? 0 : this.reactionProgress;
    const s = (this.logicalSize * this.dpr) / 96;

    ctx.clearRect(0, 0, this.canvas.width, this.canvas.height);
    ctx.save();
    ctx.scale(s, s);

    const floatY = this.reducedMotion
      ? 0
      : this.mood === 'sleepy'
        ? Math.sin(t * 1.2) * 1.2
        : this.mood === 'gaming'
          ? Math.sin(t * 3.6) * 2.0
          : Math.sin(t * 2.2) * 2.1;

    const reactionY = this.reaction === 'poke'
      ? -Math.sin(rp * Math.PI) * 6.0
      : this.reaction === 'celebrate'
        ? -Math.abs(Math.sin(rp * 2 * Math.PI)) * 7.5
        : 0;

    const tilt = this.reaction === 'poke'
      ? Math.sin(rp * Math.PI * 2) * 0.075
      : this.reaction === 'nudge'
        ? Math.sin(rp * Math.PI * 3) * 0.085
        : 0;

    const antennaSway = this.reducedMotion
      ? 0
      : this.mood === 'alert'
        ? Math.sin(t * 7.0) * 0.09
        : this.mood === 'sleepy'
          ? 0.12 + Math.sin(t * 0.9) * 0.03
          : Math.sin(t * 2.0) * 0.055;

    const earJitter = !this.reducedMotion && this.mood === 'gaming' ? Math.sin(t * 9.0) * 0.65 : 0;
    const ex = this.interactiveEyes ? this.eyeOffsetX : 0;
    const ey = this.interactiveEyes ? this.eyeOffsetY : 0;
    const openL = 1 - this.blinkAmount;
    const isWink = this.reaction === 'poke' && rp < 0.72;
    const openR = isWink ? 0.1 : 1 - this.blinkAmount;

    // Hover halo
    if (this.hovered) {
      ctx.save();
      ctx.globalAlpha = 0.14;
      ctx.fillStyle = c.accent;
      ctx.beginPath();
      ctx.arc(48, 49, 42, 0, Math.PI * 2);
      ctx.fill();
      ctx.restore();
    }

    // Base stand
    drawRoundedRect(ctx, 35, 79.5, 26, 6.2, 3.1);
    ctx.fillStyle = c.bodyTop;
    ctx.fill();
    ctx.strokeStyle = c.accent;
    ctx.lineWidth = 1.6;
    ctx.stroke();

    // Soft floating shadow
    ctx.save();
    ctx.fillStyle = 'rgba(0, 0, 0, 0.24)';
    ctx.beginPath();
    ctx.ellipse(48, 78, Math.max(12, 20 - floatY * 0.5), 2.5, 0, 0, Math.PI * 2);
    ctx.fill();
    ctx.restore();

    // Body group
    ctx.save();
    ctx.translate(48, 50 + floatY + reactionY);
    if (Math.abs(tilt) > 0.001) ctx.rotate(tilt);
    ctx.translate(-48, -50);

    // Antenna
    ctx.save();
    ctx.translate(48, 23);
    ctx.rotate(antennaSway);
    ctx.translate(-48, -23);
    ctx.strokeStyle = c.accent;
    ctx.lineWidth = 3.0;
    ctx.lineCap = 'round';
    ctx.beginPath();
    ctx.moveTo(48, 12.5);
    ctx.lineTo(48, 23);
    ctx.stroke();

    if (this.mood === 'scanning' || this.mood === 'alert') {
      const pulse = this.reducedMotion ? 0.35 : (t * (this.mood === 'alert' ? 2.4 : 1.4)) % 1;
      ctx.save();
      ctx.globalAlpha = (1 - pulse) * 0.65;
      ctx.strokeStyle = c.accent;
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.arc(48, 10.5, 5.6 + pulse * 8.5, 0, Math.PI * 2);
      ctx.stroke();
      ctx.restore();
    }

    ctx.fillStyle = c.accent;
    ctx.beginPath();
    ctx.arc(48, 10.5, 5.6, 0, Math.PI * 2);
    ctx.fill();
    ctx.fillStyle = c.spark;
    ctx.beginPath();
    ctx.arc(46.2, 8.6, 1.8, 0, Math.PI * 2);
    ctx.fill();
    ctx.restore();

    // Ears
    drawRoundedRect(ctx, 8.5, 40.5 + earJitter, 10, 21, 5);
    ctx.fillStyle = c.bodyTop;
    ctx.fill();
    ctx.strokeStyle = c.accent;
    ctx.lineWidth = 1.9;
    ctx.stroke();

    drawRoundedRect(ctx, 77.5, 40.5 - earJitter, 10, 21, 5);
    ctx.fillStyle = c.bodyTop;
    ctx.fill();
    ctx.strokeStyle = c.accent2;
    ctx.lineWidth = 1.9;
    ctx.stroke();

    // Head gradient
    const headGrad = ctx.createLinearGradient(16, 23, 80, 77);
    headGrad.addColorStop(0, c.bodyTop);
    headGrad.addColorStop(1, c.bodyBot);
    const borderGrad = ctx.createLinearGradient(16, 23, 80, 77);
    borderGrad.addColorStop(0, c.accent);
    borderGrad.addColorStop(1, c.accent2);
    drawRoundedRect(ctx, 16, 23, 64, 54, 20);
    ctx.fillStyle = headGrad;
    ctx.fill();
    ctx.save();
    ctx.globalAlpha = 0.08;
    drawRoundedRect(ctx, 22, 25.5, 52, 9, 4.5);
    ctx.fillStyle = '#FFFFFF';
    ctx.fill();
    ctx.restore();
    drawRoundedRect(ctx, 16, 23, 64, 54, 20);
    ctx.strokeStyle = borderGrad;
    ctx.lineWidth = 2.6;
    ctx.stroke();

    // Visor with subtle glass reflection
    drawRoundedRect(ctx, 25, 34, 46, 29, 12);
    ctx.fillStyle = c.visorBg;
    ctx.fill();
    ctx.save();
    ctx.globalAlpha = 0.055;
    ctx.fillStyle = '#FFFFFF';
    ctx.beginPath();
    ctx.moveTo(29, 35.5);
    ctx.lineTo(42, 35.5);
    ctx.lineTo(31, 61.5);
    ctx.lineTo(27, 57.5);
    ctx.closePath();
    ctx.fill();
    ctx.restore();
    drawRoundedRect(ctx, 25, 34, 46, 29, 12);
    ctx.strokeStyle = c.visorBorder;
    ctx.lineWidth = 1.3;
    ctx.stroke();

    // Expressions
    if (this.mood === 'happy') {
      drawRoundEye(ctx, 37, 47, 5.8, openL, ex, ey, c.accent);
      drawRoundEye(ctx, 59, 47, 5.8, openR, ex, ey, c.accent);
      ctx.strokeStyle = c.accent;
      ctx.lineWidth = 2.2;
      ctx.lineCap = 'round';
      ctx.beginPath();
      ctx.moveTo(41.5, 56.5);
      ctx.quadraticCurveTo(48, 62 + (isWink ? 1.5 : 0), 54.5, 56.5);
      ctx.stroke();
      ctx.save();
      ctx.globalAlpha = isWink ? 0.55 : 0.35;
      ctx.fillStyle = c.accent;
      ctx.beginPath();
      ctx.arc(29, 53, 2.5, 0, Math.PI * 2);
      ctx.arc(67, 53, 2.5, 0, Math.PI * 2);
      ctx.fill();
      ctx.restore();
    } else if (this.mood === 'scanning') {
      const scanY = this.reducedMotion ? 48.5 : 48.5 + Math.sin(t * 4.0) * 10.0;
      ctx.save();
      ctx.globalAlpha = 0.48;
      ctx.strokeStyle = c.accent;
      ctx.lineWidth = 2;
      ctx.beginPath();
      ctx.moveTo(27, scanY);
      ctx.lineTo(69, scanY);
      ctx.stroke();
      ctx.restore();

      const rx = 38 + ex * 0.35;
      const ry = 48.5 + ey * 0.35;
      ctx.strokeStyle = c.accent;
      ctx.lineWidth = 2.2;
      ctx.beginPath();
      ctx.arc(rx, ry, 7.5, 0, Math.PI * 2);
      ctx.stroke();
      ctx.fillStyle = c.accent2;
      ctx.beginPath();
      ctx.arc(rx, ry, 2.8, 0, Math.PI * 2);
      ctx.fill();
      const sweep = this.reducedMotion ? -0.8 : t * 4.5;
      ctx.strokeStyle = c.spark;
      ctx.lineWidth = 1.8;
      ctx.lineCap = 'round';
      ctx.beginPath();
      ctx.moveTo(rx, ry);
      ctx.lineTo(rx + Math.cos(sweep) * 7.2, ry + Math.sin(sweep) * 7.2);
      ctx.stroke();

      const pulseW = this.reducedMotion ? 7.0 : 5.5 + Math.abs(Math.sin(t * 6.0)) * 3.0;
      drawRoundedRect(ctx, 52, 44, 12, 9, 4);
      ctx.fillStyle = c.accent;
      ctx.fill();
      drawRoundedRect(ctx, 54.5, 46.5, pulseW, 4, 2);
      ctx.fillStyle = c.visorBg;
      ctx.fill();
    } else if (this.mood === 'gaming') {
      ctx.fillStyle = c.accent;
      ctx.beginPath();
      ctx.moveTo(31 + ex * 0.4, 44 + ey * 0.4);
      ctx.lineTo(44 + ex * 0.4, 48 + ey * 0.4);
      ctx.lineTo(31 + ex * 0.4, 51 + ey * 0.4);
      ctx.closePath();
      ctx.fill();

      ctx.beginPath();
      ctx.moveTo(65 + ex * 0.4, 44 + ey * 0.4);
      ctx.lineTo(52 + ex * 0.4, 48 + ey * 0.4);
      ctx.lineTo(65 + ex * 0.4, 51 + ey * 0.4);
      ctx.closePath();
      ctx.fill();

      ctx.save();
      ctx.globalAlpha = this.reducedMotion ? 0.9 : 0.65 + Math.abs(Math.sin(t * 6.5)) * 0.35;
      ctx.fillStyle = c.accent;
      ctx.beginPath();
      ctx.moveTo(49, 36);
      ctx.lineTo(44, 46);
      ctx.lineTo(48.5, 46);
      ctx.lineTo(46.5, 55);
      ctx.lineTo(53.5, 44);
      ctx.lineTo(49, 44);
      ctx.closePath();
      ctx.fill();
      ctx.restore();

      ctx.strokeStyle = c.accent;
      ctx.lineWidth = 2.4;
      ctx.lineCap = 'round';
      ctx.beginPath();
      ctx.moveTo(40, 57.5);
      ctx.quadraticCurveTo(48, 61.5, 56, 57.5);
      ctx.stroke();
    } else if (this.mood === 'proud') {
      drawArcEye(ctx, 37, 49, 5.6, 8.0, c.accent, 2.7);
      drawArcEye(ctx, 59, 49, 5.6, 8.0, c.accent, 2.7);
      ctx.strokeStyle = c.accent2;
      ctx.lineWidth = 2.3;
      ctx.lineCap = 'round';
      ctx.beginPath();
      ctx.moveTo(40.5, 54.5);
      ctx.quadraticCurveTo(48, 62.5, 55.5, 54.5);
      ctx.stroke();
      const sr = this.reducedMotion ? 6.8 : 6.0 + Math.sin(t * 4.5) * 1.6;
      drawSparkle(ctx, 77, 20, sr, c.accent, 1);
    } else if (this.mood === 'alert') {
      drawRoundEye(ctx, 37, 48, 5.2, openL, ex * 0.6, ey * 0.6, c.accent);
      drawRoundEye(ctx, 59, 48, 5.2, openR, ex * 0.6, ey * 0.6, c.accent);
      ctx.strokeStyle = c.accent2;
      ctx.lineWidth = 2.4;
      ctx.lineCap = 'round';
      ctx.beginPath();
      ctx.moveTo(32, 40);
      ctx.lineTo(42, 42.5);
      ctx.moveTo(64, 40);
      ctx.lineTo(54, 42.5);
      ctx.stroke();
      ctx.strokeStyle = c.accent;
      ctx.lineWidth = 2.5;
      ctx.beginPath();
      ctx.moveTo(42, 57.5);
      ctx.lineTo(54, 57.5);
      ctx.stroke();
      ctx.fillStyle = c.accent;
      ctx.beginPath();
      ctx.arc(77, 22, 7, 0, Math.PI * 2);
      ctx.fill();
      ctx.strokeStyle = c.visorBg;
      ctx.lineWidth = 2.4;
      ctx.beginPath();
      ctx.moveTo(77, 17.5);
      ctx.lineTo(77, 22.2);
      ctx.stroke();
      ctx.fillStyle = c.visorBg;
      ctx.beginPath();
      ctx.arc(77, 25.3, 1.3, 0, Math.PI * 2);
      ctx.fill();
    } else if (this.mood === 'thinking') {
      drawRoundEye(ctx, 37, 45.5, 5.2, openL, ex * 0.5 + 1.4, ey * 0.4 - 1.3, c.accent);
      drawRoundEye(ctx, 59, 45.5, 5.2, openR, ex * 0.5 + 1.4, ey * 0.4 - 1.3, c.accent2);
      for (let i = 0; i < 3; i += 1) {
        const phase = this.reducedMotion
          ? (i === 1 ? 0.8 : 0.3)
          : Math.max(0, Math.sin(t * 5.0 - i * 0.7));
        ctx.fillStyle = i % 2 === 0 ? c.accent : c.accent2;
        ctx.beginPath();
        ctx.arc(41 + i * 7, 56.5 - phase * 2.2, 1.9 + phase * 0.5, 0, Math.PI * 2);
        ctx.fill();
      }
    } else if (this.mood === 'sleepy') {
      ctx.strokeStyle = c.accent;
      ctx.lineWidth = 2.8;
      ctx.lineCap = 'round';
      ctx.beginPath();
      ctx.moveTo(31, 47);
      ctx.quadraticCurveTo(37, 50.5, 43, 47);
      ctx.moveTo(53, 47);
      ctx.quadraticCurveTo(59, 50.5, 65, 47);
      ctx.stroke();
      ctx.strokeStyle = c.accent2;
      ctx.lineWidth = 2.2;
      ctx.beginPath();
      ctx.moveTo(44, 57);
      ctx.lineTo(52, 57);
      ctx.stroke();
      const drift = this.reducedMotion ? 0.3 : (t * 0.8) % 1;
      ctx.save();
      ctx.globalAlpha = Math.max(0.15, Math.min(0.85, 1 - drift));
      ctx.strokeStyle = c.accent;
      ctx.lineWidth = 1.8;
      const zx = 73 + drift * 5;
      const zy = 24 - drift * 10;
      ctx.beginPath();
      ctx.moveTo(zx, zy);
      ctx.lineTo(zx + 6, zy);
      ctx.lineTo(zx, zy + 6);
      ctx.lineTo(zx + 6, zy + 6);
      ctx.stroke();
      ctx.restore();
    }

    ctx.restore();

    // Celebration sparkles
    if (!this.reducedMotion && this.reaction === 'celebrate') {
      const alpha = Math.max(0, Math.min(1, 1 - rp));
      const dist = 26 + rp * 20;
      const angles = [-2.35, -0.78, 0.55, 2.6];
      angles.forEach((a, idx) => {
        const cx = 48 + Math.cos(a + rp * 0.4) * dist;
        const cy = 42 + Math.sin(a + rp * 0.4) * dist * 0.82;
        drawSparkle(ctx, cx, cy, 5.2 * (1 - rp * 0.35), idx % 2 === 0 ? c.accent : c.accent2, alpha);
      });
    }

    ctx.restore();
  }
}

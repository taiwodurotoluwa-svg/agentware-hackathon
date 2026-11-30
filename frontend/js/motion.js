/**
 * LitSentinel Kinetic Polish & Procedural Web Audio Micro-Feedback (`frontend/js/motion.js`)
 *
 * Implements P6 tactile polish:
 * 1. Gentle `+-3.2deg` 3D pointer tilt on `.bento-card.card-lift` via CSSOM `--rx` / `--ry`
 *    (automatically disabled under `@media (prefers-reduced-motion: reduce)` or coarse pointers).
 * 2. Opt-in zero-asset Procedural Web Audio API micro-chimes (default OFF, zero `.mp3`/`.wav` files!)
 *    controlled by the 4-bar Sound Equalizer button in the top Command Bar.
 */

import { setCssVar } from './dom.js';
import { store } from './store.js';

let audioCtx = null;

function isReducedMotion() {
  return window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

/**
 * Attach delegated `pointermove` / `pointerleave` 3D tilt listener via `requestAnimationFrame` + CSSOM.
 */
export function initTactileMotion() {
  let rafId = null;
  let activeCard = null;

  const resetActiveCard = () => {
    if (activeCard) {
      setCssVar(activeCard, '--rx', '0deg');
      setCssVar(activeCard, '--ry', '0deg');
      activeCard = null;
    }
  };

  document.addEventListener(
    'pointermove',
    (e) => {
      if (isReducedMotion() || e.pointerType === 'touch') return;
      const card = e.target.closest ? e.target.closest('.bento-card.card-lift') : null;
      if (!card) {
        resetActiveCard();
        return;
      }
      if (activeCard && activeCard !== card) {
        setCssVar(activeCard, '--rx', '0deg');
        setCssVar(activeCard, '--ry', '0deg');
      }
      activeCard = card;
      if (rafId) return;
      rafId = window.requestAnimationFrame(() => {
        rafId = null;
        if (!activeCard) return;
        const rect = activeCard.getBoundingClientRect();
        const nx = (e.clientX - rect.left) / Math.max(1, rect.width) - 0.5;
        const ny = (e.clientY - rect.top) / Math.max(1, rect.height) - 0.5;
        setCssVar(activeCard, '--rx', `${(-ny * 3.2).toFixed(2)}deg`);
        setCssVar(activeCard, '--ry', `${(nx * 3.2).toFixed(2)}deg`);
      });
    },
    { passive: true }
  );

  document.addEventListener('pointerleave', resetActiveCard);
  window.addEventListener('blur', resetActiveCard);
}

/**
 * Explicitly toggle procedural audio feedback and unlock browser AudioContext cleanly.
 * @param {boolean} next
 */
export async function setSoundEnabled(next) {
  store.setState({ soundEnabled: Boolean(next) }, 'settings');
  if (!next) return false;
  await playSoundTick('approve');
  return true;
}

/**
 * Synthesize an audible procedural Web Audio API chime when `store.getState().soundEnabled` is true.
 * Properly awaits `audioCtx.resume()` on first user gesture and uses clear, pleasant gain levels.
 * Zero external audio assets required.
 * @param {'tick' | 'quarantine' | 'approve' | 'kill'} kind
 */
export async function playSoundTick(kind = 'tick') {
  if (!store.getState().soundEnabled) return;
  try {
    const AudioContextClass = window.AudioContext || window.webkitAudioContext;
    if (!AudioContextClass) return;
    if (!audioCtx) {
      audioCtx = new AudioContextClass();
    }
    if (audioCtx.state === 'suspended') {
      await audioCtx.resume();
    }
    if (audioCtx.state !== 'running') return;

    const now = audioCtx.currentTime + 0.005;
    const osc = audioCtx.createOscillator();
    const gain = audioCtx.createGain();
    osc.connect(gain);
    gain.connect(audioCtx.destination);

    // Click-free ADSR envelope & deterministic node cleanup
    osc.onended = () => {
      try {
        osc.disconnect();
        gain.disconnect();
      } catch (_err) {
        // Ignore already-disconnected nodes
      }
    };

    if (kind === 'kill') {
      osc.type = 'sawtooth';
      osc.frequency.setValueAtTime(240, now);
      osc.frequency.exponentialRampToValueAtTime(82, now + 0.22);
      gain.gain.setValueAtTime(0.0001, now);
      gain.gain.linearRampToValueAtTime(0.18, now + 0.008);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.24);
      osc.start(now);
      osc.stop(now + 0.25);
    } else if (kind === 'approve') {
      // Crisp two-tone C5 -> G5 confirmation chime
      osc.type = 'sine';
      osc.frequency.setValueAtTime(523.25, now);
      osc.frequency.setValueAtTime(783.99, now + 0.08);
      gain.gain.setValueAtTime(0.0001, now);
      gain.gain.linearRampToValueAtTime(0.16, now + 0.008);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.24);
      osc.start(now);
      osc.stop(now + 0.25);
    } else if (kind === 'quarantine') {
      osc.type = 'triangle';
      osc.frequency.setValueAtTime(392, now);
      osc.frequency.exponentialRampToValueAtTime(210, now + 0.16);
      gain.gain.setValueAtTime(0.0001, now);
      gain.gain.linearRampToValueAtTime(0.16, now + 0.008);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.18);
      osc.start(now);
      osc.stop(now + 0.19);
    } else {
      osc.type = 'sine';
      osc.frequency.setValueAtTime(740, now);
      gain.gain.setValueAtTime(0.0001, now);
      gain.gain.linearRampToValueAtTime(0.12, now + 0.006);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.075);
      osc.start(now);
      osc.stop(now + 0.08);
    }
  } catch (_err) {
    // Ignore audio context autoplay restrictions
  }
}

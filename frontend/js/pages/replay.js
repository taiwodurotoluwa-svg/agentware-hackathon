/**
 * LitSentinel Page 08: Audit Replay (`frontend/js/pages/replay.js`)
 *
 * Chronological trace of recorded inspection events, deterministic timeline scrubber
 * (surgical range input preserving focus), Tombstone banner, and honest SHA-256 verification.
 */

import { el, clearNode, icon } from '../dom.js';
import { store } from '../store.js';
import { api } from '../api.js';
import { humanEventName } from '../model.js';
import { playSoundTick } from '../motion.js';

let playInterval = null;

const rRefs = {
  mounted: false,
  lastRunSignature: '',
  lastVerifySignature: '',
  runSelect: null,
  verifyBtn: null,
  tamperBtn: null,
  playBtn: null,
  slider: null,
  stepHeadline: null,
  eventDetailBox: null,
  verifyBannerSlot: null,
  chainGrid: null,
  chainBlockNodes: [],
};

export function renderTombstoneBanner(handlers) {
  const wrap = document.getElementById('tombstoneBannerSection');
  if (!wrap) return;
  const tomb = store.getState().tombstone;

  if (!tomb) {
    wrap.hidden = true;
    wrap.setAttribute('inert', '');
    wrap.inert = true;
    clearNode(wrap);
    return;
  }

  clearNode(wrap);
  const preShort = tomb.pre_manifest_sha256 ? `${tomb.pre_manifest_sha256.slice(0, 10)}…` : 'n/a';
  const postShort = tomb.post_manifest_sha256 ? `${tomb.post_manifest_sha256.slice(0, 10)}…` : 'n/a';

  wrap.appendChild(
    el('div', { className: 'tombstone-spotlight' }, [
      el('div', { className: 'row-between' }, [
        el('div', null, [
          el('span', { className: 'badge badge-red', text: 'Inspection interrupted · Halt receipt' }),
          el('strong', {
            className: 'mt-1',
            text: ` Halted in ${tomb.kill_latency_ms ?? 0}ms · SQLite integrity check: ${
              tomb.sqlite_integrity_ok ? 'OK' : 'WARN'
            }`,
          }),
          el('div', {
            className: 'mono muted mt-1',
            text: `Mode: ${tomb.kill_mode || 'halt_keep_checkpoints'} · Pre: ${preShort} / Post: ${postShort} · Chain: ${tomb.audit_entries || 0} entries`,
          }),
        ]),
        el('div', { className: 'row-wrap' }, [
          tomb.run_id
            ? el('button', {
                type: 'button',
                className: 'btn btn-primary btn-sm',
                text: 'Reset & Resume',
                events: { click: () => handlers.onResetAndResume(tomb.run_id) },
              })
            : null,
          el('button', {
            type: 'button',
            className: 'btn btn-sm',
            text: 'Dismiss',
            events: { click: () => store.setState({ tombstone: null }, 'tombstone') },
          }),
        ]),
      ]),
    ])
  );

  wrap.hidden = false;
  wrap.removeAttribute('inert');
  wrap.inert = false;
}

function ensureReplayMounted(container, ctx) {
  if (rRefs.mounted && container.childElementCount > 0) return;
  clearNode(container);

  const header = el('header', { className: 'page-header' }, [
    el('div', null, [
      el('h1', { className: 'page-title', text: 'Audit Replay' }),
      el('p', {
        className: 'page-subtitle',
        text: 'Review the recorded history of your manuscript inspection.',
      }),
    ]),
  ]);

  rRefs.runSelect = el('select', {
    id: 'replayRunSelect',
    name: 'replay_run_id',
    className: 'field-select',
    'aria-label': 'Select recorded inspection',
    events: {
      change: async (e) => {
        stopAutoPlay();
        await loadReplayRun(e.target.value);
      },
    },
  });

  rRefs.verifyBtn = el(
    'button',
    {
      type: 'button',
      className: 'btn btn-primary btn-sm',
      events: {
        click: async () => {
          stopAutoPlay();
          const rid = store.getState().replayRunId;
          if (!rid) return;
          try {
            const res = await api.verifyRunAudit(rid, null);
            if (res) {
              playSoundTick('approve');
              store.setState({ verifyResult: res }, 'replay');
              ctx.showToast(`Hash chain verified: ${res.checked_entries}/${res.checked_entries} entries match.`);
            }
          } catch (err) {
            ctx.showToast(`Verification failed: ${err.message}`);
          }
        },
      },
    },
    [icon('shield-check', 13), el('span', { text: 'Verify hash chain' })]
  );

  rRefs.tamperBtn = el(
    'button',
    {
      type: 'button',
      className: 'btn btn-danger btn-sm',
      events: {
        click: async () => {
          stopAutoPlay();
          const st = store.getState();
          if (!st.replayRunId || !st.replayEvents.length) return;
          const targetSeq = st.replayEvents.length > 7 ? 7 : Math.max(0, Math.floor(st.replayEvents.length / 2));
          try {
            const res = await api.verifyRunAudit(st.replayRunId, targetSeq);
            if (res) {
              playSoundTick('kill');
              store.setState({ verifyResult: res }, 'replay');
              ctx.showToast(`Simulated mismatch at step #${res.broken_at_seq}: ${res.cascading_invalid_count} downstream entries failed check.`);
            }
          } catch (err) {
            ctx.showToast(`Simulation error: ${err.message}`);
          }
        },
      },
    },
    [el('span', { text: 'Simulate 1-byte mismatch' })]
  );

  const controlsBar = el('div', { className: 'row-between' }, [
    el('div', { className: 'row-wrap' }, [
      el('label', { className: 'muted', for: 'replayRunSelect', text: 'Recorded run:' }),
      rRefs.runSelect,
    ]),
    el('div', { className: 'row-wrap' }, [rRefs.verifyBtn, rRefs.tamperBtn]),
  ]);

  rRefs.stepHeadline = el('h2', { className: 'section-title', text: 'Select a run to step through recorded events' });
  rRefs.playBtn = el(
    'button',
    {
      type: 'button',
      className: 'btn btn-sm',
      events: { click: () => toggleAutoPlay() },
    },
    [icon('play', 13), el('span', { text: 'Replay sequence' })]
  );

  rRefs.slider = el('input', {
    type: 'range',
    id: 'replayStepSlider',
    name: 'replay_step',
    className: 'range-slider',
    min: '0',
    max: '0',
    value: '0',
    'aria-label': 'Event timeline scrubber',
    events: {
      input: (e) => {
        stopAutoPlay();
        store.setState({ replayIndex: Number.parseInt(e.target.value, 10) || 0 }, 'replay');
      },
    },
  });

  rRefs.eventDetailBox = el('div', { className: 'surface-card-muted stack-sm mt-2' });

  const scrubberCard = el('section', { className: 'surface-card' }, [
    el('div', { className: 'section-header' }, [rRefs.stepHeadline, rRefs.playBtn]),
    rRefs.slider,
    rRefs.eventDetailBox,
  ]);

  rRefs.verifyBannerSlot = el('div', { className: 'mb-2' });
  rRefs.chainGrid = el('div', { className: 'chain-blocks-grid mt-2' });

  const integrityCard = el('section', { className: 'surface-card' }, [
    el('div', { className: 'section-header' }, [
      el('div', null, [
        el('h2', { className: 'section-title', text: 'Recorded timeline & hash-chain verification' }),
        el('p', {
          className: 'section-caption',
          text: 'Verifying the hash chain confirms sequential digest consistency across logged entries; it does not claim the host environment is externally unmodifiable.',
        }),
      ]),
    ]),
    rRefs.verifyBannerSlot,
    rRefs.chainGrid,
  ]);

  container.appendChild(header);
  container.appendChild(controlsBar);
  container.appendChild(scrubberCard);
  container.appendChild(integrityCard);
  rRefs.mounted = true;
}

export function renderReplayPage(container, ctx) {
  ensureReplayMounted(container, ctx);

  const state = store.getState();
  const runs = state.runsList || [];
  const events = state.replayEvents || [];
  const maxStep = Math.max(0, events.length - 1);
  const idx = Math.max(0, Math.min(maxStep, state.replayIndex || 0));
  const currentEntry = events[idx] || null;
  const verify = state.verifyResult;

  const runSig = `${state.replayRunId || ''}|${runs.map((r) => `${r.run_id}:${r.status}`).join(',')}|${events.length}`;
  const verifySig = verify ? `${verify.valid}:${verify.broken_at_seq}:${verify.checked_entries}:${verify.simulated}` : 'none';

  if (rRefs.lastRunSignature !== runSig) {
    rRefs.lastRunSignature = runSig;
    clearNode(rRefs.runSelect);
    if (runs.length) {
      for (const r of runs) {
        rRefs.runSelect.appendChild(
          el('option', {
            value: r.run_id,
            selected: r.run_id === state.replayRunId,
            text: `${r.run_id} (${r.status})`,
          })
        );
      }
    } else {
      rRefs.runSelect.appendChild(el('option', { value: '', text: 'No recorded runs yet' }));
    }
    rRefs.slider.max = String(maxStep);
    rRefs.slider.disabled = !events.length;
    rRefs.verifyBtn.disabled = !state.replayRunId;
    rRefs.tamperBtn.disabled = !state.replayRunId || !events.length;
    rRefs.playBtn.disabled = !events.length;
  }

  if (Number(rRefs.slider.value) !== idx) {
    rRefs.slider.value = String(idx);
  }
  const desiredIcon = state.replayPlaying ? 'pause' : 'play';
  if (rRefs.playBtn.dataset.iconState !== desiredIcon) {
    rRefs.playBtn.dataset.iconState = desiredIcon;
    clearNode(rRefs.playBtn);
    rRefs.playBtn.appendChild(icon(desiredIcon, 13));
    rRefs.playBtn.appendChild(el('span', { text: state.replayPlaying ? 'Pause' : 'Replay sequence' }));
  }

  clearNode(rRefs.eventDetailBox);
  if (currentEntry) {
    rRefs.stepHeadline.textContent = `Event ${idx + 1} of ${events.length} · ${humanEventName(currentEntry.event_type)}`;
    rRefs.eventDetailBox.appendChild(
      el('div', { className: 'row-between' }, [
        el('strong', { text: currentEntry.summary || humanEventName(currentEntry.event_type) }),
        el('span', { className: 'mono muted', text: currentEntry.timestamp || `seq #${currentEntry.seq}` }),
      ])
    );
    rRefs.eventDetailBox.appendChild(
      el('div', {
        className: 'muted',
        text: `Affected object: ${currentEntry.artifact_id || 'Inspection session'} · Tool: ${currentEntry.tool_name || 'Core pipeline'} · Latency: ${currentEntry.latency_ms || 0}ms`,
      })
    );
    rRefs.eventDetailBox.appendChild(
      el('div', {
        className: 'mono muted',
        text: `prev_hash: ${currentEntry.prev_hash || 'GENESIS'} -> entry_hash: ${currentEntry.entry_hash || ''}`,
      })
    );
  } else {
    rRefs.stepHeadline.textContent = 'No recorded inspection events yet';
    rRefs.eventDetailBox.appendChild(
      el('div', { className: 'muted', text: 'Run an inspection from Upload & Setup to record a traceable timeline.' })
    );
  }

  const chainRebuildKey = `${runSig}||${verifySig}`;
  if (rRefs.lastVerifySignature !== chainRebuildKey) {
    rRefs.lastVerifySignature = chainRebuildKey;
    const brokenAt = verify && !verify.valid ? verify.broken_at_seq : null;

    clearNode(rRefs.verifyBannerSlot);
    if (verify) {
      rRefs.verifyBannerSlot.appendChild(
        el('div', { className: verify.valid ? 'badge badge-green' : 'badge badge-red' }, [
          el('span', {
            text: verify.valid
              ? `Integrity check passed: ${verify.checked_entries}/${verify.checked_entries} digests match`
              : `Digest mismatch at seq #${verify.broken_at_seq} (${verify.simulated ? 'simulated test' : 'failure'}) · ${verify.cascading_invalid_count} downstream entries affected`,
          }),
        ])
      );
    }

    clearNode(rRefs.chainGrid);
    rRefs.chainBlockNodes = events.map((ev, i) => {
      const isTampered = brokenAt !== null && ev.seq === brokenAt;
      const isCascade = brokenAt !== null && ev.seq > brokenAt;
      let cls = 'chain-block-node';
      if (isTampered) cls += ' is-tampered';
      else if (isCascade) cls += ' is-cascade-broken';
      if (i === idx) cls += ' is-selected';

      const node = el(
        'button',
        {
          type: 'button',
          className: cls,
          events: {
            click: () => {
              store.setState({ replayIndex: i }, 'replay');
              if (ctx.openEventDetails) ctx.openEventDetails(ev);
            },
          },
        },
        [
          el('div', { className: 'row-between' }, [
            el('span', { text: `#${String(ev.seq).padStart(2, '0')}` }),
            el('span', { text: isTampered ? 'Mismatch' : isCascade ? 'Invalidated' : 'Valid' }),
          ]),
          el('div', { className: 'mt-1', text: humanEventName(ev.event_type) }),
          el('div', { className: 'muted mt-1', text: `${(ev.entry_hash || '').slice(0, 10)}…` }),
        ]
      );
      rRefs.chainGrid.appendChild(node);
      return node;
    });
  } else {
    rRefs.chainBlockNodes.forEach((node, i) => node.classList.toggle('is-selected', i === idx));
  }
}

export async function loadReplayRun(runId) {
  if (!runId) return;
  try {
    const [events, verify] = await Promise.all([api.getRunAudit(runId), api.verifyRunAudit(runId, null)]);
    if (events) {
      store.setState(
        {
          replayRunId: runId,
          replayEvents: events,
          replayIndex: Math.max(0, events.length - 1),
          verifyResult: verify || null,
        },
        'replay'
      );
    }
  } catch (err) {
    console.error('[Replay load error]', err);
  }
}

function toggleAutoPlay() {
  const st = store.getState();
  if (st.replayPlaying) {
    stopAutoPlay();
    return;
  }
  const events = st.replayEvents || [];
  if (!events.length) return;
  store.setState(
    { replayIndex: st.replayIndex >= events.length - 1 ? 0 : st.replayIndex, replayPlaying: true },
    'replay'
  );
  playInterval = window.setInterval(() => {
    const cur = store.getState();
    const list = cur.replayEvents || [];
    if (!cur.replayPlaying || cur.replayIndex >= list.length - 1) {
      stopAutoPlay();
      return;
    }
    store.setState({ replayIndex: cur.replayIndex + 1 }, 'replay');
  }, 420);
}

export function stopAutoPlay() {
  if (playInterval) {
    window.clearInterval(playInterval);
    playInterval = null;
  }
  if (store.getState().replayPlaying) {
    store.setState({ replayPlaying: false }, 'replay');
  }
}

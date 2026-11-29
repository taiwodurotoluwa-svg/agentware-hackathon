/**
 * LitSentinel Frontend Entrypoint (`frontend/js/main.js`)
 *
 * Coordinates:
 * - Sticky Command Dock (4 primary tabs, Agent State Pill, `Run Patrol ->` CTA,
 *   1-Click `EMERGENCY KILL` + `Alt+Shift+K` chord + Mode 2 Bit-for-Bit Rollback split caret)
 * - Auto-attach on browser refresh via `GET /api/v1/health` (`active_run_id`) + SSE `after_seq` replay
 * - Live SSE stream (`js/sse.js`) feeding surgical DOM patches in Mission Control and debounced
 *   `vault_updated` refreshes across Quarantine, Vault, Approvals, and Replay views.
 */

import { el, clearNode, icon } from './dom.js';
import { store } from './store.js';
import { api, ApiError } from './api.js';
import { PatrolSSEClient } from './sse.js';
import {
  mountMissionControl,
  patchMissionTelemetry,
  appendStreamEventDOM,
  rebuildStreamDOM,
  closeDrawers,
} from './mission.js';
import { renderQuarantineTab } from './quarantine.js';
import { renderVaultTab } from './vault.js';
import { renderReplayTab, renderTombstoneBanner, loadReplayRun, stopAutoPlay } from './replay.js';
import { initTactileMotion, playSoundTick } from './motion.js';

let sseClient = null;
let toastTimer = null;

const STAGE_ICON_NAMES = {
  IDLE: 'shield',
  POLL: 'activity',
  SANITIZE: 'eye',
  REACT: 'zap',
  RETRACTION: 'shield-alert',
  VERIFY: 'shield-check',
  COMMIT: 'check',
  DIGEST: 'file-text',
  QUARANTINE: 'lock',
  KILLED: 'octagon',
};

export function showToast(message) {
  const container = document.getElementById('toastContainer');
  if (!container) return;
  clearNode(container);

  const card = el('div', { className: 'toast-card' }, [
    el('span', { text: message }),
  ]);
  container.appendChild(card);

  if (toastTimer) window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => {
    clearNode(container);
  }, 4200);
}

/**
 * Switch between the 4 primary tabs (`mission`, `quarantine`, `vault`, `replay`)
 * while strictly toggling `hidden` and `inert` on inactive panels.
 * @param {'mission' | 'quarantine' | 'vault' | 'replay'} tabId
 */
export function switchTab(tabId) {
  if (tabId !== 'replay') {
    stopAutoPlay();
  }
  store.setState({ activeTab: tabId }, 'tab');
  const reducedMotion = Boolean(
    window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches
  );
  window.scrollTo({ top: 0, behavior: reducedMotion ? 'auto' : 'smooth' });

  const tabs = ['mission', 'quarantine', 'vault', 'replay'];
  for (const id of tabs) {
    const btn = document.getElementById(`tabBtn-${id}`);
    const panel = document.getElementById(`panel-${id}`);
    const isActive = id === tabId;

    if (btn) {
      btn.classList.toggle('is-active', isActive);
      btn.setAttribute('aria-selected', isActive ? 'true' : 'false');
    }
    if (panel) {
      panel.hidden = !isActive;
      if (isActive) {
        panel.removeAttribute('inert');
        panel.inert = false;
      } else {
        panel.setAttribute('inert', '');
        panel.inert = true;
      }
    }
  }

  // Immediately render current cached state so switching tabs never flashes empty while fetching
  if (tabId === 'quarantine') {
    const qPanel = document.getElementById('panel-quarantine');
    if (qPanel) renderQuarantineTab(qPanel, showToast, switchTab);
    refreshQuarantineAndApprovals();
  } else if (tabId === 'vault') {
    const vPanel = document.getElementById('panel-vault');
    if (vPanel) renderVaultTab(vPanel, showToast, switchTab);
    refreshVaultAndDigest();
  } else if (tabId === 'replay') {
    const rPanel = document.getElementById('panel-replay');
    if (rPanel) renderReplayTab(rPanel, showToast, switchTab);
    refreshRunsAndReplay();
  }
}

/**
 * Update the top sticky Command Dock badges, Agent State Pill, and Run CTA button.
 */
function patchCommandDock(state) {
  const statePill = document.getElementById('agentStatePill');
  const stageSq = document.getElementById('stateStageSquircle');
  const statusLbl = document.getElementById('stateStatusLabel');
  const stageSub = document.getElementById('stateStageSub');
  const pulseDot = document.getElementById('brandPulseDot');
  const runBtn = document.getElementById('runPatrolBtn');
  const runLbl = document.getElementById('runPatrolLabel');

  const status = state.runStatus || 'IDLE';
  const stage = state.currentStage || 'IDLE';

  if (statePill) statePill.dataset.status = status;
  if (stageSq && stageSq.dataset.iconStage !== stage) {
    stageSq.dataset.iconStage = stage;
    clearNode(stageSq);
    stageSq.appendChild(icon(STAGE_ICON_NAMES[stage] || 'shield', 13));
  }
  if (statusLbl) statusLbl.textContent = status;
  if (stageSub) stageSub.textContent = stage !== 'IDLE' ? stage : 'Ready';

  if (pulseDot) {
    pulseDot.classList.toggle('is-running', status === 'RUNNING');
    pulseDot.classList.toggle('is-killed', status === 'KILLED' || state.health.kill_latched);
  }

  if (runBtn && runLbl) {
    runBtn.disabled = status === 'RUNNING';
    if (status === 'RUNNING') {
      runLbl.textContent = 'Patrolling…';
    } else if (state.health.kill_latched) {
      runLbl.textContent = 'Unlock & Run';
    } else {
      runLbl.textContent = 'Run Patrol';
    }
  }

  // Update tab notification badges
  const counts = state.health.vault_counts || {};
  const qBadge = document.getElementById('badgeQuarantineCount');
  const pendingApprovals = (state.approvalsList || []).filter((a) => a.status === 'PENDING').length;
  const qTotal = (counts.quarantined || 0) + pendingApprovals;
  if (qBadge) {
    qBadge.textContent = String(qTotal);
    qBadge.hidden = qTotal === 0;
  }

  const vBadge = document.getElementById('badgeVaultAlerts');
  const vTotal = (counts.retraction_alerts || 0) + (counts.contradictions || 0) + (counts.deadline_conflicts || 0);
  if (vBadge) {
    vBadge.textContent = String(vTotal);
    vBadge.hidden = vTotal === 0;
  }
}

/**
 * Start a new patrol run (`POST /api/v1/patrol/start`).
 * Automatically clears a latched Kill Switch if the operator clicks Start after a kill.
 */
async function handleStartPatrol() {
  const st = store.getState();
  if (st.runStatus === 'RUNNING') return;

  const prevRunStatus = st.runStatus;
  try {
    if (st.health.kill_latched) {
      await api.resetKillLatch();
      store.setState(
        { health: { ...store.getState().health, kill_latched: false } },
        'telemetry'
      );
    }

    const res = await api.startPatrol({
      mode: st.selectedMode,
      provider: st.selectedProvider,
      fresh: st.freshOnStart,
    });
    if (res && res.run_id) {
      store.resetLiveAuditStream();
      rebuildStreamDOM();
      store.setState(
        {
          tombstone: null,
          runId: res.run_id,
          runStatus: 'RUNNING',
          currentStage: 'POLL',
          stageLabel: 'Initializing overnight patrol',
          replayRunId: res.run_id,
          health: { ...store.getState().health, active_run_id: res.run_id, kill_latched: false },
        },
        ['telemetry', 'tombstone']
      );
      connectRunStream(res.run_id, -1);
      showToast(`Started ${st.selectedMode} patrol (${res.run_id})`);
    }
  } catch (err) {
    if (err instanceof ApiError && err.status === 409) {
      // Another patrol is already RUNNING (e.g. from CLI or another tab) — re-hydrate & auto-attach!
      const h = await api.getHealth().catch(() => null);
      if (h && h.active_run_id) {
        store.setState(
          { health: h, runId: h.active_run_id, runStatus: 'RUNNING' },
          'telemetry'
        );
        connectRunStream(h.active_run_id, -1);
        showToast(`Attached to active patrol (${h.active_run_id})`);
        return;
      }
    } else if (err instanceof ApiError && err.status === 423) {
      store.setState(
        {
          runStatus: 'KILLED',
          health: { ...store.getState().health, kill_latched: true },
        },
        'telemetry'
      );
      showToast('Kill Switch is latched externally — click Unlock & Run to clear');
      return;
    }
    store.setState({ runStatus: prevRunStatus === 'RUNNING' ? 'IDLE' : prevRunStatus }, 'telemetry');
    showToast(`Could not start patrol: ${err.message}`);
  }
}

/**
 * Trigger the Two-Mode Emergency Kill Switch (`POST /api/v1/kill`).
 * Mode 1 (`halt_keep_checkpoints`) fires immediately on 1 click (`<50ms`, zero confirmation modal!).
 * Mode 2 (`halt_and_rollback_run`) restores `vault.db` bit-for-bit via online `sqlite3.Connection.backup()`.
 * @param {'halt_keep_checkpoints' | 'halt_and_rollback_run'} mode
 */
async function handleKillSwitch(mode = 'halt_keep_checkpoints') {
  closeKillMenu();
  playSoundTick('kill');
  const st = store.getState();
  try {
    // Only target st.runId when a patrol is actively RUNNING; otherwise send null to latch idle kill cleanly
    const targetRunId = st.runStatus === 'RUNNING' ? st.runId : null;
    const tomb = await api.triggerKill({
      run_id: targetRunId,
      mode,
      reason: mode === 'halt_and_rollback_run' ? 'operator_kill_and_rollback' : 'operator_emergency_halt',
    });
    if (tomb) {
      store.setState(
        {
          runStatus: 'KILLED',
          currentStage: 'KILLED',
          tombstone: tomb,
          health: { ...st.health, kill_latched: true, active_run_id: null },
        },
        ['telemetry', 'tombstone']
      );
      showToast(
        `■ KILLED in ${tomb.kill_latency_ms}ms (${
          tomb.bit_for_bit_restored ? 'Vault Bit-for-Bit Restored' : 'Checkpoints Preserved'
        })`
      );
      await refreshAllVaultState();
    }
  } catch (err) {
    showToast(`Kill Switch response: ${err.message}`);
  }
}

/**
 * One-click idempotent Reset & Resume (`POST /api/v1/kill/reset` -> `POST /api/v1/runs/{id}/resume`).
 * @param {string} runId
 */
async function handleResetAndResume(runId) {
  try {
    await api.resetKillLatch();
    const st = store.getState();
    const lastSeq =
      st.runId === runId ? st.auditEvents.reduce((acc, e) => Math.max(acc, e.seq), -1) : -1;
    const res = await api.resumeRun(runId);
    if (res) {
      store.setState(
        {
          runId: res.run_id,
          runStatus: 'RUNNING',
          currentStage: 'POLL',
          stageLabel: 'Resuming pending patrol queue',
          tombstone: null,
          health: { ...store.getState().health, kill_latched: false, active_run_id: res.run_id },
        },
        ['telemetry', 'tombstone']
      );
      connectRunStream(res.run_id, lastSeq);
      showToast(`Resumed ${res.run_id} (${res.remaining_items} pending items)`);
    }
  } catch (err) {
    if (err instanceof ApiError && err.status === 409) {
      await refreshAllVaultState();
    }
    showToast(`Resume failed: ${err.message}`);
  }
}

async function handleResetSandbox() {
  stopAutoPlay();
  try {
    const res = await api.resetSandbox();
    if (res) {
      store.resetLiveAuditStream();
      store.openAccordions.clear();
      store.flippedCards.clear();
      rebuildStreamDOM();
      store.setState(
        {
          runId: null,
          runStatus: 'IDLE',
          currentStage: 'IDLE',
          stageLabel: 'Sandbox storage reset cleanly',
          tombstone: null,
          quarantineList: [],
          selectedQuarantineId: null,
          quarantineDetail: null,
          approvalsList: [],
          vaultOverview: {
            papers: [],
            retraction_alerts: [],
            blast_radius: [],
            contradictions: [],
            deadlines: [],
            bibtex: '',
            counts: res.vault_counts || {},
          },
          latestDigest: null,
          runsList: [],
          replayRunId: null,
          replayEvents: [],
          replayIndex: 0,
          verifyResult: null,
          health: {
            ...store.getState().health,
            active_run_id: null,
            kill_latched: false,
            vault_counts: res.vault_counts || {},
          },
        },
        ['telemetry', 'tombstone', 'quarantine', 'vault', 'replay']
      );
      await refreshAllVaultState();
      showToast('Sandbox storage, SQLite DBs & derived files reset');
    }
  } catch (err) {
    showToast(`Reset Sandbox blocked: ${err.message}`);
  }
}

/**
 * Connect `PatrolSSEClient` to `/api/v1/runs/{runId}/stream?after_seq={afterSeq}`.
 * @param {string} runId
 * @param {number} [afterSeq]
 */
function connectRunStream(runId, afterSeq = -1) {
  if (!sseClient) {
    sseClient = new PatrolSSEClient({
      onSnapshot: (snap) => {
        store.setState(
          {
            runId: snap.run_id || runId,
            runStatus: snap.run_status || 'RUNNING',
            currentStage: snap.current_stage || 'POLL',
            providerUsed: snap.provider_used || store.getState().providerUsed,
            budget: { ...store.getState().budget, ...(snap.budget || {}) },
            health: {
              ...store.getState().health,
              vault_counts: snap.counts || store.getState().health.vault_counts,
            },
          },
          'telemetry'
        );
      },
      onStage: (st) => {
        store.setState(
          {
            currentStage: st.stage || store.getState().currentStage,
            stageLabel: st.label || st.stage || '',
          },
          'telemetry'
        );
      },
      onAudit: (entry) => {
        const added = store.appendAuditEvent(entry);
        if (added) {
          appendStreamEventDOM(entry);
          if (String(entry.event_type).includes('QUARANTINE')) {
            playSoundTick('quarantine');
          } else {
            playSoundTick('tick');
          }
        }
        if (entry.budget_snapshot) {
          store.setState(
            {
              currentStage: entry.stage || store.getState().currentStage,
              budget: { ...store.getState().budget, ...entry.budget_snapshot },
            },
            'telemetry'
          );
        }
      },
      onBudget: (b) => {
        store.setState({ budget: { ...store.getState().budget, ...b } }, 'telemetry');
      },
      onVaultUpdated: async (_sections) => {
        await refreshAllVaultState();
      },
      onTerminal: async (term) => {
        const finalStatus = term.status || 'COMPLETED';
        const prevStage = store.getState().currentStage;
        const finalStage =
          finalStatus === 'KILLED'
            ? 'KILLED'
            : finalStatus === 'COMPLETED'
            ? 'DIGEST'
            : prevStage || 'REACT';
        const patch = {
          runStatus: finalStatus,
          currentStage: finalStage,
          stageLabel: `Patrol ${finalStatus}`,
          health: { ...store.getState().health, active_run_id: null },
        };
        if (term.tombstone) {
          patch.tombstone = term.tombstone;
        }
        store.setState(patch, ['telemetry', 'tombstone']);
        await refreshAllVaultState();
      },
      onFallbackPoll: async (rId, lastSeq) => {
        try {
          const [health, events] = await Promise.all([
            api.getHealth(),
            api.getRunAudit(rId, 'fallback_audit'),
          ]);
          if (Array.isArray(events)) {
            let maxSeq = lastSeq;
            for (const ev of events) {
              if (ev.seq > lastSeq) {
                if (store.appendAuditEvent(ev)) {
                  appendStreamEventDOM(ev);
                }
              }
              if (typeof ev.seq === 'number' && ev.seq > maxSeq) {
                maxSeq = ev.seq;
              }
            }
            if (sseClient && maxSeq > sseClient.lastSeq) {
              sseClient.lastSeq = maxSeq;
            }
          }
          if (health && health.active_run_id !== rId) {
            sseClient.close();
            // Resolve terminal status cleanly so UI never freezes in RUNNING (MAJOR-1)
            const runsRes = await api.listRuns(10, 0).catch(() => null);
            const matched =
              runsRes && Array.isArray(runsRes.runs)
                ? runsRes.runs.find((r) => r.run_id === rId)
                : null;
            const finalStatus =
              (matched && matched.status) || (health.kill_latched ? 'KILLED' : 'COMPLETED');
            const finalStage =
              finalStatus === 'KILLED'
                ? 'KILLED'
                : finalStatus === 'COMPLETED'
                ? 'DIGEST'
                : store.getState().currentStage;
            store.setState(
              {
                runStatus: finalStatus,
                currentStage: finalStage,
                stageLabel: `Patrol ${finalStatus}`,
                health,
              },
              'telemetry'
            );
            await refreshAllVaultState();
          }
        } catch (_err) {
          // Ignore transient poll errors
        }
      },
    });
  }

  sseClient.connect(runId, afterSeq);
}

async function refreshQuarantineAndApprovals() {
  try {
    const [qList, aList] = await Promise.all([api.listQuarantine(), api.listApprovals()]);
    // Bail out on aborted/superseded fetches so they NEVER wipe Tab 2 (BLOCKER-2)
    if (qList === null && aList === null) return;

    const st = store.getState();
    const nextQList = Array.isArray(qList) ? qList : st.quarantineList;
    const nextAList = Array.isArray(aList) ? aList : st.approvalsList;

    let selId = st.selectedQuarantineId;
    let detail = st.quarantineDetail;

    if (nextQList.length > 0) {
      if (!selId || !nextQList.some((item) => item.artifact_id === selId)) {
        selId = nextQList[0].artifact_id;
      }
      const fetchedDetail = await api.getQuarantineDetail(selId);
      if (fetchedDetail !== null) {
        detail = fetchedDetail;
      }
    } else if (Array.isArray(qList)) {
      selId = null;
      detail = null;
    }

    store.setState(
      {
        quarantineList: nextQList,
        selectedQuarantineId: selId,
        quarantineDetail: detail,
        approvalsList: nextAList,
      },
      'quarantine'
    );
  } catch (err) {
    console.error('[Refresh Quarantine/Approvals Error]', err);
  }
}

async function refreshVaultAndDigest() {
  try {
    const [ov, dig] = await Promise.all([api.getVaultOverview(), api.getLatestDigest()]);
    if (ov === null && dig === null) return;
    if (ov) {
      store.setState(
        {
          vaultOverview: ov,
          latestDigest: dig !== null ? dig : store.getState().latestDigest,
          health: {
            ...store.getState().health,
            vault_counts: ov.counts || store.getState().health.vault_counts,
          },
        },
        ['vault', 'telemetry']
      );
    }
  } catch (err) {
    console.error('[Refresh Vault Error]', err);
  }
}

async function refreshRunsAndReplay() {
  try {
    const res = await api.listRuns(50, 0);
    if (!res || !Array.isArray(res.runs)) return;
    const runs = res.runs;
    const st = store.getState();
    const existingStillValid = st.replayRunId && runs.some((r) => r.run_id === st.replayRunId);
    const currentReplayId = existingStillValid ? st.replayRunId : (runs[0] && runs[0].run_id) || null;

    if (!currentReplayId) {
      store.setState(
        { runsList: runs, replayRunId: null, replayEvents: [], replayIndex: 0, verifyResult: null },
        'replay'
      );
      return;
    }

    store.setState({ runsList: runs, replayRunId: currentReplayId }, 'replay');
    await loadReplayRun(currentReplayId);
  } catch (err) {
    console.error('[Refresh Runs Error]', err);
  }
}

async function refreshAllVaultState() {
  try {
    const health = await api.getHealth();
    if (health) {
      store.setState(
        {
          health,
          providerUsed: store.getState().runStatus === 'RUNNING' ? store.getState().providerUsed : health.active_provider,
        },
        'telemetry'
      );
    }
  } catch (_err) {
    // Ignore
  }
  await Promise.all([refreshQuarantineAndApprovals(), refreshVaultAndDigest(), refreshRunsAndReplay()]);
}

function closeKillMenu() {
  const menu = document.getElementById('killModeMenu');
  const caret = document.getElementById('killCaretBtn');
  if (menu) {
    menu.hidden = true;
    menu.setAttribute('inert', '');
    menu.inert = true;
  }
  if (caret) {
    caret.setAttribute('aria-expanded', 'false');
  }
}

function wireGlobalControls() {
  // Primary 4 Tabs
  for (const tabId of ['mission', 'quarantine', 'vault', 'replay']) {
    const btn = document.getElementById(`tabBtn-${tabId}`);
    if (btn) {
      btn.addEventListener('click', () => switchTab(tabId));
    }
  }

  // Start Night Patrol CTA
  const runBtn = document.getElementById('runPatrolBtn');
  if (runBtn) {
    runBtn.addEventListener('click', () => handleStartPatrol());
  }

  // Theme Toggle: Daylight Lab <-> Midnight Observatory (REQ-01 Unrestricted Creative Authority!)
  const themeBtn = document.getElementById('themeToggleBtn');
  const applyTheme = (theme) => {
    const isDark = theme === 'dark';
    document.documentElement.dataset.theme = isDark ? 'dark' : 'light';
    if (themeBtn) {
      themeBtn.setAttribute('aria-pressed', isDark ? 'true' : 'false');
      clearNode(themeBtn);
      themeBtn.appendChild(icon(isDark ? 'sun' : 'moon', 14));
    }
    try {
      window.localStorage.setItem('litsentinel_theme', isDark ? 'dark' : 'light');
    } catch (_err) {
      // Ignore storage errors
    }
  };
  let savedTheme = 'light';
  try {
    savedTheme = window.localStorage.getItem('litsentinel_theme') || 'light';
  } catch (_err) {
    savedTheme = 'light';
  }
  applyTheme(savedTheme);
  if (themeBtn) {
    themeBtn.addEventListener('click', () => {
      const nextTheme = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
      applyTheme(nextTheme);
      playSoundTick('tick');
      showToast(
        nextTheme === 'dark'
          ? 'Switched to Darkroom theme'
          : 'Switched to Daylight theme'
      );
    });
  }

  // Sound Equalizer Toggle (P6 opt-in procedural Web Audio feedback)
  const soundBtn = document.getElementById('soundToggleBtn');
  if (soundBtn) {
    soundBtn.addEventListener('click', () => {
      const next = !store.getState().soundEnabled;
      store.setState({ soundEnabled: next }, 'sound');
      soundBtn.setAttribute('aria-pressed', next ? 'true' : 'false');
      if (next) playSoundTick('approve');
      showToast(next ? 'Procedural Web Audio micro-feedback ON' : 'Audio feedback OFF');
    });
  }

  // True 1-Click Emergency Kill Switch + Split Rollback Caret
  const killPrimaryBtn = document.getElementById('emergencyKillBtn');
  if (killPrimaryBtn) {
    killPrimaryBtn.addEventListener('click', () => handleKillSwitch('halt_keep_checkpoints'));
  }

  const killCaretBtn = document.getElementById('killCaretBtn');
  const killMenu = document.getElementById('killModeMenu');
  if (killCaretBtn && killMenu) {
    killCaretBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      const willOpen = killMenu.hidden;
      killMenu.hidden = !willOpen;
      if (willOpen) {
        killMenu.removeAttribute('inert');
        killMenu.inert = false;
      } else {
        killMenu.setAttribute('inert', '');
        killMenu.inert = true;
      }
      killCaretBtn.setAttribute('aria-expanded', willOpen ? 'true' : 'false');
    });
  }

  const mode1Btn = document.getElementById('killModeCheckpointBtn');
  if (mode1Btn) {
    mode1Btn.addEventListener('click', () => handleKillSwitch('halt_keep_checkpoints'));
  }

  const mode2Btn = document.getElementById('killModeRollbackBtn');
  if (mode2Btn) {
    mode2Btn.addEventListener('click', () => handleKillSwitch('halt_and_rollback_run'));
  }

  // Close dropdowns / drawers on outside click or Escape
  document.addEventListener('click', (e) => {
    if (killMenu && !killMenu.hidden && !e.target.closest('.kill-dropdown-wrap')) {
      closeKillMenu();
    }
  });

  const backdrop = document.getElementById('drawerBackdrop');
  if (backdrop) {
    backdrop.addEventListener('click', () => closeDrawers());
  }

  // Global keyboard shortcuts: `Alt+Shift+K` (uses e.code for macOS Option+Shift compatibility!) & `Escape`
  document.addEventListener('keydown', (e) => {
    if (e.altKey && e.shiftKey && (e.code === 'KeyK' || e.key === 'K' || e.key === 'k')) {
      e.preventDefault();
      handleKillSwitch('halt_keep_checkpoints');
    } else if (e.key === 'Escape') {
      closeKillMenu();
      closeDrawers();
    }
  });
}

async function bootstrap() {
  const missionPanel = document.getElementById('panel-mission');
  const quarantinePanel = document.getElementById('panel-quarantine');
  const vaultPanel = document.getElementById('panel-vault');
  const replayPanel = document.getElementById('panel-replay');

  mountMissionControl(missionPanel, {
    onStartPatrol: handleStartPatrol,
    onResetSandbox: handleResetSandbox,
    onNavigateTab: switchTab,
    showToast,
  });

  wireGlobalControls();
  initTactileMotion();

  // Reactive store subscriptions
  store.subscribe(['telemetry', 'config', 'quarantine', 'vault'], (state) => {
    patchCommandDock(state);
    patchMissionTelemetry(state);
  });

  store.subscribe(['tombstone'], () => {
    renderTombstoneBanner({ onResetAndResume: handleResetAndResume });
  });

  store.subscribe(['quarantine'], (state) => {
    if (state.activeTab === 'quarantine' && quarantinePanel) {
      renderQuarantineTab(quarantinePanel, showToast, switchTab);
    }
  });

  store.subscribe(['vault'], (state) => {
    if (state.activeTab === 'vault' && vaultPanel) {
      renderVaultTab(vaultPanel, showToast, switchTab);
    }
  });

  store.subscribe(['replay'], (state) => {
    if (state.activeTab === 'replay' && replayPanel) {
      renderReplayTab(replayPanel, showToast, switchTab);
    }
  });

  // Initial health & state hydration (auto-attach if a patrol run is active or load latest completed run)
  try {
    const health = await api.getHealth();
    if (health) {
      store.setState(
        {
          health,
          providerUsed: health.active_provider || 'deterministic-offline',
        },
        'telemetry'
      );

      if (health.active_run_id) {
        store.setState({ runId: health.active_run_id, runStatus: 'RUNNING' }, 'telemetry');
        connectRunStream(health.active_run_id, -1);
        await Promise.all([refreshQuarantineAndApprovals(), refreshVaultAndDigest(), refreshRunsAndReplay()]);
      } else {
        // Hydrate stream & Replay in a single pass without duplicate listRuns/getRunAudit fetches (MINOR-8)
        const [runsRes] = await Promise.all([
          api.listRuns(50, 0),
          refreshQuarantineAndApprovals(),
          refreshVaultAndDigest(),
        ]);
        if (runsRes && Array.isArray(runsRes.runs) && runsRes.runs.length > 0) {
          const latestRun = runsRes.runs[0];
          const [entries, verify] = await Promise.all([
            api.getRunAudit(latestRun.run_id),
            api.verifyRunAudit(latestRun.run_id, null),
          ]);
          if (Array.isArray(entries)) {
            for (const ev of entries) {
              store.appendAuditEvent(ev);
            }
            rebuildStreamDOM();
          }
          const lastEvStage =
            Array.isArray(entries) && entries.length > 0 ? entries[entries.length - 1].stage : 'IDLE';
          const initialStage =
            latestRun.status === 'KILLED'
              ? 'KILLED'
              : latestRun.status === 'COMPLETED'
              ? 'DIGEST'
              : lastEvStage;
          store.setState(
            {
              runId: latestRun.run_id,
              runStatus: latestRun.status,
              currentStage: initialStage,
              providerUsed: latestRun.provider_used || health.active_provider,
              budget: { ...store.getState().budget, ...(latestRun.budget_snapshot || {}) },
              runsList: runsRes.runs,
              replayRunId: latestRun.run_id,
              replayEvents: Array.isArray(entries) ? entries : [],
              replayIndex: Array.isArray(entries) ? Math.max(0, entries.length - 1) : 0,
              verifyResult: verify || null,
            },
            ['telemetry', 'replay']
          );
        }
      }
    }
  } catch (err) {
    console.error('[Bootstrap Error]', err);
  }
}

document.addEventListener('DOMContentLoaded', bootstrap);

/**
 * LitSentinel Central Reactive Store (`frontend/js/store.js`)
 *
 * Uses `requestAnimationFrame` batching for rapid SSE ticks and keeps a persistent
 * `openAccordions` and `flippedCards` Set so surgical DOM updates never close open panels
 * or disrupt 60fps CSS transitions.
 */

const initialState = {
  activeTab: 'mission', // 'mission' | 'quarantine' | 'vault' | 'replay'
  vaultSubTab: 'integrity', // 'integrity' | 'bibtex' | 'deadlines' | 'digest'
  scannerMode: 'peeler', // 'peeler' | 'beam'

  // Server health & runtime config
  health: {
    status: 'ok',
    schema_version: '1.0',
    active_run_id: null,
    kill_latched: false,
    provider_chain: ['deterministic-offline'],
    active_provider: 'deterministic-offline',
    vault_counts: {
      artifacts: 0,
      papers: 0,
      quarantined: 0,
      retraction_alerts: 0,
      contradictions: 0,
      deadlines: 0,
      deadline_conflicts: 0,
    },
  },

  // Active patrol run telemetry
  selectedMode: 'sandbox', // 'sandbox' | 'trap_pack' | 'live'
  selectedProvider: 'auto', // 'auto' | 'gemini' | 'groq' | 'ollama' | 'deterministic-offline'
  freshOnStart: false,

  runId: null,
  runStatus: 'IDLE', // 'IDLE' | 'RUNNING' | 'COMPLETED' | 'HALTED_BUDGET' | 'KILLED' | 'FAILED'
  currentStage: 'IDLE', // 'POLL' | 'SANITIZE' | 'REACT' | 'RETRACTION' | 'VERIFY' | 'COMMIT' | 'DIGEST' | 'QUARANTINE' | 'KILLED'
  stageLabel: 'Ready for overnight patrol',
  providerUsed: 'deterministic-offline',

  budget: {
    steps_used: 0,
    steps_max: 200,
    llm_calls_max: 60,
    tokens_used: 0,
    tokens_max: 150000,
    cost_usd: 0.0,
    cost_max: 0.25,
    elapsed_sec: 0.0,
    elapsed_max: 300,
    items_done: 0,
    items_total: 0,
    items_quarantined: 0,
  },

  // Live audit feed (capped at 200 entries in DOM, deduplicated by seq)
  auditEvents: [],
  auditSeqSet: new Set(),
  streamFilter: 'all', // 'all' | 'tools' | 'security' | 'integrity' | 'vault'
  selectedForensicEvent: null, // opens slide-over Event Forensics Drawer

  // Policy & Watchlist Inspector Drawer
  policyOpen: false,
  policyData: null,

  // Tombstone receipt banner (populated when Kill Switch fires)
  tombstone: null,

  // Tab 2: Quarantine & Approvals
  quarantineList: [],
  selectedQuarantineId: null,
  quarantineDetail: null,
  approvalsList: [],

  // Tab 3: Living Vault Workbench
  vaultOverview: {
    papers: [],
    retraction_alerts: [],
    blast_radius: [],
    contradictions: [],
    deadlines: [],
    bibtex: '',
    counts: {},
  },
  latestDigest: null,

  // Tab 4: Audit Replay Scrubber
  runsList: [],
  replayRunId: null,
  replayEvents: [],
  replayIndex: 0,
  replayPlaying: false,
  verifyResult: null,

  // UI feedback toast / banner
  toast: null,

  // Sound feedback toggle (P6 procedural Web Audio API, default false)
  soundEnabled: false,
};

class Store {
  constructor() {
    this.state = { ...initialState };
    this.listeners = new Map(); // topic -> Set<fn>
    this.pendingTopics = new Set();
    this.rafScheduled = false;

    // Persistent UI interaction sets (survive incremental re-renders!)
    this.openAccordions = new Set();
    this.flippedCards = new Set();
  }

  getState() {
    return this.state;
  }

  /**
   * Subscribe to state changes on one or more topics (or '*' for any change).
   * @param {string | string[]} topics
   * @param {(state: typeof initialState, changedTopics: Set<string>) => void} fn
   * @returns {() => void} unsubscribe function
   */
  subscribe(topics, fn) {
    const list = Array.isArray(topics) ? topics : [topics];
    for (const t of list) {
      if (!this.listeners.has(t)) {
        this.listeners.set(t, new Set());
      }
      this.listeners.get(t).add(fn);
    }
    return () => {
      for (const t of list) {
        this.listeners.get(t)?.delete(fn);
      }
    };
  }

  /**
   * Patch state and schedule a single batched `requestAnimationFrame` notification.
   * @param {Partial<typeof initialState>} partial
   * @param {string | string[]} [topics]
   */
  setState(partial, topics = ['*']) {
    Object.assign(this.state, partial);
    const topicList = Array.isArray(topics) ? topics : [topics];
    for (const t of topicList) {
      this.pendingTopics.add(t);
    }
    this.pendingTopics.add('*');
    this._scheduleFlush();
  }

  /**
   * Append a single audit event if its `seq` has not been seen yet.
   * Returns true if appended (so the Live Stream can do an O(1) incremental DOM insert).
   * @param {Record<string, any>} entry
   * @returns {boolean}
   */
  appendAuditEvent(entry) {
    if (!entry || typeof entry.seq !== 'number') return false;
    if (this.state.auditSeqSet.has(entry.seq)) return false;
    this.state.auditSeqSet.add(entry.seq);
    this.state.auditEvents.push(entry);
    // Keep memory bounded while preserving chronological order
    if (this.state.auditEvents.length > 500) {
      this.state.auditEvents.shift();
    }
    return true;
  }

  /**
   * Reset live audit stream for a fresh patrol run.
   */
  resetLiveAuditStream() {
    this.state.auditEvents = [];
    this.state.auditSeqSet = new Set();
  }

  toggleAccordion(id) {
    if (this.openAccordions.has(id)) {
      this.openAccordions.delete(id);
      return false;
    }
    this.openAccordions.add(id);
    return true;
  }

  toggleFlipCard(id) {
    if (this.flippedCards.has(id)) {
      this.flippedCards.delete(id);
      return false;
    }
    this.flippedCards.add(id);
    return true;
  }

  _scheduleFlush() {
    if (this.rafScheduled) return;
    this.rafScheduled = true;
    window.requestAnimationFrame(() => {
      this.rafScheduled = false;
      const changed = new Set(this.pendingTopics);
      this.pendingTopics.clear();

      const notified = new Set();
      for (const topic of changed) {
        const subs = this.listeners.get(topic);
        if (!subs) continue;
        for (const fn of subs) {
          if (!notified.has(fn)) {
            notified.add(fn);
            try {
              fn(this.state, changed);
            } catch (err) {
              console.error('[LitSentinel Store Subscriber Error]', err);
            }
          }
        }
      }
    });
  }
}

export const store = new Store();

/**
 * LitSentinel Central Reactive Store (`frontend/js/store.js`)
 *
 * Coordinates all 10 investigation pages cleanly using `requestAnimationFrame` batching
 * so live SSE patrol events never disrupt active reading position, inputs, or accordions.
 */

const initialState = {
  // Active top-level page across the 10-page Research Investigation Shell
  activePage: 'mission', // 'mission' | 'library' | 'upload' | 'investigations' | 'quarantine' | 'atlas' | 'chain' | 'replay' | 'reports' | 'settings'
  sidebarOpen: false,

  // Global search & UI preferences
  globalSearchQuery: '',
  notificationsOpen: false,
  libraryFilter: 'all', // 'all' | 'under_inspection' | 'completed' | 'needs_review'
  librarySort: 'recent_inspected', // 'recent_uploaded' | 'recent_inspected' | 'title' | 'status'
  librarySearch: '',

  // Page 03: Upload & Inspection Setup
  stagedFileMeta: null, // { name, size, ext, modality, status, valid, error, queuedFilename }

  // Page 04: Manuscript Investigation workspace
  selectedPaperCitekey: null,
  selectedFindingKey: null,
  investigationTab: 'findings', // 'findings' | 'evidence' | 'relationships' | 'history'
  investigationNavOpen: true,
  viewerZoomPct: 100, // 85..130 or 'fit'

  // Page 05: Quarantine & Approvals
  quarantineFilter: 'all', // 'all' | 'unreviewed' | 'approved' | 'rejected' | 'quarantined'
  scannerMode: 'peeler', // 'peeler' | 'beam'
  quarantineList: [],
  selectedQuarantineId: null,
  quarantineDetail: null,
  approvalsList: [],

  // Page 06 & 07: Evidence Atlas & Integrity Chain
  selectedAtlasSourceId: null,
  atlasSearch: '',
  selectedChainFindingKey: null,

  // Page 09 & 10: Reports & Settings
  reportFormat: 'markdown', // 'markdown' | 'bibtex' | 'ics'
  showTechnicalHashes: true,
  compactDensity: false,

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

  // Active inspection run telemetry
  selectedMode: 'sandbox', // 'sandbox' | 'trap_pack' | 'live'
  selectedProvider: 'auto', // 'auto' | 'gemini' | 'groq' | 'ollama' | 'deterministic-offline'
  freshOnStart: false,

  runId: null,
  runStatus: 'IDLE', // 'IDLE' | 'RUNNING' | 'COMPLETED' | 'HALTED_BUDGET' | 'KILLED' | 'FAILED'
  currentStage: 'IDLE',
  stageLabel: 'Ready for inspection',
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

  // Live audit feed (deduplicated by seq, bounded)
  auditEvents: [],
  auditSeqSet: new Set(),
  selectedForensicEvent: null,

  // Policy & Watchlist Inspector
  policyData: null,

  // Tombstone receipt banner (when kill switch fires)
  tombstone: null,

  // Vault overview & Digest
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

  // Audit Replay
  runsList: [],
  replayRunId: null,
  replayEvents: [],
  replayIndex: 0,
  replayPlaying: false,
  verifyResult: null,

  // Web Audio micro-feedback (OFF by default)
  soundEnabled: false,
};

class Store {
  constructor() {
    this.state = { ...initialState };
    this.listeners = new Map();
    this.pendingTopics = new Set();
    this.rafScheduled = false;

    this.openAccordions = new Set();
    this.flippedCards = new Set();
    this.expandedContexts = new Set();
  }

  getState() {
    return this.state;
  }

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

  setState(partial, topics = ['*']) {
    Object.assign(this.state, partial);
    const topicList = Array.isArray(topics) ? topics : [topics];
    for (const t of topicList) {
      this.pendingTopics.add(t);
    }
    this.pendingTopics.add('*');
    this._scheduleFlush();
  }

  appendAuditEvent(entry) {
    if (!entry || typeof entry.seq !== 'number') return false;
    if (this.state.auditSeqSet.has(entry.seq)) return false;
    this.state.auditSeqSet.add(entry.seq);
    this.state.auditEvents.push(entry);
    if (this.state.auditEvents.length > 500) {
      this.state.auditEvents.shift();
    }
    return true;
  }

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

  toggleContextExpanded(id) {
    if (this.expandedContexts.has(id)) {
      this.expandedContexts.delete(id);
      return false;
    }
    this.expandedContexts.add(id);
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

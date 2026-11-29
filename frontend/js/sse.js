/**
 * LitSentinel Resilient SSE Client (`frontend/js/sse.js`)
 *
 * Connects to relative `/api/v1/runs/{run_id}/stream?after_seq=N`, handles all 6 canonical
 * event types (`snapshot`, `stage`, `audit`, `budget`, `vault_updated`, `terminal`),
 * immediately closes `EventSource` on `terminal` (preventing reconnect loops),
 * and falls back gracefully to REST polling if SSE drops.
 */

export class PatrolSSEClient {
  /**
   * @param {object} callbacks
   * @param {(data: any) => void} callbacks.onSnapshot
   * @param {(data: any) => void} callbacks.onStage
   * @param {(data: any) => void} callbacks.onAudit
   * @param {(data: any) => void} callbacks.onBudget
   * @param {(sections: string[]) => void} callbacks.onVaultUpdated
   * @param {(data: any) => void} callbacks.onTerminal
   * @param {(runId: string, lastSeq: number) => Promise<void>} [callbacks.onFallbackPoll]
   */
  constructor(callbacks) {
    this.cb = callbacks;
    this.es = null;
    this.runId = null;
    this.lastSeq = -1;
    this.terminalReceived = false;
    this.pollTimer = null;
    this.vaultDebounceTimer = null;
    this.pendingSections = new Set();
  }

  /**
   * Connect to `/api/v1/runs/{runId}/stream?after_seq={afterSeq}`.
   * @param {string} runId
   * @param {number} [afterSeq]
   */
  connect(runId, afterSeq = -1) {
    this.close();
    this.runId = runId;
    this.lastSeq = afterSeq;
    this.terminalReceived = false;

    const url = `/api/v1/runs/${encodeURIComponent(runId)}/stream?after_seq=${encodeURIComponent(
      String(this.lastSeq)
    )}`;
    const es = new EventSource(url);
    this.es = es;

    const parseEvent = (ev) => {
      if (ev.lastEventId !== undefined && ev.lastEventId !== '') {
        const parsedId = Number.parseInt(ev.lastEventId, 10);
        if (!Number.isNaN(parsedId) && parsedId > this.lastSeq) {
          this.lastSeq = parsedId;
        }
      }
      try {
        return JSON.parse(ev.data);
      } catch (_err) {
        return null;
      }
    };

    es.addEventListener('snapshot', (ev) => {
      const data = parseEvent(ev);
      if (data && this.cb.onSnapshot) this.cb.onSnapshot(data);
    });

    es.addEventListener('stage', (ev) => {
      const data = parseEvent(ev);
      if (data) {
        if (typeof data.seq === 'number' && data.seq > this.lastSeq) {
          this.lastSeq = data.seq;
        }
        if (this.cb.onStage) this.cb.onStage(data);
      }
    });

    es.addEventListener('audit', (ev) => {
      const data = parseEvent(ev);
      if (data) {
        if (typeof data.seq === 'number' && data.seq > this.lastSeq) {
          this.lastSeq = data.seq;
        }
        if (this.cb.onAudit) this.cb.onAudit(data);
      }
    });

    es.addEventListener('budget', (ev) => {
      const data = parseEvent(ev);
      if (data && this.cb.onBudget) this.cb.onBudget(data);
    });

    es.addEventListener('vault_updated', (ev) => {
      const data = parseEvent(ev);
      const sections = (data && Array.isArray(data.sections)) ? data.sections : ['papers'];
      this._scheduleVaultRefresh(sections);
    });

    es.addEventListener('terminal', (ev) => {
      const data = parseEvent(ev);
      this.terminalReceived = true;
      this.close();
      if (data && this.cb.onTerminal) this.cb.onTerminal(data);
    });

    es.onerror = () => {
      if (this.terminalReceived) {
        this.close();
        return;
      }
      // If connection closed permanently or failed, start gentle fallback poll
      if (es.readyState === EventSource.CLOSED) {
        this._startFallbackPolling();
      }
    };
  }

  _scheduleVaultRefresh(sections) {
    for (const s of sections) {
      this.pendingSections.add(s);
    }
    if (this.vaultDebounceTimer) return;
    this.vaultDebounceTimer = window.setTimeout(() => {
      this.vaultDebounceTimer = null;
      const batch = Array.from(this.pendingSections);
      this.pendingSections.clear();
      if (this.cb.onVaultUpdated) {
        this.cb.onVaultUpdated(batch);
      }
    }, 160);
  }

  _startFallbackPolling() {
    if (this.pollTimer || this.terminalReceived || !this.runId) return;
    this.pollTimer = window.setInterval(async () => {
      if (this.terminalReceived || !this.runId) {
        this._stopFallbackPolling();
        return;
      }
      if (this.cb.onFallbackPoll) {
        await this.cb.onFallbackPoll(this.runId, this.lastSeq);
      }
    }, 1500);
  }

  _stopFallbackPolling() {
    if (this.pollTimer) {
      window.clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
  }

  close() {
    this._stopFallbackPolling();
    if (this.vaultDebounceTimer) {
      window.clearTimeout(this.vaultDebounceTimer);
      this.vaultDebounceTimer = null;
    }
    if (this.es) {
      this.es.close();
      this.es = null;
    }
  }
}

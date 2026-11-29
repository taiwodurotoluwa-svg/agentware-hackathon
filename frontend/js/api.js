/**
 * LitSentinel Typed REST Client (`frontend/js/api.js`)
 *
 * Security & Concurrency Invariants (SPEC.md §6.2, docs/peace.md):
 * 1. Always uses relative `/api/v1/...` paths so both `127.0.0.1:8000` and `localhost:8000`
 *    satisfy strict CSP `default-src 'self'`.
 * 2. Attaches `X-LitSentinel-Client: ui` on every request, and `Content-Type: application/json`
 *    on JSON POST requests (sending `{}` on bodyless POSTs `/kill/reset`, `/resume`, `/sandbox/reset`).
 * 3. Uses per-section `AbortController` + monotonic generation counters so stale out-of-order
 *    async responses during rapid `vault_updated` SSE bursts are cleanly discarded.
 */

const sectionControllers = new Map();
const sectionGenerations = new Map();

/**
 * Create or replace an AbortSignal + generation token for a logical fetch section.
 * @param {string} sectionKey
 * @returns {{ signal: AbortSignal, isLatest: () => boolean }}
 */
function acquireSectionTicket(sectionKey) {
  if (!sectionKey) {
    return { signal: undefined, isLatest: () => true };
  }
  const prev = sectionControllers.get(sectionKey);
  if (prev) {
    prev.abort();
  }
  const controller = new AbortController();
  sectionControllers.set(sectionKey, controller);
  const nextGen = (sectionGenerations.get(sectionKey) || 0) + 1;
  sectionGenerations.set(sectionKey, nextGen);

  return {
    signal: controller.signal,
    isLatest: () => sectionGenerations.get(sectionKey) === nextGen,
  };
}

export class ApiError extends Error {
  /**
   * @param {number} status
   * @param {string} message
   */
  constructor(status, message) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

/**
 * Perform a relative `/api/v1/...` fetch with strict anti-CSRF headers and stale-fetch cancellation.
 * @param {string} path - Relative path starting with `/api/v1/`
 * @param {object} [options]
 * @param {'GET'|'POST'} [options.method]
 * @param {any} [options.body]
 * @param {FormData} [options.formData]
 * @param {string} [options.sectionKey]
 * @returns {Promise<any>}
 */
async function request(path, { method = 'GET', body = undefined, formData = undefined, sectionKey = '' } = {}) {
  const ticket = acquireSectionTicket(sectionKey);
  const headers = {
    'X-LitSentinel-Client': 'ui',
  };

  let payload;
  if (formData) {
    payload = formData;
  } else if (method === 'POST') {
    headers['Content-Type'] = 'application/json';
    payload = JSON.stringify(body !== undefined ? body : {});
  }

  let res;
  try {
    res = await fetch(path, {
      method,
      headers,
      body: payload,
      signal: ticket.signal,
      credentials: 'same-origin',
    });
  } catch (err) {
    if (err && err.name === 'AbortError') {
      return null;
    }
    throw err;
  }

  if (!ticket.isLatest()) {
    return null;
  }

  const contentType = res.headers.get('content-type') || '';
  const isJson = contentType.includes('application/json');
  const data = isJson ? await res.json().catch(() => ({})) : await res.text().catch(() => '');

  // Second stale-generation check after async body parsing (BLOCKER-2)
  if (!ticket.isLatest()) {
    return null;
  }

  if (!res.ok) {
    const detail =
      isJson && data && typeof data === 'object' && data.detail
        ? typeof data.detail === 'string'
          ? data.detail
          : JSON.stringify(data.detail)
        : `HTTP ${res.status}`;
    throw new ApiError(res.status, detail);
  }

  return data;
}

export const api = {
  /** GET /api/v1/health */
  getHealth() {
    return request('/api/v1/health', { sectionKey: 'health' });
  },

  /** GET /api/v1/policy */
  getPolicy() {
    return request('/api/v1/policy', { sectionKey: 'policy' });
  },

  /**
   * POST /api/v1/inbox/upload (Multipart Judge Dropzone)
   * @param {File} file
   */
  uploadInboxFile(file) {
    const fd = new FormData();
    fd.append('file', file);
    return request('/api/v1/inbox/upload', {
      method: 'POST',
      formData: fd,
    });
  },

  /**
   * POST /api/v1/patrol/start
   * @param {{ mode: string, provider: string, fresh: boolean }} params
   */
  startPatrol({ mode = 'sandbox', provider = 'auto', fresh = false } = {}) {
    return request('/api/v1/patrol/start', {
      method: 'POST',
      body: { mode, provider, fresh },
    });
  },

  /**
   * POST /api/v1/kill
   * @param {{ run_id?: string | null, mode?: 'halt_keep_checkpoints' | 'halt_and_rollback_run', reason?: string }} params
   */
  triggerKill({ run_id = null, mode = 'halt_keep_checkpoints', reason = 'operator_halt' } = {}) {
    return request('/api/v1/kill', {
      method: 'POST',
      body: { run_id, mode, reason },
    });
  },

  /** POST /api/v1/kill/reset (Bodyless POST sends `{}`) */
  resetKillLatch() {
    return request('/api/v1/kill/reset', {
      method: 'POST',
      body: {},
    });
  },

  /**
   * POST /api/v1/runs/{run_id}/resume
   * @param {string} runId
   * @param {number | null} [extendBudgetPct]
   */
  resumeRun(runId, extendBudgetPct = null) {
    const body = extendBudgetPct !== null ? { extend_budget_pct: extendBudgetPct } : {};
    return request(`/api/v1/runs/${encodeURIComponent(runId)}/resume`, {
      method: 'POST',
      body,
    });
  },

  /** GET /api/v1/runs */
  listRuns(limit = 50, offset = 0) {
    return request(`/api/v1/runs?limit=${limit}&offset=${offset}`, { sectionKey: 'runs' });
  },

  /** GET /api/v1/runs/{run_id}/audit */
  getRunAudit(runId, sectionKey = 'run_audit') {
    return request(`/api/v1/runs/${encodeURIComponent(runId)}/audit`, { sectionKey });
  },

  /**
   * GET /api/v1/runs/{run_id}/audit/verify
   * @param {string} runId
   * @param {number | null} [simulateTamperSeq]
   */
  verifyRunAudit(runId, simulateTamperSeq = null) {
    const q =
      simulateTamperSeq !== null && simulateTamperSeq !== undefined
        ? `?simulate_tamper_seq=${encodeURIComponent(String(simulateTamperSeq))}`
        : '';
    return request(`/api/v1/runs/${encodeURIComponent(runId)}/audit/verify${q}`, {
      sectionKey: 'audit_verify',
    });
  },

  /** GET /api/v1/quarantine */
  listQuarantine() {
    return request('/api/v1/quarantine', { sectionKey: 'quarantine_list' });
  },

  /** GET /api/v1/quarantine/{artifact_id} */
  getQuarantineDetail(artifactId) {
    return request(`/api/v1/quarantine/${encodeURIComponent(artifactId)}`, {
      sectionKey: 'quarantine_detail',
    });
  },

  /** GET /api/v1/vault/overview */
  getVaultOverview() {
    return request('/api/v1/vault/overview', { sectionKey: 'vault_overview' });
  },

  /** GET /api/v1/vault/digest/latest */
  getLatestDigest() {
    return request('/api/v1/vault/digest/latest', { sectionKey: 'vault_digest' });
  },

  /** GET /api/v1/approvals */
  listApprovals() {
    return request('/api/v1/approvals', { sectionKey: 'approvals_list' });
  },

  /**
   * POST /api/v1/approvals/{approval_id}/decide
   * @param {string} approvalId
   * @param {'APPROVE' | 'REJECT'} decision
   * @param {string} [note]
   */
  decideApproval(approvalId, decision, note = '') {
    return request(`/api/v1/approvals/${encodeURIComponent(approvalId)}/decide`, {
      method: 'POST',
      body: { decision, note },
    });
  },

  /** POST /api/v1/sandbox/reset (Bodyless POST sends `{}`) */
  resetSandbox() {
    return request('/api/v1/sandbox/reset', {
      method: 'POST',
      body: {},
    });
  },
};

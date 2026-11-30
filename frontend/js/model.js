/**
 * LitSentinel Grounded Investigation Data Model (`frontend/js/model.js`)
 *
 * Derives Manuscripts, Findings, Citations/Sources, and Human-Readable Events
 * strictly from live backend REST/SSE payloads (zero fabricated metrics).
 */

export const HUMAN_EVENT_LABELS = {
  RUN_STARTED: 'Inspection started',
  QUEUE_DISCOVERED: 'Manuscripts discovered',
  ARTIFACT_PROCESSED: 'Manuscript processed',
  ARTIFACT_QUARANTINED: 'Suspicious content isolated',
  APPROVAL_REQUESTED: 'Review decision requested',
  APPROVAL_EXECUTED: 'Decision recorded',
  APPROVAL_REJECTED: 'Decision rejected',
  ORACLE_RETRACTION_CHECKED: 'Source status verified',
  METADATA_RESOLVED: 'Citation metadata resolved',
  VAULT_CITATIONS_QUERIED: 'Vault references checked',
  RETROACTIVE_ZOMBIE_CITATION_FLAGGED: 'Retracted citation detected',
  QUOTES_VERIFIED: 'Excerpts verified',
  VAULT_CLAIMS_SEARCHED: 'Claims compared against archive',
  CONTRADICTION_DETECTED: 'Claim contradiction found',
  VAULT_PAPER_COMMITTED: 'Manuscript added to library',
  DEADLINE_STAGED: 'Date recorded',
  DEADLINE_CONFLICT_FLAGGED: 'Date discrepancy flagged',
  DEADLINE_ANOMALY_FLAGGED: 'Unusual date flagged',
  CROSS_MODAL_ARXIV_VERIFIED: 'Cross-checked source record',
  RUN_COMPLETED: 'Inspection completed',
  RUN_RESUMED: 'Inspection resumed',
  KILL_SWITCH_EXECUTED: 'Inspection interrupted',
  POLICY_DENIED: 'Action blocked by policy',
};

export function humanEventName(eventType) {
  return (
    HUMAN_EVENT_LABELS[eventType] ||
    String(eventType || 'Event')
      .replace(/_/g, ' ')
      .toLowerCase()
      .replace(/^\w/, (c) => c.toUpperCase())
  );
}

/**
 * Derive all unresolved & recorded Findings across retractions, contradictions,
 * quarantine items, and deadline discrepancies.
 * @param {object} state
 */
export function deriveFindings(state) {
  const ov = state.vaultOverview || {};
  const alerts = ov.retraction_alerts || [];
  const contradictions = ov.contradictions || [];
  const quarantine = state.quarantineList || [];
  const approvals = state.approvalsList || [];
  const deadlines = ov.deadlines || [];
  const findings = [];

  for (const al of alerts) {
    findings.push({
      key: `retraction:${al.citekey}:${al.cited_doi || al.cited_title}`,
      category: 'Retracted Citation',
      severity: 'red',
      riskLabel: 'Critical concern',
      manuscriptId: al.citekey,
      manuscriptTitle: al.paper_title || al.citekey,
      title: `Cites retracted source "${al.cited_title || al.cited_doi}"`,
      summary: al.retraction_reason || 'Referenced study carries an active retraction notice.',
      reviewStatus: 'Needs examination',
      resolved: false,
      targetPage: 'investigations',
      sourceRef: al.cited_doi || al.cited_title,
      raw: al,
    });
  }

  for (const c of contradictions) {
    findings.push({
      key: `contradiction:${c.relation_id}`,
      category: 'Claim Contradiction',
      severity: 'blue',
      riskLabel: 'Divergent evidence',
      manuscriptId: c.new_citekey || c.existing_citekey,
      manuscriptTitle: `${c.new_citekey} vs ${c.existing_citekey}`,
      title: `Conflicting finding between ${c.new_citekey} and ${c.existing_citekey}`,
      summary: c.rationale || 'Quantitative or polarity divergence detected across verified excerpts.',
      reviewStatus: 'Informational',
      resolved: false,
      targetPage: 'investigations',
      raw: c,
    });
  }

  for (const q of quarantine) {
    const linkedApproval = approvals.find((a) => a.artifact_id === q.artifact_id);
    const revStatus = linkedApproval
      ? linkedApproval.status === 'APPROVED'
        ? 'Approved'
        : linkedApproval.status === 'REJECTED'
        ? 'Rejected'
        : 'Pending review'
      : q.status === 'QUARANTINED'
      ? 'Unreviewed'
      : 'Flagged';
    findings.push({
      key: `quarantine:${q.artifact_id}`,
      category: 'Suspicious Content',
      severity: q.status === 'QUARANTINED' ? 'amber' : 'blue',
      riskLabel: Number(q.risk_score || 0) >= 0.7 ? 'Elevated risk' : 'Requires review',
      manuscriptId: q.artifact_id,
      manuscriptTitle: q.source_uri || q.artifact_id,
      title: `Isolated pattern in ${q.source_uri || q.artifact_id}`,
      summary: q.quarantine_reason || 'Suspicious embedded instruction separated for human review.',
      reviewStatus: revStatus,
      resolved: revStatus === 'Approved' || revStatus === 'Rejected',
      targetPage: 'quarantine',
      artifactId: q.artifact_id,
      raw: q,
    });
  }

  for (const dl of deadlines) {
    if (dl.status === 'CONFLICT_NEEDS_REVIEW' || dl.status === 'ANOMALOUS_DATE_NEEDS_REVIEW') {
      findings.push({
        key: `deadline:${dl.canonical_event_slug}`,
        category: 'Date Discrepancy',
        severity: 'amber',
        riskLabel: 'Requires review',
        manuscriptId: dl.source_artifact_id || dl.canonical_event_slug,
        manuscriptTitle: dl.event_name,
        title: `Conflicting submission date for ${dl.event_name}`,
        summary: dl.verbatim_quote || 'Multiple sources disagree on the recorded deadline date.',
        reviewStatus: 'Pending review',
        resolved: false,
        targetPage: 'library',
        raw: dl,
      });
    }
  }

  return findings;
}

/**
 * Derive unified Manuscript / Record list for Mission Control, Library, and Investigations.
 * @param {object} state
 */
export function deriveManuscripts(state) {
  const ov = state.vaultOverview || {};
  const papers = ov.papers || [];
  const findings = deriveFindings(state);
  const runs = state.runsList || [];
  const latestRunTime = runs[0]?.finished_at || runs[0]?.started_at || 'Latest session';

  return papers.map((p) => {
    const relatedFindings = findings.filter((f) => f.manuscriptId === p.citekey || (f.raw && f.raw.existing_citekey === p.citekey));
    const hasCritical = Number(p.zombie_citations_count || 0) > 0 || p.retraction_status === 'RETRACTED';
    const hasNeedsReview = relatedFindings.some((f) => !f.resolved);
    const inspectionStatus =
      state.runStatus === 'RUNNING'
        ? 'Under inspection'
        : hasCritical || hasNeedsReview
        ? 'Needs review'
        : 'Completed';

    return {
      id: p.citekey,
      citekey: p.citekey,
      title: p.title,
      authors: Array.isArray(p.authors) ? p.authors : [],
      year: p.year || 'n/d',
      venue: p.venue || 'Manuscript',
      fileType: p.modality ? String(p.modality).toUpperCase() : 'PDF',
      doi: p.doi || '',
      arxivId: p.arxiv_id || '',
      markdownPath: p.markdown_path || '',
      uploadDate: p.ingested_at || latestRunTime,
      lastInspected: latestRunTime,
      status: inspectionStatus,
      findingsCount: relatedFindings.length,
      retractionStatus: p.retraction_status || 'CLEAN',
      zombieCitationsCount: Number(p.zombie_citations_count || 0),
      findings: relatedFindings,
      raw: p,
    };
  });
}

/**
 * Derive Evidence Sources & Relationships for Page 06 (Evidence Atlas).
 * @param {object} state
 */
export function deriveAtlasSources(state) {
  const ov = state.vaultOverview || {};
  const papers = ov.papers || [];
  const alerts = ov.retraction_alerts || [];
  const contradictions = ov.contradictions || [];
  const sources = [];
  const seen = new Set();

  for (const al of alerts) {
    const sid = `retracted:${al.cited_doi || al.cited_title}`;
    if (seen.has(sid)) continue;
    seen.add(sid);
    sources.push({
      id: sid,
      title: al.cited_title || al.cited_doi || 'Retracted reference',
      author: al.retraction_source || 'Citation registry',
      year: 'Retracted',
      verificationStatus: 'Retracted notice recorded',
      retractionStatus: 'RETRACTED',
      claimsCount: alerts.filter((a) => (a.cited_doi || a.cited_title) === (al.cited_doi || al.cited_title)).length,
      relatedManuscripts: [al.citekey].filter(Boolean),
      note: al.retraction_reason || 'Flagged via retraction registry verification.',
      doi: al.cited_doi || '',
    });
  }

  for (const p of papers) {
    const sid = `paper:${p.citekey}`;
    if (seen.has(sid)) continue;
    seen.add(sid);
    const relAlerts = alerts.filter((a) => a.citekey === p.citekey);
    const relContras = contradictions.filter((c) => c.existing_citekey === p.citekey || c.new_citekey === p.citekey);
    sources.push({
      id: sid,
      title: p.title,
      author: (p.authors || []).slice(0, 3).join(', ') || 'Unknown authors',
      year: String(p.year || 'n/d'),
      verificationStatus: relAlerts.length ? 'Cites retracted work' : 'Verified metadata',
      retractionStatus: p.retraction_status || 'CLEAN',
      claimsCount: relAlerts.length + relContras.length + 1,
      relatedManuscripts: [p.citekey],
      note: p.venue || 'Indexed manuscript source',
      doi: p.doi || '',
      arxivId: p.arxiv_id || '',
    });
  }

  return sources;
}

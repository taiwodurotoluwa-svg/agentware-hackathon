/**
 * LitSentinel Page 03: Upload & Inspection Setup (`frontend/js/pages/upload.js`)
 *
 * Deliberate manuscript intake, clear validation feedback, inspection configuration,
 * and live 6-stage pipeline progression distinguishing in-progress / completed / interrupted.
 */

import { el, clearNode, icon, sanitizeDisplayText } from '../dom.js';
import { store } from '../store.js';
import { api } from '../api.js';

const ALLOWED_EXTS = ['.pdf', '.eml', '.html', '.htm', '.txt', '.md', '.vtt', '.srt', '.json', '.csv'];
const MAX_UPLOAD_BYTES = 20 * 1024 * 1024;

const INSPECTION_STAGES = [
  { key: 'POLL', title: 'Manuscript processing', desc: 'Reads file metadata and determines document modality.' },
  { key: 'SANITIZE', title: 'Content inspection', desc: 'Isolates document parsing to separate embedded instructions.' },
  { key: 'RETRACTION', title: 'Citation verification', desc: 'Checks references against Crossref and retraction notices.' },
  { key: 'REACT', title: 'Source checks', desc: 'Evaluates external claims and provenance links.' },
  { key: 'VERIFY', title: 'Relationship analysis', desc: 'Verifies verbatim quotes and compares claims across your library.' },
  { key: 'COMMIT', title: 'Findings preparation', desc: 'Indexes verified excerpts, findings, BibTeX, and dates.' },
];

export function renderUploadPage(container, ctx) {
  clearNode(container);
  const state = store.getState();
  const staged = state.stagedFileMeta;
  const isRunning = state.runStatus === 'RUNNING';

  const header = el('header', { className: 'page-header' }, [
    el('div', null, [
      el('h1', { className: 'page-title', text: 'Upload & Inspection Setup' }),
      el('p', {
        className: 'page-subtitle',
        text: 'Bring a manuscript into LitSentinel, review the verification stages, and begin inspection.',
      }),
    ]),
    el('div', { className: 'page-actions' }, [
      state.runStatus === 'COMPLETED'
        ? el('button', {
            type: 'button',
            className: 'btn',
            text: 'Open Investigations →',
            events: { click: () => ctx.navigate('investigations') },
          })
        : null,
    ]),
  ]);

  container.appendChild(header);

  const fileInput = el('input', {
    type: 'file',
    id: 'uploadPageFileInput',
    name: 'upload_manuscript_file',
    accept: ALLOWED_EXTS.join(','),
    hidden: true,
    events: {
      change: async (e) => {
        const f = e.target.files && e.target.files[0];
        if (f) await stageAndUploadFile(f, ctx.showToast);
        e.target.value = '';
      },
    },
  });

  // Left: Deliberate Upload Surface & File Selection Review
  const uploadCard = el('section', { className: 'surface-card' }, [
    el('div', { className: 'section-header' }, [
      el('div', null, [
        el('h2', { className: 'section-title', text: 'Manuscript arrival' }),
        el('p', {
          className: 'section-caption',
          text: 'Supported formats: PDF, Email (.eml), HTML, Markdown, TXT, transcripts, JSON/CSV up to 20 MB.',
        }),
      ]),
    ]),
    !staged
      ? el(
          'div',
          {
            className: isRunning ? 'upload-dropzone is-disabled' : 'upload-dropzone',
            role: 'button',
            tabindex: '0',
            'aria-label': 'Select or drop a manuscript to upload',
            events: {
              click: () => {
                if (!isRunning) fileInput.click();
              },
              keydown: (e) => {
                if ((e.key === 'Enter' || e.key === ' ') && !isRunning) {
                  e.preventDefault();
                  fileInput.click();
                }
              },
              dragover: (e) => {
                e.preventDefault();
                if (!isRunning) e.currentTarget.classList.add('is-dragover');
              },
              dragleave: (e) => e.currentTarget.classList.remove('is-dragover'),
              drop: async (e) => {
                e.preventDefault();
                e.currentTarget.classList.remove('is-dragover');
                if (isRunning) {
                  ctx.showToast('Cannot upload a new file while an inspection is running.');
                  return;
                }
                const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
                if (f) await stageAndUploadFile(f, ctx.showToast);
              },
            },
          },
          [
            icon('upload', 26),
            el('strong', { text: 'Drop your manuscript here or select a file' }),
            el('span', { className: 'muted', text: 'PDF · EML · HTML · TXT · MD · Transcripts (max 20 MB)' }),
            el('span', { className: 'btn mt-2', text: 'Choose File' }),
          ]
        )
      : el('div', { className: 'surface-card-muted stack-md' }, [
          el('div', { className: 'row-between' }, [
            el('div', null, [
              el('strong', { text: staged.name }),
              el('div', {
                className: 'muted mt-1',
                text: `Type: ${staged.modality || staged.ext} · Size: ${(staged.size / 1024).toFixed(1)} KB`,
              }),
            ]),
            el('span', {
              className: staged.valid ? 'badge badge-green' : 'badge badge-red',
              text: staged.status,
            }),
          ]),
          staged.error ? el('div', { className: 'badge badge-red', text: staged.error }) : null,
          el('div', { className: 'row-wrap' }, [
            staged.valid
              ? el(
                  'button',
                  {
                    type: 'button',
                    className: 'btn btn-primary',
                    disabled: isRunning,
                    events: { click: () => ctx.startPatrol() },
                  },
                  [icon('play', 14), el('span', { text: 'Continue & Start Inspection' })]
                )
              : null,
            el('button', {
              type: 'button',
              className: 'btn',
              disabled: isRunning,
              text: 'Replace file',
              events: { click: () => fileInput.click() },
            }),
            el('button', {
              type: 'button',
              className: 'btn btn-subtle',
              disabled: isRunning,
              text: 'Remove file',
              events: { click: () => store.setState({ stagedFileMeta: null }, 'upload') },
            }),
          ]),
        ]),
    fileInput,

    // Inspection Setup Configuration
    el('div', { className: 'surface-card-muted mt-3 stack-sm' }, [
      el('div', { className: 'section-title', text: 'Inspection configuration' }),
      el('div', { className: 'row-wrap mt-1' }, [
        el('label', { className: 'stack-sm', for: 'uploadModeSelect' }, [
          el('span', { className: 'muted', text: 'Source Corpus' }),
          el(
            'select',
            {
              id: 'uploadModeSelect',
              name: 'upload_mode',
              className: 'field-select',
              disabled: isRunning,
              events: { change: (e) => store.setState({ selectedMode: e.target.value }, 'config') },
            },
            [
              el('option', { value: 'sandbox', selected: state.selectedMode === 'sandbox', text: 'Sandbox corpus (9 research fixtures)' }),
              el('option', { value: 'trap_pack', selected: state.selectedMode === 'trap_pack', text: 'Adversarial suite (20 trap fixtures)' }),
              el('option', { value: 'live', selected: state.selectedMode === 'live', text: 'Live feeds & uploaded inbox' }),
            ]
          ),
        ]),
        el('label', { className: 'stack-sm', for: 'uploadProviderSelect' }, [
          el('span', { className: 'muted', text: 'Analysis Engine' }),
          el(
            'select',
            {
              id: 'uploadProviderSelect',
              name: 'upload_provider',
              className: 'field-select',
              disabled: isRunning,
              events: { change: (e) => store.setState({ selectedProvider: e.target.value }, 'config') },
            },
            [
              el('option', { value: 'auto', selected: state.selectedProvider === 'auto', text: 'Auto (Failover chain)' }),
              el('option', { value: 'deterministic-offline', selected: state.selectedProvider === 'deterministic-offline', text: 'Deterministic offline analyzer' }),
              el('option', { value: 'gemini', selected: state.selectedProvider === 'gemini', text: 'Gemini' }),
              el('option', { value: 'groq', selected: state.selectedProvider === 'groq', text: 'Groq' }),
              el('option', { value: 'ollama', selected: state.selectedProvider === 'ollama', text: 'Local Ollama' }),
            ]
          ),
        ]),
      ]),
      el('label', { className: 'row-wrap mt-1', for: 'uploadFreshCheck' }, [
        el('input', {
          type: 'checkbox',
          id: 'uploadFreshCheck',
          name: 'upload_fresh',
          checked: Boolean(state.freshOnStart),
          disabled: isRunning,
          events: { change: (e) => store.setState({ freshOnStart: Boolean(e.target.checked) }, 'config') },
        }),
        el('span', { className: 'muted', text: 'Start with a fresh workspace snapshot (--fresh)' }),
      ]),
      el('div', { className: 'mt-2' }, [
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn-primary',
            disabled: isRunning,
            events: { click: () => ctx.startPatrol() },
          },
          [icon('play', 14), el('span', { text: isRunning ? 'Inspection in Progress…' : 'Start Inspection' })]
        ),
      ]),
    ]),
  ]);

  // Right: Honest 6-Stage Inspection Progress Panel
  const runStateLabel =
    state.runStatus === 'RUNNING'
      ? 'Inspection in progress'
      : state.runStatus === 'COMPLETED'
      ? 'Inspection completed'
      : state.runStatus === 'FAILED'
      ? 'Inspection failed'
      : state.runStatus === 'KILLED' || state.runStatus === 'HALTED_BUDGET'
      ? 'Inspection interrupted'
      : 'Ready to begin';

  const runBadgeCls =
    state.runStatus === 'COMPLETED'
      ? 'badge-green'
      : state.runStatus === 'RUNNING'
      ? 'badge-blue'
      : state.runStatus === 'IDLE'
      ? ''
      : 'badge-red';

  const stageOrder = INSPECTION_STAGES.map((s) => s.key);
  const activeStageKey = state.currentStage === 'DIGEST' ? 'COMMIT' : state.currentStage;
  const activeIdx = stageOrder.indexOf(activeStageKey);

  const progressCard = el('section', { className: 'surface-card' }, [
    el('div', { className: 'section-header' }, [
      el('div', null, [
        el('h2', { className: 'section-title', text: 'Inspection pipeline' }),
        el('p', { className: 'section-caption', text: 'Stages tracked in real time from recorded inspection events.' }),
      ]),
      el('span', { className: `badge ${runBadgeCls}`, text: runStateLabel }),
    ]),
    el(
      'div',
      { className: 'pipeline-steps-list' },
      INSPECTION_STAGES.map((st, idx) => {
        let rowState = 'idle';
        let stateText = 'Pending';
        if (state.runStatus === 'COMPLETED') {
          rowState = 'done';
          stateText = 'Completed';
        } else if (state.runStatus === 'KILLED' || state.runStatus === 'FAILED') {
          if (idx <= Math.max(0, activeIdx)) {
            rowState = 'killed';
            stateText = 'Interrupted';
          }
        } else if (state.runStatus === 'RUNNING') {
          if (st.key === activeStageKey) {
            rowState = 'active';
            stateText = 'Active';
          } else if (activeIdx > idx) {
            rowState = 'done';
            stateText = 'Completed';
          }
        }
        return el('div', { className: 'pipeline-step-row', dataset: { state: rowState } }, [
          el('div', null, [
            el('div', { className: 'row-wrap' }, [
              el('span', { className: 'mono muted', text: `0${idx + 1}` }),
              el('strong', { text: st.title }),
            ]),
            el('div', { className: 'muted', text: st.desc }),
          ]),
          el('span', {
            className:
              rowState === 'done'
                ? 'badge badge-green'
                : rowState === 'active'
                ? 'badge badge-blue'
                : rowState === 'killed'
                ? 'badge badge-red'
                : 'badge',
            text: stateText,
          }),
        ]);
      })
    ),
  ]);

  container.appendChild(el('div', { className: 'upload-layout' }, [uploadCard, progressCard]));
}

async function stageAndUploadFile(file, showToast) {
  const safeName = sanitizeDisplayText(file.name, 'manuscript.txt');
  const dotIdx = safeName.lastIndexOf('.');
  const ext = dotIdx >= 0 ? safeName.slice(dotIdx).toLowerCase() : '';

  if (!ALLOWED_EXTS.includes(ext)) {
    store.setState(
      {
        stagedFileMeta: {
          name: safeName,
          size: file.size,
          ext: ext || 'unknown',
          modality: 'Unsupported',
          status: 'Validation failed',
          valid: false,
          error: `Unsupported extension "${ext}". Supported: ${ALLOWED_EXTS.join(', ')}`,
        },
      },
      'upload'
    );
    showToast(`Unsupported extension "${ext}"`);
    return;
  }

  if (file.size === 0 || file.size > MAX_UPLOAD_BYTES) {
    const errMsg = file.size === 0 ? 'File is empty (0 bytes).' : 'File exceeds the 20 MB size limit.';
    store.setState(
      {
        stagedFileMeta: {
          name: safeName,
          size: file.size,
          ext,
          modality: ext,
          status: 'Validation failed',
          valid: false,
          error: errMsg,
        },
      },
      'upload'
    );
    showToast(errMsg);
    return;
  }

  store.setState(
    {
      stagedFileMeta: {
        name: safeName,
        size: file.size,
        ext,
        modality: ext,
        status: 'Uploading…',
        valid: true,
        error: null,
      },
    },
    'upload'
  );

  try {
    const res = await api.uploadInboxFile(file);
    if (res) {
      const queuedName = sanitizeDisplayText(res.queued_filename, safeName);
      store.setState(
        {
          stagedFileMeta: {
            name: queuedName,
            size: res.size_bytes || file.size,
            ext,
            modality: String(res.modality || ext).toUpperCase(),
            status: 'Validated & staged',
            valid: true,
            error: null,
            queuedFilename: queuedName,
          },
        },
        'upload'
      );
      showToast(`Staged "${queuedName}" for inspection`);
    }
  } catch (err) {
    store.setState(
      {
        stagedFileMeta: {
          name: safeName,
          size: file.size,
          ext,
          modality: ext,
          status: 'Upload error',
          valid: false,
          error: err.message,
        },
      },
      'upload'
    );
    showToast(`Upload failed: ${err.message}`);
  }
}

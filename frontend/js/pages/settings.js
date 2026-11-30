/**
 * LitSentinel Page 10: Settings & System Status (`frontend/js/pages/settings.js`)
 *
 * Houses General preferences, Inspection defaults, Export preferences, live
 * System Status, and Confirmation-Gated Security Controls (Emergency Kill & Reset).
 */

import { el, clearNode, icon } from '../dom.js';
import { store } from '../store.js';
import { setSoundEnabled } from '../motion.js';

export function renderSettingsPage(container, ctx) {
  clearNode(container);
  const state = store.getState();
  const health = state.health || {};
  const isRunning = state.runStatus === 'RUNNING';

  const header = el('header', { className: 'page-header' }, [
    el('div', null, [
      el('h1', { className: 'page-title', text: 'Settings & System Status' }),
      el('p', {
        className: 'page-subtitle',
        text: 'Configure inspection preferences, review system health, and manage security controls.',
      }),
    ]),
  ]);
  container.appendChild(header);

  const generalCard = el('section', { className: 'surface-card stack-md' }, [
    el('div', null, [
      el('h2', { className: 'section-title', text: 'General preferences' }),
      el('p', { className: 'section-caption', text: 'Display and interaction settings for this browser workspace.' }),
    ]),
    el('label', { className: 'row-between', for: 'prefShowHashes' }, [
      el('span', { text: 'Show SHA-256 hashes in audit records' }),
      el('input', {
        type: 'checkbox',
        id: 'prefShowHashes',
        name: 'pref_show_hashes',
        checked: Boolean(state.showTechnicalHashes),
        events: { change: (e) => store.setState({ showTechnicalHashes: Boolean(e.target.checked) }, 'settings') },
      }),
    ]),
    el('label', { className: 'row-between', for: 'prefSoundToggle' }, [
      el('span', { text: 'Enable Web Audio inspection feedback chimes' }),
      el('input', {
        type: 'checkbox',
        id: 'prefSoundToggle',
        name: 'pref_sound_toggle',
        checked: Boolean(state.soundEnabled),
        events: {
          change: async (e) => {
            const on = Boolean(e.target.checked);
            store.setState({ soundEnabled: on }, 'settings');
            await setSoundEnabled(on);
            ctx.showToast(on ? 'Audio feedback enabled' : 'Audio feedback muted');
          },
        },
      }),
    ]),
  ]);

  const inspectionCard = el('section', { className: 'surface-card stack-md' }, [
    el('div', null, [
      el('h2', { className: 'section-title', text: 'Inspection defaults' }),
      el('p', { className: 'section-caption', text: 'Default corpus mode and analysis engine for new runs.' }),
    ]),
    el('label', { className: 'stack-sm', for: 'settingsModeSelect' }, [
      el('span', { className: 'muted', text: 'Default Corpus Mode' }),
      el(
        'select',
        {
          id: 'settingsModeSelect',
          name: 'settings_mode',
          className: 'field-select',
          disabled: isRunning,
          events: { change: (e) => store.setState({ selectedMode: e.target.value }, 'config') },
        },
        [
          el('option', { value: 'sandbox', selected: state.selectedMode === 'sandbox', text: 'Sandbox (9 seeded fixtures)' }),
          el('option', { value: 'trap_pack', selected: state.selectedMode === 'trap_pack', text: 'Trap Pack (20 security fixtures)' }),
          el('option', { value: 'live', selected: state.selectedMode === 'live', text: 'Live feeds & uploaded inbox' }),
        ]
      ),
    ]),
    el('label', { className: 'stack-sm', for: 'settingsProviderSelect' }, [
      el('span', { className: 'muted', text: 'Default Provider' }),
      el(
        'select',
        {
          id: 'settingsProviderSelect',
          name: 'settings_provider',
          className: 'field-select',
          disabled: isRunning,
          events: { change: (e) => store.setState({ selectedProvider: e.target.value }, 'config') },
        },
        [
          el('option', { value: 'auto', selected: state.selectedProvider === 'auto', text: 'Auto failover chain' }),
          el('option', { value: 'deterministic-offline', selected: state.selectedProvider === 'deterministic-offline', text: 'Deterministic offline' }),
          el('option', { value: 'gemini', selected: state.selectedProvider === 'gemini', text: 'Gemini' }),
          el('option', { value: 'groq', selected: state.selectedProvider === 'groq', text: 'Groq' }),
          el('option', { value: 'ollama', selected: state.selectedProvider === 'ollama', text: 'Ollama' }),
        ]
      ),
    ]),
  ]);

  const exportCard = el('section', { className: 'surface-card stack-md' }, [
    el('div', null, [
      el('h2', { className: 'section-title', text: 'Export preferences' }),
      el('p', { className: 'section-caption', text: 'Choose default export target for Report & Export.' }),
    ]),
    el('label', { className: 'stack-sm', for: 'settingsExportSelect' }, [
      el('span', { className: 'muted', text: 'Default report format' }),
      el(
        'select',
        {
          id: 'settingsExportSelect',
          name: 'settings_export',
          className: 'field-select',
          events: { change: (e) => store.setState({ reportFormat: e.target.value }, 'reports') },
        },
        [
          el('option', { value: 'markdown', selected: state.reportFormat === 'markdown', text: 'Markdown (.md)' }),
          el('option', { value: 'bibtex', selected: state.reportFormat === 'bibtex', text: 'BibTeX (.bib)' }),
          el('option', { value: 'ics', selected: state.reportFormat === 'ics', text: 'Calendar (.ics)' }),
        ]
      ),
    ]),
  ]);

  const statusCard = el('section', { className: 'surface-card stack-md' }, [
    el('div', { className: 'row-between' }, [
      el('div', null, [
        el('h2', { className: 'section-title', text: 'System status' }),
        el('p', { className: 'section-caption', text: 'Live telemetry reported by the local inspection backend.' }),
      ]),
      el('span', { className: 'badge badge-green', text: health.status === 'ok' ? 'Service healthy' : 'Check service' }),
    ]),
    el('div', { className: 'stack-sm mono muted' }, [
      el('div', { text: `Active provider : ${state.providerUsed || health.active_provider || 'deterministic-offline'}` }),
      el('div', { text: `Run state       : ${state.runStatus}${state.runId ? ` (${state.runId})` : ''}` }),
      el('div', { text: `Kill latch      : ${health.kill_latched ? 'ACTIVE (halted)' : 'Disarmed'}` }),
      el('div', { text: `Vault counts    : ${(health.vault_counts?.papers || 0)} papers · ${(health.vault_counts?.quarantined || 0)} isolated` }),
    ]),
    el('div', { className: 'row-wrap' }, [
      el('button', {
        type: 'button',
        className: 'btn btn-sm',
        text: 'Inspect Policy & Watchlist',
        events: { click: () => ctx.openPolicyDrawer() },
      }),
    ]),
  ]);

  container.appendChild(el('div', { className: 'settings-grid' }, [generalCard, inspectionCard, exportCard, statusCard]));

  // Distinct Security Controls Section (Strictly confirmation-gated per Spec Page 10!)
  const securityCard = el('section', { className: 'security-kill-zone stack-md' }, [
    el('div', { className: 'row-between' }, [
      el('div', null, [
        el('h2', { className: 'section-title', text: 'Security controls & emergency halt' }),
        el('p', {
          className: 'section-caption',
          text: 'Immediately halt an active inspection or roll back the workspace database. Confirmation is required before execution.',
        }),
      ]),
      el('span', { className: 'badge badge-red', text: 'Restricted actions' }),
    ]),
    el('div', { className: 'row-wrap' }, [
      el(
        'button',
        {
          type: 'button',
          className: 'btn btn-danger',
          events: {
            click: () =>
              ctx.requestConfirmation({
                title: 'Confirm Emergency Halt (Keep Checkpoints)',
                message: 'This cancels active inference, terminates isolated worker processes, and preserves committed items for resume. Continue?',
                confirmLabel: 'Execute Emergency Halt',
                onConfirm: () => ctx.triggerKill('halt_keep_checkpoints'),
              }),
          },
        },
        [icon('octagon', 14), el('span', { text: 'Emergency Kill (Keep Checkpoints)' })]
      ),
      el(
        'button',
        {
          type: 'button',
          className: 'btn btn-danger',
          events: {
            click: () =>
              ctx.requestConfirmation({
                title: 'Confirm Kill & Bit-for-Bit Rollback',
                message: 'This halts any active inspection and restores vault.db to its pre-run backup snapshot, discarding uncommitted changes from this run. Continue?',
                confirmLabel: 'Kill & Rollback Run',
                onConfirm: () => ctx.triggerKill('halt_and_rollback_run'),
              }),
          },
        },
        [icon('refresh-cw', 14), el('span', { text: 'Kill & Rollback Bit-for-Bit' })]
      ),
      el(
        'button',
        {
          type: 'button',
          className: 'btn',
          disabled: isRunning,
          events: {
            click: () =>
              ctx.requestConfirmation({
                title: 'Reset Sandbox Storage?',
                message: 'This clears all local manuscripts, quarantine records, approvals, and audit trails in the sandbox workspace so you can start cleanly.',
                confirmLabel: 'Reset Sandbox',
                onConfirm: () => ctx.resetSandbox(),
              }),
          },
        },
        [el('span', { text: 'Reset Sandbox Storage' })]
      ),
    ]),
  ]);

  container.appendChild(securityCard);
}

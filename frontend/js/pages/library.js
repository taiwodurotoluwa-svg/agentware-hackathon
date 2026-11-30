/**
 * LitSentinel Page 02: Library (`frontend/js/pages/library.js`)
 *
 * Quieter researcher archive for organizing, filtering, sorting, and reopening
 * previous manuscript inspections & conference deadline records.
 */

import { el, clearNode, icon, downloadTextBlob } from '../dom.js';
import { store } from '../store.js';
import { deriveManuscripts } from '../model.js';

export function renderLibraryPage(container, ctx) {
  clearNode(container);
  const state = store.getState();
  const filter = state.libraryFilter || 'all';
  const sort = state.librarySort || 'recent_inspected';
  const search = String(state.librarySearch || '').trim().toLowerCase();

  const header = el('header', { className: 'page-header' }, [
    el('div', null, [
      el('h1', { className: 'page-title', text: 'Library' }),
      el('p', { className: 'page-subtitle', text: 'Your manuscripts and research integrity records.' }),
    ]),
    el('div', { className: 'page-actions' }, [
      el(
        'button',
        {
          type: 'button',
          className: 'btn btn-primary',
          events: { click: () => ctx.navigate('upload') },
        },
        [icon('upload', 14), el('span', { text: 'Upload Manuscript' })]
      ),
    ]),
  ]);

  container.appendChild(header);

  let manuscripts = deriveManuscripts(state);

  // Filters
  const filterTabs = [
    { id: 'all', label: 'All manuscripts' },
    { id: 'under_inspection', label: 'Under inspection' },
    { id: 'completed', label: 'Completed inspections' },
    { id: 'needs_review', label: 'Needs review' },
  ];

  manuscripts = manuscripts.filter((m) => {
    if (filter === 'under_inspection' && m.status !== 'Under inspection') return false;
    if (filter === 'completed' && m.status !== 'Completed') return false;
    if (filter === 'needs_review' && m.status !== 'Needs review') return false;
    if (search) {
      const hay = `${m.title} ${m.authors.join(' ')} ${m.venue} ${m.citekey} ${m.doi}`.toLowerCase();
      if (!hay.includes(search)) return false;
    }
    return true;
  });

  // Sort
  manuscripts.sort((a, b) => {
    if (sort === 'title') return a.title.localeCompare(b.title);
    if (sort === 'status') return a.status.localeCompare(b.status);
    if (sort === 'recent_uploaded') return String(b.uploadDate).localeCompare(String(a.uploadDate));
    return String(b.lastInspected).localeCompare(String(a.lastInspected));
  });

  const toolbar = el('div', { className: 'table-toolbar' }, [
    el(
      'div',
      { className: 'pill-row', role: 'tablist', 'aria-label': 'Filter manuscripts' },
      filterTabs.map((t) =>
        el('button', {
          type: 'button',
          role: 'tab',
          'aria-selected': filter === t.id ? 'true' : 'false',
          className: filter === t.id ? 'filter-pill is-active' : 'filter-pill',
          text: t.label,
          events: { click: () => store.setState({ libraryFilter: t.id }, 'library') },
        })
      )
    ),
    el('div', { className: 'row-wrap' }, [
      el('input', {
        type: 'search',
        id: 'librarySearchInput',
        name: 'library_search',
        className: 'field-input',
        placeholder: 'Search titles or authors...',
        'aria-label': 'Search library manuscripts',
        value: state.librarySearch || '',
        events: {
          input: (e) => store.setState({ librarySearch: e.target.value }, 'library'),
        },
      }),
      el(
        'select',
        {
          id: 'librarySortSelect',
          name: 'library_sort',
          className: 'field-select',
          'aria-label': 'Sort manuscripts',
          events: {
            change: (e) => store.setState({ librarySort: e.target.value }, 'library'),
          },
        },
        [
          el('option', { value: 'recent_inspected', selected: sort === 'recent_inspected', text: 'Recently inspected' }),
          el('option', { value: 'recent_uploaded', selected: sort === 'recent_uploaded', text: 'Recently uploaded' }),
          el('option', { value: 'title', selected: sort === 'title', text: 'Title (A-Z)' }),
          el('option', { value: 'status', selected: sort === 'status', text: 'Status' }),
        ]
      ),
    ]),
  ]);

  container.appendChild(toolbar);

  if (!manuscripts.length) {
    container.appendChild(
      el('div', { className: 'empty-state-box' }, [
        el('h2', { className: 'empty-state-title', text: 'No matching manuscripts in library' }),
        el('p', {
          className: 'empty-state-desc',
          text:
            deriveManuscripts(state).length === 0
              ? 'Once an inspection processes a paper or document, it appears here with its status, findings count, and report exports.'
              : 'Clear your current filter or search term to view all recorded manuscripts.',
        }),
        el('div', { className: 'row-wrap mt-2' }, [
          deriveManuscripts(state).length === 0
            ? el('button', {
                type: 'button',
                className: 'btn btn-primary',
                text: 'Upload Manuscript',
                events: { click: () => ctx.navigate('upload') },
              })
            : el('button', {
                type: 'button',
                className: 'btn',
                text: 'Reset filters',
                events: { click: () => store.setState({ libraryFilter: 'all', librarySearch: '' }, 'library') },
              }),
        ]),
      ])
    );
    return;
  }

  const table = el('div', { className: 'table-wrap' }, [
    el('table', { className: 'data-table' }, [
      el('thead', null, [
        el('tr', null, [
          el('th', { scope: 'col', text: 'Manuscript title' }),
          el('th', { scope: 'col', text: 'Type' }),
          el('th', { scope: 'col', text: 'Uploaded' }),
          el('th', { scope: 'col', text: 'Last inspected' }),
          el('th', { scope: 'col', text: 'Status' }),
          el('th', { scope: 'col', text: 'Findings' }),
          el('th', { scope: 'col', text: 'Actions' }),
        ]),
      ]),
      el(
        'tbody',
        null,
        manuscripts.map((m) => {
          const badgeCls =
            m.status === 'Completed' ? 'badge-green' : m.status === 'Under inspection' ? 'badge-blue' : 'badge-amber';
          return el('tr', null, [
            el('td', null, [
              el('button', {
                type: 'button',
                className: 'table-title-btn',
                text: m.title,
                events: {
                  click: () => {
                    store.setState({ selectedPaperCitekey: m.citekey }, 'investigations');
                    ctx.navigate('investigations');
                  },
                },
              }),
              el('div', { className: 'muted', text: `${m.authors.slice(0, 2).join(', ') || m.citekey} · ${m.year}` }),
            ]),
            el('td', null, [el('span', { className: 'mono', text: m.fileType })]),
            el('td', null, [el('span', { className: 'muted', text: String(m.uploadDate).slice(0, 16) })]),
            el('td', null, [el('span', { className: 'muted', text: String(m.lastInspected).slice(0, 16) })]),
            el('td', null, [el('span', { className: `badge ${badgeCls}`, text: m.status })]),
            el('td', null, [
              el('span', {
                className: m.findingsCount > 0 ? 'badge badge-amber' : 'badge',
                text: `${m.findingsCount}`,
              }),
            ]),
            el('td', null, [
              el('div', { className: 'row-wrap' }, [
                el('button', {
                  type: 'button',
                  className: 'btn btn-sm',
                  text: 'Open',
                  events: {
                    click: () => {
                      store.setState({ selectedPaperCitekey: m.citekey }, 'investigations');
                      ctx.navigate('investigations');
                    },
                  },
                }),
                el('button', {
                  type: 'button',
                  className: 'btn btn-sm btn-subtle',
                  text: 'Report',
                  events: {
                    click: () => {
                      store.setState({ selectedPaperCitekey: m.citekey }, 'reports');
                      ctx.navigate('reports');
                    },
                  },
                }),
                el('button', {
                  type: 'button',
                  className: 'btn btn-sm btn-subtle',
                  text: 'Export',
                  events: {
                    click: () => {
                      downloadTextBlob(
                        `${m.citekey}.json`,
                        JSON.stringify(m.raw, null, 2),
                        'application/json'
                      );
                      ctx.showToast(`Exported ${m.citekey} record`);
                    },
                  },
                }),
              ]),
            ]),
          ]);
        })
      ),
    ]),
  ]);

  container.appendChild(table);
}

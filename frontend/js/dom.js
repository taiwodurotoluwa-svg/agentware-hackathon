/**
 * LitSentinel Zero-Trust DOM & SVG Builder (`frontend/js/dom.js`)
 *
 * Security Invariants (SPEC.md §7.1, docs/peace.md):
 * 1. ZERO `innerHTML` or `outerHTML` anywhere for dynamic/untrusted data.
 * 2. `el(tag, props, children)` rejects `on*` event attributes, inline `style` strings,
 *    `srcdoc`, and `innerHTML` (strict CSP `style-src 'self'; script-src 'self'`).
 * 3. Dynamic CSS variables are applied strictly via CSSOM `node.style.setProperty('--var', val)`.
 * 4. External URLs pass through `safeUrl(u)` allowing ONLY `http:` and `https:`.
 * 5. All icons are built with `document.createElementNS('http://www.w3.org/2000/svg', ...)`.
 */

const SVG_NS = 'http://www.w3.org/2000/svg';
const FORBIDDEN_ATTR_RE = /^(on[a-z]+|style|srcdoc|innerhtml|outerhtml|outertext|insertadjacenthtml)$/i;
const BLOCKED_TAGS = new Set(['script', 'iframe', 'object', 'embed', 'base', 'meta', 'foreignobject']);
const URL_ATTRS = new Set(['href', 'xlink:href', 'src', 'action', 'formaction', 'poster']);
const UNSAFE_CSS_VAL_RE = /[;{}\r\n]|url\s*\(/i;

/**
 * Validate an external URL strictly requiring an explicit `http://` or `https://` scheme
 * (blocks `javascript:`, `data:`, `vbscript:`, `file:`, protocol-relative `//evil.com`,
 * and arbitrary non-URL strings).
 * @param {string | null | undefined} rawUrl
 * @param {{ allowSameOriginRelative?: boolean }} [opts]
 * @returns {string | null}
 */
export function safeUrl(rawUrl, { allowSameOriginRelative = false } = {}) {
  if (!rawUrl || typeof rawUrl !== 'string') return null;
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;
  // Block protocol-relative URLs (`//evil.example`)
  if (trimmed.startsWith('//')) return null;

  if (allowSameOriginRelative && trimmed.startsWith('/')) {
    try {
      const parsedRel = new URL(trimmed, window.location.origin);
      if (parsedRel.origin === window.location.origin) {
        return `${parsedRel.pathname}${parsedRel.search}${parsedRel.hash}`;
      }
      return null;
    } catch (_err) {
      return null;
    }
  }

  // External links MUST carry an explicit http:// or https:// scheme
  if (!/^https?:\/\//i.test(trimmed)) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return parsed.href;
    }
    return null;
  } catch (_err) {
    return null;
  }
}

/**
 * Safely set a CSS custom property via CSSOM (strict CSP `style-src 'self'` compliant).
 * @param {HTMLElement | SVGElement | null} node
 * @param {string} varName
 * @param {string | number} value
 */
export function setCssVar(node, varName, value) {
  if (!node || !node.style) return;
  const name = String(varName || '');
  if (!name.startsWith('--')) {
    throw new Error(`Security invariant violation: setCssVar requires "--" prefix, got "${name}"`);
  }
  const strVal = String(value);
  if (UNSAFE_CSS_VAL_RE.test(strVal)) {
    throw new Error(`Security invariant violation: unsafe CSS value for "${name}"`);
  }
  node.style.setProperty(name, strVal);
}

/**
 * Strip Unicode BiDi override & C0/C1 control characters from untrusted display strings (Audit S2).
 * @param {string} str
 * @param {string} [fallback]
 * @returns {string}
 */
export function sanitizeDisplayText(str, fallback = '') {
  const cleaned = String(str ?? '')
    .replace(/[\u0000-\u001F\u007F-\u009F\u202A-\u202E\u2066-\u2069]/g, '')
    .trim();
  return (cleaned || fallback).slice(0, 240);
}

/**
 * Download an in-memory Blob safely with deferred URL cleanup (Audit S3 — Safari/Firefox safe).
 * @param {string} filename
 * @param {string} content
 * @param {string} [mime]
 */
export function downloadTextBlob(filename, content, mime = 'text/plain;charset=utf-8') {
  const blob = new Blob([String(content ?? '')], { type: mime });
  const url = URL.createObjectURL(blob);
  const link = el('a', { href: url, download: sanitizeDisplayText(filename, 'export.txt'), hidden: true });
  // Ensure local blob URL passes directly on the temporary anchor
  link.setAttribute('href', url);
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/**
 * Clear all child nodes of an element safely without using `innerHTML = ''`.
 * @param {Element | null} node
 */
export function clearNode(node) {
  if (!node) return;
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

/**
 * Create a DOM element safely using `textContent` and explicit property/event bindings.
 * @param {string} tag
 * @param {Record<string, any> | null} [props]
 * @param {Array<Node | string | number | null | undefined> | Node | string | number} [children]
 * @returns {HTMLElement}
 */
export function el(tag, props = null, children = []) {
  const tagLower = String(tag || '').toLowerCase();
  if (BLOCKED_TAGS.has(tagLower)) {
    throw new Error(`Security invariant violation: blocked tag "<${tag}>" in el()`);
  }
  const node = document.createElement(tag);

  if (props && typeof props === 'object') {
    for (const [key, val] of Object.entries(props)) {
      if (val === undefined || val === null || val === false) continue;
      const keyLower = key.toLowerCase();

      if (key === 'className' || key === 'class') {
        node.className = String(val);
      } else if (key === 'text') {
        node.textContent = String(val);
      } else if (key === 'dataset' && typeof val === 'object') {
        for (const [dKey, dVal] of Object.entries(val)) {
          if (dVal !== undefined && dVal !== null) {
            node.dataset[dKey] = String(dVal);
          }
        }
      } else if (key === 'cssVars' && typeof val === 'object') {
        for (const [vKey, vVal] of Object.entries(val)) {
          setCssVar(node, vKey, vVal);
        }
      } else if (key === 'events' && typeof val === 'object') {
        for (const [evName, handler] of Object.entries(val)) {
          if (typeof handler === 'function') {
            node.addEventListener(evName, handler);
          }
        }
      } else if (key === 'inert') {
        if (val) {
          node.setAttribute('inert', '');
          node.inert = true;
        } else {
          node.removeAttribute('inert');
          node.inert = false;
        }
      } else if (key === 'hidden' || key === 'disabled' || key === 'checked' || key === 'selected') {
        node[key] = Boolean(val);
        if (val) node.setAttribute(key, '');
      } else if (URL_ATTRS.has(keyLower)) {
        const clean = safeUrl(String(val), { allowSameOriginRelative: true });
        if (clean) {
          node.setAttribute(keyLower, clean);
        } else {
          node.setAttribute('data-blocked-url', 'unsafe-scheme');
        }
      } else if (FORBIDDEN_ATTR_RE.test(keyLower)) {
        throw new Error(`Security invariant violation: forbidden attribute "${key}" in el()`);
      } else {
        node.setAttribute(key, val === true ? '' : String(val));
        if (keyLower === 'target' && String(val).toLowerCase() === '_blank' && !props.rel) {
          node.setAttribute('rel', 'noopener noreferrer');
        }
      }
    }
  }

  const childList = Array.isArray(children) ? children : [children];
  for (const child of childList) {
    if (child === null || child === undefined || child === false) continue;
    if (child instanceof Node) {
      node.appendChild(child);
    } else {
      node.appendChild(document.createTextNode(String(child)));
    }
  }

  return node;
}

/**
 * Build an external link `<a>` tag safely passing `safeUrl()`. If the URL is unsafe or missing,
 * renders an inert `<span>` with a warning badge so hostile `javascript:` links can never execute.
 * @param {string | null | undefined} url
 * @param {string} labelText
 * @param {string} [className]
 * @returns {HTMLElement}
 */
export function safeLink(url, labelText, className = 'safe-ext-link') {
  const valid = safeUrl(url);
  if (!valid) {
    return el('span', {
      className: `${className} link-blocked`,
      title: 'Blocked non-HTTP(S) or invalid URL',
      text: labelText || String(url || 'Invalid URL'),
    });
  }
  return el(
    'a',
    {
      href: valid,
      target: '_blank',
      rel: 'noopener noreferrer',
      className,
    },
    [
      el('span', { text: labelText || valid }),
      icon('external-link', 12, 'inline-link-ic'),
    ]
  );
}

/**
 * Create an SVG element with `document.createElementNS`.
 * @param {string} tag
 * @param {Record<string, string | number>} [attrs]
 * @param {Array<SVGElement>} [children]
 * @returns {SVGElement}
 */
export function svgEl(tag, attrs = {}, children = []) {
  const tagLower = String(tag || '').toLowerCase();
  if (BLOCKED_TAGS.has(tagLower)) {
    throw new Error(`Security invariant violation: blocked SVG tag "<${tag}>" in svgEl()`);
  }
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null) continue;
    const kLower = k.toLowerCase();
    if (FORBIDDEN_ATTR_RE.test(kLower)) {
      throw new Error(`Security invariant violation: forbidden attribute "${k}" in svgEl()`);
    }
    if (URL_ATTRS.has(kLower)) {
      const clean = safeUrl(String(v), { allowSameOriginRelative: true });
      if (!clean) {
        throw new Error(`Security invariant violation: unsafe URL in SVG "${k}"`);
      }
      node.setAttribute(k, clean);
      continue;
    }
    node.setAttribute(k, String(v));
  }
  for (const child of children) {
    if (child) node.appendChild(child);
  }
  return node;
}

/**
 * Minimal self-hosted Lucide SVG icon catalog built 100% via `createElementNS` (zero `innerHTML`,
 * zero missing glyphs offline).
 */
const ICON_DEFS = {
  shield: [
    ['path', { d: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z' }],
  ],
  'shield-alert': [
    ['path', { d: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z' }],
    ['path', { d: 'M12 8v4' }],
    ['path', { d: 'M12 16h.01' }],
  ],
  'shield-check': [
    ['path', { d: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z' }],
    ['path', { d: 'm9 12 2 2 4-4' }],
  ],
  'arrow-right': [
    ['path', { d: 'M5 12h14' }],
    ['path', { d: 'm12 5 7 7-7 7' }],
  ],
  'arrow-up-right': [
    ['path', { d: 'M7 17 17 7' }],
    ['path', { d: 'M7 7h10v10' }],
  ],
  'external-link': [
    ['path', { d: 'M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6' }],
    ['polyline', { points: '15 3 21 3 21 9' }],
    ['line', { x1: '10', y1: '14', x2: '21', y2: '3' }],
  ],
  zap: [
    ['polygon', { points: '13 2 3 14 12 14 11 22 21 10 12 10 13 2' }],
  ],
  'file-text': [
    ['path', { d: 'M14.5 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7.5L14.5 2z' }],
    ['polyline', { points: '14 2 14 8 20 8' }],
    ['line', { x1: '16', y1: '13', x2: '8', y2: '13' }],
    ['line', { x1: '16', y1: '17', x2: '8', y2: '17' }],
    ['line', { x1: '10', y1: '9', x2: '8', y2: '9' }],
  ],
  mail: [
    ['rect', { width: '20', height: '16', x: '2', y: '4', rx: '2' }],
    ['path', { d: 'm22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7' }],
  ],
  globe: [
    ['circle', { cx: '12', cy: '12', r: '10' }],
    ['line', { x1: '2', y1: '12', x2: '22', y2: '12' }],
    ['path', { d: 'M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z' }],
  ],
  mic: [
    ['path', { d: 'M12 2a3 3 0 0 0-3 3v7a3 3 0 0 0 6 0V5a3 3 0 0 0-3-3Z' }],
    ['path', { d: 'M19 10v2a7 7 0 0 1-14 0v-2' }],
    ['line', { x1: '12', y1: '19', x2: '12', y2: '22' }],
  ],
  lock: [
    ['rect', { width: '18', height: '11', x: '3', y: '11', rx: '2', ry: '2' }],
    ['path', { d: 'M7 11V7a5 5 0 0 1 10 0v4' }],
  ],
  'alert-triangle': [
    ['path', { d: 'm21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z' }],
    ['line', { x1: '12', y1: '9', x2: '12', y2: '13' }],
    ['line', { x1: '12', y1: '17', x2: '12.01', y2: '17' }],
  ],
  check: [
    ['polyline', { points: '20 6 9 17 4 12' }],
  ],
  x: [
    ['line', { x1: '18', y1: '6', x2: '6', y2: '18' }],
    ['line', { x1: '6', y1: '6', x2: '18', y2: '18' }],
  ],
  plus: [
    ['line', { x1: '12', y1: '5', x2: '12', y2: '19' }],
    ['line', { x1: '5', y1: '12', x2: '19', y2: '12' }],
  ],
  'refresh-cw': [
    ['path', { d: 'M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8' }],
    ['path', { d: 'M21 3v5h-5' }],
    ['path', { d: 'M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16' }],
    ['path', { d: 'M8 16H3v5' }],
  ],
  upload: [
    ['path', { d: 'M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4' }],
    ['polyline', { points: '17 8 12 3 7 8' }],
    ['line', { x1: '12', y1: '3', x2: '12', y2: '15' }],
  ],
  download: [
    ['path', { d: 'M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4' }],
    ['polyline', { points: '7 10 12 15 17 10' }],
    ['line', { x1: '12', y1: '15', x2: '12', y2: '3' }],
  ],
  copy: [
    ['rect', { width: '14', height: '14', x: '8', y: '8', rx: '2', ry: '2' }],
    ['path', { d: 'M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2' }],
  ],
  calendar: [
    ['rect', { width: '18', height: '18', x: '3', y: '4', rx: '2', ry: '2' }],
    ['line', { x1: '16', y1: '2', x2: '16', y2: '6' }],
    ['line', { x1: '8', y1: '2', x2: '8', y2: '6' }],
    ['line', { x1: '3', y1: '10', x2: '21', y2: '10' }],
  ],
  activity: [
    ['polyline', { points: '22 12 18 12 15 21 9 3 6 12 2 12' }],
  ],
  eye: [
    ['path', { d: 'M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z' }],
    ['circle', { cx: '12', cy: '12', r: '3' }],
  ],
  'chevron-down': [
    ['polyline', { points: '6 9 12 15 18 9' }],
  ],
  play: [
    ['polygon', { points: '5 3 19 12 5 21 5 3' }],
  ],
  pause: [
    ['rect', { width: '4', height: '16', x: '6', y: '4' }],
    ['rect', { width: '4', height: '16', x: '14', y: '4' }],
  ],
  octagon: [
    ['polygon', { points: '7.86 2 16.14 2 22 7.86 22 16.14 16.14 22 7.86 22 2 16.14 2 7.86 7.86 2' }],
  ],
  sliders: [
    ['line', { x1: '4', y1: '21', x2: '4', y2: '14' }],
    ['line', { x1: '4', y1: '10', x2: '4', y2: '3' }],
    ['line', { x1: '12', y1: '21', x2: '12', y2: '12' }],
    ['line', { x1: '12', y1: '8', x2: '12', y2: '3' }],
    ['line', { x1: '20', y1: '21', x2: '20', y2: '16' }],
    ['line', { x1: '20', y1: '12', x2: '20', y2: '3' }],
    ['line', { x1: '1', y1: '14', x2: '7', y2: '14' }],
    ['line', { x1: '9', y1: '8', x2: '15', y2: '8' }],
    ['line', { x1: '17', y1: '16', x2: '23', y2: '16' }],
  ],
  link: [
    ['path', { d: 'M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71' }],
    ['path', { d: 'M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71' }],
  ],
  sun: [
    ['circle', { cx: '12', cy: '12', r: '4' }],
    ['path', { d: 'M12 2v2' }],
    ['path', { d: 'M12 20v2' }],
    ['path', { d: 'm4.93 4.93 1.41 1.41' }],
    ['path', { d: 'm17.66 17.66 1.41 1.41' }],
    ['path', { d: 'M2 12h2' }],
    ['path', { d: 'M20 12h2' }],
    ['path', { d: 'm6.34 17.66-1.41 1.41' }],
    ['path', { d: 'm19.07 4.93-1.41 1.41' }],
  ],
  moon: [
    ['path', { d: 'M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z' }],
  ],
  search: [
    ['circle', { cx: '11', cy: '11', r: '8' }],
    ['line', { x1: '21', y1: '21', x2: '16.65', y2: '16.65' }],
  ],
  sparkles: [
    ['path', { d: 'm12 3-1.912 5.813a2 2 0 0 1-1.275 1.275L3 12l5.813 1.912a2 2 0 0 1 1.275 1.275L12 21l1.912-5.813a2 2 0 0 1 1.275-1.275L21 12l-5.813-1.912a2 2 0 0 1-1.275-1.275L12 3Z' }],
  ],
  'book-open': [
    ['path', { d: 'M2 3h6a4 4 0 0 1 4 4v14a3 3 0 0 0-3-3H2z' }],
    ['path', { d: 'M22 3h-6a4 4 0 0 0-4 4v14a3 3 0 0 1 3-3h7z' }],
  ],
  compass: [
    ['circle', { cx: '12', cy: '12', r: '10' }],
    ['polygon', { points: '16.24 7.76 14.12 14.12 7.76 16.24 9.88 9.88 16.24 7.76' }],
  ],
  'git-branch': [
    ['line', { x1: '6', y1: '3', x2: '6', y2: '15' }],
    ['circle', { cx: '18', cy: '6', r: '3' }],
    ['circle', { cx: '6', cy: '18', r: '3' }],
    ['path', { d: 'M18 9a9 9 0 0 1-9 9' }],
  ],
  'git-commit': [
    ['circle', { cx: '12', cy: '12', r: '3' }],
    ['line', { x1: '3', y1: '12', x2: '9', y2: '12' }],
    ['line', { x1: '15', y1: '12', x2: '21', y2: '12' }],
  ],
  'help-circle': [
    ['circle', { cx: '12', cy: '12', r: '10' }],
    ['path', { d: 'M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3' }],
    ['line', { x1: '12', y1: '17', x2: '12.01', y2: '17' }],
  ],
  'panel-left': [
    ['rect', { width: '18', height: '18', x: '3', y: '3', rx: '2' }],
    ['line', { x1: '9', y1: '3', x2: '9', y2: '21' }],
  ],
  'zoom-in': [
    ['circle', { cx: '11', cy: '11', r: '8' }],
    ['line', { x1: '21', y1: '21', x2: '16.65', y2: '16.65' }],
    ['line', { x1: '11', y1: '8', x2: '11', y2: '14' }],
    ['line', { x1: '8', y1: '11', x2: '14', y2: '11' }],
  ],
  'zoom-out': [
    ['circle', { cx: '11', cy: '11', r: '8' }],
    ['line', { x1: '21', y1: '21', x2: '16.65', y2: '16.65' }],
    ['line', { x1: '8', y1: '11', x2: '14', y2: '11' }],
  ],
  'chevron-left': [
    ['polyline', { points: '15 18 9 12 15 6' }],
  ],
  'chevron-right': [
    ['polyline', { points: '9 18 15 12 9 6' }],
  ],
};

/**
 * Create an inline SVG icon via `document.createElementNS`.
 * @param {string} name
 * @param {number} [size]
 * @param {string} [className]
 * @returns {SVGElement}
 */
export function icon(name, size = 16, className = '') {
  const shapes = ICON_DEFS[name] || ICON_DEFS.shield;
  const children = shapes.map(([tag, attrs]) => svgEl(tag, attrs));
  return svgEl(
    'svg',
    {
      width: size,
      height: size,
      viewBox: '0 0 24 24',
      fill: 'none',
      stroke: 'currentColor',
      'stroke-width': '2.1',
      'stroke-linecap': 'round',
      'stroke-linejoin': 'round',
      'aria-hidden': 'true',
      class: className ? `ls-icon ${className}` : 'ls-icon',
    },
    children
  );
}

/**
 * Return the beveled squircle modality icon element for an artifact modality.
 * @param {string} modality - 'pdf' | 'email' | 'webpage' | 'transcript'
 * @returns {HTMLElement}
 */
export function modalitySquircle(modality) {
  const norm = String(modality || 'pdf').toLowerCase();
  const map = {
    pdf: { ic: 'file-text', cls: 'mod-pdf', label: 'PDF' },
    email: { ic: 'mail', cls: 'mod-email', label: 'EML' },
    webpage: { ic: 'globe', cls: 'mod-webpage', label: 'WEB' },
    transcript: { ic: 'mic', cls: 'mod-transcript', label: 'TXT' },
  };
  const cfg = map[norm] || map.pdf;
  return el(
    'div',
    {
      className: `ic-squircle ${cfg.cls}`,
      title: `Modality: ${cfg.label}`,
    },
    [icon(cfg.ic, 17)]
  );
}

// All paths use the same 24-unit grid. Only trusted UI strings enter SVG markup.
const paths = {
  overview:'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
  events:'M2 12h5l3-9 4 18 3-9h5',
  incidents:'M3 7a2 2 0 012-2h4l2 2h8a2 2 0 012 2v9a2 2 0 01-2 2H5a2 2 0 01-2-2Z M3 10h18',
  investigate:'M17 10a7 7 0 11-14 0 7 7 0 0114 0 M15 15l6 6 M7 10h6 M10 7v6',
  search:'M17 10a7 7 0 11-14 0 7 7 0 0114 0 M15 15l6 6',
  sources:'M3 4h18v6H3z M3 14h18v6H3z M7 7h.1 M7 17h.1',
  guide:'M12 6Q7 3 2 5v14q5-2 10 1 5-3 10-1V5q-5-2-10 1v14',
  out:'M10 4H4v16h6 M9 12h12l-4-4 M21 12l-4 4',
  panel:'M3 5a1 1 0 011-1h16a1 1 0 011 1v14a1 1 0 01-1 1H4a1 1 0 01-1-1Z M9 4v16',
  menu:'M3 6h18 M3 12h18 M3 18h18',
  alert:'M10.4 4a1.9 1.9 0 013.2 0l8 14a1.8 1.8 0 01-1.6 2.6H4A1.8 1.8 0 012.4 18Z M12 10v4 M12 17h.01',
  critical:'M8 2h8l6 6v8l-6 6H8l-6-6V8Z M12 7v6 M12 17h.01',
  logs:'M12 3 2 8l10 5 10-5Z M2 12l10 5 10-5 M2 16l10 5 10-5',
  arrow:'M4 12h16 M14 6l6 6-6 6', right:'m9 6 6 6-6 6', left:'m15 6-6 6 6 6',
  down:'m6 9 6 6 6-6', plus:'M5 12h14 M12 5v14', close:'M6 6l12 12 M18 6 6 18',
  refresh:'M20 10a8.3 8.3 0 00-14-4L3 9 M3 4v5h5 M4 14a8.3 8.3 0 0014 4l3-3 M21 20v-5h-5',
  collect:'M12 3v12 M7 10l5 5 5-5 M4 15v4a1 1 0 001 1h14a1 1 0 001-1v-4',
  clock:'M21 12a9 9 0 11-18 0 9 9 0 0118 0 M12 7v5l3 2',
  check:'m4 12 5 5L20 6', copy:'M9 9h12v12H9Z M15 5V3H3v12h2',
  key:'M14 14a6 6 0 11-4-4L21 0.9V6h-3v3h-3Z M7 17h.1',
  eye:'M2 12Q12-4 22 12 12 28 2 12Z M15 12a3 3 0 11-6 0 3 3 0 016 0',
  hide:'M3 3l18 18 M9 5q7-2 13 7l-3 4 M5 8l-3 4q6 9 13 7',
  lock:'M5 10h14v11H5z M8 10V7a4 4 0 018 0v3 M12 14v3',
  fingerprint:'M4 7a10 10 0 0116 0 M2 12a10 10 0 01.4-2 M22 12v3 M3 17c2-2 1-4 3-8a7 7 0 0113 3v6 M6 20c3-4 1-12 6-12s4 7 5 13 M9 22c3-4 1-10 3-10s0 5 2 10',
  filter:'M3 6h5m4 0h9 M3 12h11m4 0h3 M3 18h3m4 0h11 M8 4v4h4V4z M14 10v4h4v-4z M6 16v4h4v-4z',
  external:'M6 18 18 6 M7 6h11v11',
  info:'M21 12a9 9 0 11-18 0 9 9 0 0118 0 M12 11v5 M12 8h.01'
};

export const icon = name => `<svg aria-hidden="true" class="icon" viewBox="0 0 24 24"><path d="${paths[name]}"/></svg>`;
export const el = id => document.getElementById(id);
export function node(tag, css = '', value = '') {
  const item = document.createElement(tag);
  item.className = css;
  item.textContent = value ?? '—';
  return item;
}
export const number = n => n == null ? '—' : n.toLocaleString('en-US');
export const title = s => s ? s[0].toUpperCase() + s.slice(1).toLowerCase().replaceAll('_',' ') : 'Unknown';
export const clock = t => new Date(t).toLocaleTimeString('en-GB');
export const date = t => new Date(t).toLocaleDateString('en-US', {month:'short', day:'numeric'});
export const stamp = t => t ? date(t) + ', ' + clock(t) : '—';
export const route = id => 'incident.html?id=' + encodeURIComponent(id);
export function badge(value) {
  return node('span', 'severity ' + (value || 'unknown').toLowerCase(), title(value));
}
export function empty(label, hint = '', symbol = 'search') {
  const pane = node('div','empty');
  pane.innerHTML = icon(symbol);
  pane.append(node('strong','',label));
  if (hint) pane.append(node('span','',hint));
  return pane;
}
export function table(headings, rows) {
  const grid = node('table');
  const header = grid.createTHead().insertRow();
  for (const name of headings) {
    const th = node('th','',name);
    th.scope = 'col';
    header.append(th);
  }
  const body = grid.createTBody();
  for (const {cells, css, open} of rows) {
    const row = body.insertRow();
    if (css) row.className = css;
    cells.forEach((value,i) => {
      const cell = row.insertCell();
      cell.dataset.label = headings[i];
      cell.append(value);
    });
    if (open) {
      row.classList.add('clickable');
      row.onclick = e => {
        if (!e.target.closest('a,button') && !window.getSelection().toString()) open();
      };
    }
  }
  const wrapper = node('div','table-wrap');
  wrapper.append(grid);
  return wrapper;
}

export function selectOptions(select, values, placeholder) {
  const previous = select.value;
  select.replaceChildren(new Option(placeholder,''),
    ...values.map(v => new Option(v.label, v.value)));
  if (values.some(v => v.value === previous)) select.value = previous;
}
export function toast(message, error = false) {
  const item = node('div', 'toast' + (error ? ' error' : ''));
  item.innerHTML = icon(error ? 'alert' : 'check');
  item.append(node('span','',message));
  el('notices').replaceChildren(item);
  setTimeout(() => item.remove(), error ? 6500 : 3200);
}

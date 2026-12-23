import { el, icon, node, number, stamp, date, clock, title, empty } from './ui.js';

export function metric(label, value, hint, symbol, tone = '', href = '') {
  const box = node(href ? 'a' : 'article', 'panel metric ' + tone);
  if (href) box.href = href;
  box.innerHTML = '<div class="metric-icon">' + icon(symbol) + '</div>';
  box.append(node('span','',label),node('strong','',number(value)),node('small','',hint));
  return box;
}

let events = [];
let initial = true;
const plot = el('plot');
const range = el('range');
const levels = ['critical','high','medium','low','info'];

function distribution(rows) {
  const target = el('breakdown');
  const ring = node('div','ring');
  const legend = node('ul','legend');
  let offset = 0;
  const slices = [];
  for (const level of levels) {
    const count = rows.filter(e => e.severity.toLowerCase() === level).length;
    const size = rows.length ? count / rows.length * 100 : 0;
    if (count) {
      const end = offset + size;
      const gap = size === 100 ? 0 : Math.min(size*.15,.45);
      slices.push('var(--' + level + ') ' + offset + '% ' + (end-gap) + '%',
                  'var(--card) ' + (end-gap) + '% ' + end + '%');
      offset = end;
    }
    const row = node('li',level);
    row.append(node('span','severity',title(level)), node('b','',number(count)),
               node('small','',Math.round(size) + '%'));
    legend.append(row);
  }
  if (slices.length) ring.style.background = 'conic-gradient(' + slices.join(',') + ')';
  const inner = node('div');
  inner.append(node('strong','',number(rows.length)),node('small','','Events'));
  ring.append(inner);
  target.replaceChildren(ring,legend);
  el('dist-caption').textContent = 'Event severity · ' + range.selectedOptions[0].textContent;
}

function render() {
  if (!plot.clientWidth) return;
  const minutes = Number(range.value);
  const duration = minutes*60000;
  const count = minutes === 10 ? 30 : minutes === 60 ? 30 : minutes === 1440 ? 48 : 42;
  const step = duration / count;
  const newest = events.length ? Date.parse(events[0].timestamp) : Date.now();
  const end = newest + 1;
  const start = end-duration;
  const rows = events.filter(e => Date.parse(e.timestamp)>=start);
  distribution(rows);
  if (!rows.length) {
    el('chart-caption').textContent = '';
    plot.replaceChildren(empty('No activity yet','Collect logs to see event trends.','events'));
    return;
  }
  const bins = Array(count).fill(0);
  rows.forEach(e => bins[Math.floor((Date.parse(e.timestamp)-start)/step)]++);
  el('chart-caption').textContent = number(rows.length) + ' events · Ending ' + stamp(newest)
    + (events.length === 500 ? ' · Latest 500 records' : '');
  const maxCount = Math.max(...bins);
  const max = Math.max(4, Math.ceil(maxCount/4)*4);
  const w = plot.clientWidth, h = plot.clientHeight;
  const left = 30, right = w-13, top = 12, bottom = h-29;
  const x = i => left+(right-left)*i/(count-1);
  const y = n => bottom - (bottom-top)*n/max;
  const points = bins.map((n,i) => [x(i),y(n)]);
  // Horizontal tangents keep each segment inside the observed range.
  let line = 'M' + points[0];
  for (let i=1; i<points.length; i++) {
    const [a,b] = points[i-1], [c,d] = points[i], t=(c-a)*.36;
    line += ` C${a+t},${b} ${c-t},${d} ${c},${d}`;
  }
  let axes = '';
  for (let i=0; i<=4; i++) {
    const tick = i*max/4, yy = y(tick);
    axes += `<text x="0" y="${yy+4}">${tick}</text><path d="M${left} ${yy}H${right}" stroke="var(--line)" stroke-dasharray="3 4"/>`;
  }
  const ticks = w < 440 ? 3 : 5;
  for (let i=0; i<=ticks; i++) {
    const time = start + duration*i/ticks;
    const label = minutes > 1440 ? date(time) : clock(time).slice(0,5);
    axes += `<text x="${x(i/ticks*(count-1))}" y="${h-4}" text-anchor="${i===0?'start':i===ticks?'end':'middle'}">${label}</text>`;
  }
  const peak = bins.indexOf(maxCount);
  plot.innerHTML = `<svg width="${w}" height="${h}" aria-hidden="true">
    <defs><linearGradient id="wash" x2="0" y2="1"><stop stop-color="#f07838" stop-opacity=".24"/><stop offset="1" stop-color="#f07838" stop-opacity=".01"/></linearGradient></defs>
    ${axes}
    <path fill="url(#wash)" d="${line} L${right} ${bottom} H${left} Z"/>
    <path stroke="var(--accent)" stroke-width="2.3" fill="none" stroke-linecap="round" d="${line}"/>
    <line stroke="var(--muted)" stroke-dasharray="3 3" y1="${top}" y2="${bottom}" visibility="hidden"/>
    <circle r="4" fill="var(--accent)" stroke="var(--card)" stroke-width="2" cx="${x(peak)}" cy="${y(maxCount)}"/>
  </svg><div class="tip" hidden></div>`;
  plot.tabIndex = 0;
  plot.setAttribute('role','group');
  plot.setAttribute('aria-label',`Event activity. Peak of ${maxCount} events. Use arrow keys to inspect time intervals.`);
  const tooltip = plot.querySelector('.tip'), marker = plot.querySelector('circle'), guide = plot.querySelector('line');
  tooltip.setAttribute('aria-live','polite');
  let index = peak;
  function focus(i, show = true) {
    index = Math.min(count-1,Math.max(0,i));
    const [a,b] = points[index];
    marker.setAttribute('cx',a);
    marker.setAttribute('cy',b);
    guide.setAttribute('visibility',show?'visible':'hidden');
    guide.setAttribute('x1',a);
    guide.setAttribute('x2',a);
    tooltip.hidden = !show;
    tooltip.textContent = stamp(start+step*index) + ' · ' + bins[index] + ' events';
    tooltip.style.left = Math.min(w-tooltip.offsetWidth,Math.max(0,a-tooltip.offsetWidth/2))+'px';
    tooltip.style.top = (b<45 ? b+14 : b-40)+'px';
  }
  plot.onpointermove = e => focus(Math.round((e.clientX-plot.getBoundingClientRect().left-left)/(right-left)*(count-1)));
  plot.onpointerleave = plot.onblur = () => focus(peak,false);
  plot.onfocus = () => focus(peak);
  plot.onkeydown = e => {
    if (['ArrowLeft','ArrowRight'].includes(e.key)) {
      e.preventDefault();
      focus(index+(e.key === 'ArrowRight' ? 1 : -1));
    }
  };
}
range.onchange = () => { initial = false; render(); };
new ResizeObserver(render).observe(plot);
export function charts(rows) {
  events = rows;
  if (initial && rows.length) {
    const span = (Date.parse(rows[0].timestamp)-Date.parse(rows.at(-1).timestamp))/60000;
    range.value = String([10,60,1440,10080].find(n=>n>=span) || 10080);
    initial = false;
  }
  render();
}

import { api, start, page, perform, refresh } from './workspace.js';
import { el, node, title, badge, number, stamp, clock, date, route, table, empty, toast, selectOptions, icon } from './ui.js';
import { metric, charts } from './charts.js';

const views = {
  overview: ['overview','Security overview','Monitor Linux activity and review incidents across your workspace.'],
  live: ['events','Live events','Search the latest 500 matching records. Times are shown in your local time zone.'],
  active: ['incidents','Incidents','Review open investigations and manage pending responses.'],
  resolved: ['incidents','Incidents','Revisit completed reviews and verified response actions.'],
  sources: ['sources','System monitoring','Check collection status, local system activity and reporting hosts.']
};
let view, monitor, sessions = [], events = [], results = [];
let paused = false, index = 0, searchTimer, searchRequest;
const size = 20;
const filters = ['severity','type','host'];
const query = () => el('event-search').value.trim();

function navigate() {
  const hash = location.hash.slice(1);
  view = Object.hasOwn(views,hash) ? hash : 'overview';
  const [id, heading, intro] = views[view];
  page(id);
  el('page-title').textContent = heading;
  el('intro').textContent = intro;
  el('overview').hidden = view !== 'overview';
  el('cases').hidden = !['overview','active','resolved'].includes(view);
  el('events').hidden = !['overview','live'].includes(view);
  el('sources').hidden = view !== 'sources';
  el('view-all').hidden = view !== 'overview';
  el('pause').hidden = el('filters').hidden = el('pagination').hidden = view !== 'live';
  el('events-title').textContent = view === 'live' ? 'Log explorer' : 'Recent events';
  el('active-tab').classList.toggle('selected', view !== 'resolved');
  el('resolved-tab').classList.toggle('selected',view === 'resolved');
  if (view !== 'live') setPause(false);
  index = 0;
  if (monitor) render();
  window.scrollTo(0,0);
}
function setPause(value) {
  paused = value;
  el('pause').textContent = paused ? 'Resume updates' : 'Pause updates';
  el('pause').setAttribute('aria-pressed',paused);
}
el('pause').onclick = () => {
  setPause(!paused);
  if (!paused) refresh();
};
function details(e) {
  el('event-detail').replaceChildren();
  const fields = {
    'Event ID':e.id, Time:new Date(e.timestamp).toLocaleString(), 'Event type':title(e.event_type),
    Severity:title(e.severity), Host:e.host, 'Source IP':e.source_ip, User:e.username,
    Source:e.source, Description:e.detail
  };
  for (const [name,value] of Object.entries(fields)) {
    el('event-detail').append(node('dt','',name),node('dd','mono',value));
  }
  el('trace').hidden = !e.source_ip;
  el('trace').onclick = () => { el('event').close(); openTarget(e.source_ip); };
  el('event').showModal();
}
function eventRow(e) {
  const button = node('button','event-type',title(e.event_type));
  button.onclick = () => details(e);
  const time = node('time','mono',clock(e.timestamp));
  time.dateTime = e.timestamp;
  time.title = new Date(e.timestamp).toLocaleString();
  time.prepend(node('span','day',date(e.timestamp)+' '));
  const more = node('span','');
  more.innerHTML = icon('right');
  const detail = node('span',view === 'live' ? 'mono detail' : 'detail',
    [e.detail,e.username].filter(Boolean).join(' · '));
  return {cells:[time,button,node('span','mono',e.host),node('span','mono',e.source_ip),
                 badge(e.severity),detail,more],open:()=>details(e)};
}
function renderEvents() {
  const live = view === 'live';
  const filtered = live ? results.filter(e => (!el('severity').value || e.severity === el('severity').value)
    && (!el('type').value || e.event_type === el('type').value) && (!el('host').value || e.host === el('host').value)) : results;
  const total = filtered.length;
  index = Math.min(index,Math.max(0,Math.ceil(total/size)-1));
  const first = index*size;
  const subset = live ? filtered.slice(first,first+size) : filtered.slice(0,6);
  el('recent').replaceChildren(total ?
    table(['Timestamp','Event type','Source host','Source IP','Severity','Description',''],subset.map(eventRow)) :
    empty(monitor.events ? 'No matching events' : 'No security events yet',
      monitor.events ? 'Try a different search or clear your filters.' : 'Collect logs to check your configured sources.','events'));
  el('page-info').textContent = total ? (first+1)+'–'+Math.min(total,first+size)+' of '+number(total) : '0 events';
  el('prev-page').disabled = !index;
  el('next-page').disabled = first+size >= total;
}
function options() {
  for (const [name,prop,placeholder] of [['severity','severity','All severities'],['type','event_type','All types'],['host','host','All hosts']]) {
    const unique = [...new Set([...events,...results].map(e=>e[prop]).filter(Boolean))].sort();
    selectOptions(el(name),unique.map(v=>({value:v,label:name==='host'?v:title(v)})),placeholder);
  }
}
async function search() {
  searchRequest?.abort();
  const request = searchRequest = new AbortController();
  const term = query();
  el('recent').setAttribute('aria-busy','true');
  try {
    const rows = term ? await api('events?limit=500&q='+encodeURIComponent(term),null,null,request.signal) : events;
    if (request !== searchRequest || term !== query()) return;
    results = rows;
    options();
    renderEvents();
  } catch (error) {
    if (!request.signal.aborted) toast(error.message,true);
  } finally {
    if (request === searchRequest) el('recent').removeAttribute('aria-busy');
  }
}
el('event-search').oninput = () => {
  index=0;
  clearTimeout(searchTimer);
  searchTimer = setTimeout(search,230);
};
for (const field of filters) el(field).onchange = () => { index=0; renderEvents(); };
el('clear').onclick = () => {
  for (const field of [...filters,'event-search']) el(field).value = '';
  index=0;
  search();
};
el('prev-page').onclick = () => {index--; renderEvents();};
el('next-page').onclick = () => {index++; renderEvents();};

function renderCases() {
  const resolved = view === 'resolved';
  const term = el('search-input').value.trim().toLowerCase();
  const sort = el('sort-select').value;
  const rows = sessions.filter(s => resolved === (s.status === 'resolved') &&
    [s.incident_id,s.incident_type,s.target_ip,s.host,s.risk_level].join(' ').toLowerCase().includes(term));
  rows.sort((a,b) => sort === 'id' ? a.incident_id.localeCompare(b.incident_id) :
    sort === 'recent' ? Date.parse(b.updated_at)-Date.parse(a.updated_at) : (b.risk_score?.score ?? -1)-(a.risk_score?.score ?? -1));
  const records = rows.map(s => {
    const open = () => location.assign(route(s.incident_id));
    const button = node('button','quiet',resolved ? 'View report' : 'Open');
    button.insertAdjacentHTML('beforeend',icon('arrow'));
    button.onclick = open;
    return {css:'tilt-card',open,cells:[node('span','mono',s.incident_id),s.incident_type,
      node('span','mono',s.target_ip || s.host),badge(s.risk_level),number(s.risk_score?.score),
      title(s.approval_state?.status || s.status),node('time','mono',stamp(s.updated_at)),button]};
  });
  el('incident-grid').replaceChildren(records.length ?
    table(['Incident ID','Incident','Target','Severity','Risk','Status','Last updated',''],records) :
    empty(term ? 'No matching incidents' : resolved ? 'No resolved incidents' : 'No active incidents',
      term ? 'Try a different incident ID, host or address.' : 'Investigations will appear here as you review activity.', 'incidents'));
}
el('search-input').oninput = renderCases;
el('sort-select').onchange = renderCases;

function render() {
  const active = sessions.filter(s=>s.status==='active');
  const scores = active.map(s=>s.risk_score?.score).filter(Number.isFinite);
  const critical = active.filter(s=>s.risk_level==='CRITICAL').length;
  const hosts = new Map();
  for (const e of events) {
    if (!e.host) continue;
    if (!hosts.has(e.host)) hosts.set(e.host,{time:e.timestamp,count:0});
    hosts.get(e.host).count++;
  }
  const sources = monitor.sources;
  const hostHint = 'In latest ' + number(events.length) + ' events';
  if (view==='overview') {
    el('metrics').replaceChildren(
      metric('Total events',monitor.events,'All collected records','events','accent','#live'),
      metric('Active incidents',active.length,number(sessions.length-active.length)+' resolved','incidents','medium','#active'),
      metric('Critical incidents',critical,scores.length ? 'Avg. active risk '+Math.round(scores.reduce((a,b)=>a+b,0)/scores.length)+'/100' : 'No active scores','critical','critical','#active'),
      metric('Observed hosts',hosts.size,hostHint,'sources','success','#sources')
    );
    charts(events);
  }
  if (view==='sources') {
    const activity = monitor.activity;
    el('machine').replaceChildren(
      metric('Log sources',sources.length,'Configured at last collection','logs','accent'),
      metric('Processes',activity?.processes,'Local Linux host','events','success'),
      metric('Established TCP',activity?.tcp_established,'Local connections','sources','info'),
      metric('Firewall',title(monitor.mode),'Response mode','lock','medium')
    );
    el('source-table').replaceChildren(sources.length ? table(['Source','Status','Last check','Events added'],
      sources.map(s=>({cells:[node('code','',s.name),badge(s.state),stamp(s.checked_at),number(s.added)]}))) :
      empty('No sources checked','Collect logs to see source health.','sources'));
    el('host-table').replaceChildren(hosts.size ? table(['Host','Events','Last seen',''],[...hosts].map(([name,h])=>{
      const button = node('button','quiet','Show events');
      button.onclick = () => {
        el('clear').click();
        el('host').value = name;
        location.hash='live';
      };
      return {cells:[node('code','',name),number(h.count),stamp(h.time),button]};
    })) : empty('No observed hosts','Hostnames come from collected events.','sources'));
  }
  if (!el('cases').hidden) renderCases();
  if (!el('events').hidden) {
    options();
    renderEvents();
  }
}
function openTarget(ip='') {
  el('target-error').textContent='';
  el('new-target').value=ip;
  el('target').showModal();
  el('new-target').focus();
}
el('new').onclick = () => openTarget();
el('investigate-form').onsubmit = e => {
  e.preventDefault();
  perform(e.submitter,async () => {
    const report = await api('investigate',{query:'Review collected events',target_ip:el('new-target').value.trim()});
    location.assign(route(report.incident_id));
  },el('target-error'));
};
el('ingest').onclick = () => perform(el('ingest'),async () => {
  const data = await api('logs/ingest',{});
  const failed = data.sources.filter(s=>!['ok','more'].includes(s.state));
  if (failed.length) toast('Check system monitoring. '+failed.length+' sources unavailable.',true);
  else toast('Collection complete · '+number(data.sources.reduce((n,s)=>n+s.added,0))+' events added');
  await refresh();
});
window.addEventListener('hashchange',navigate);
navigate();
start(async m => {
  const term = query();
  const [cases,latest,matching] = await Promise.all([api('sessions'),api('events?limit=500'),
    term ? api('events?limit=500&q='+encodeURIComponent(term)) : null]);
  return () => {
    monitor=m;
    sessions=cases;
    events=latest;
    if (query()===term) results=matching || latest;
    render();
  };
},()=>!paused);

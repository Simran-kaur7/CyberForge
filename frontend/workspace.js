'use strict';
const byId = id => document.getElementById(id);
const set = (id, value) => { byId(id).textContent = value ?? '—'; };
const stamp = value => value ? new Date(value).toLocaleString() : '—';
const dashboard = !!byId('incident-grid');
const iid = new URLSearchParams(location.search).get('id');
const openReport = id => { location.href = 'incident.html?id=' + encodeURIComponent(id); };
let busy = false, current = null, requestedAction, signedIn = false;

function element(tag, value, css = '') {
  const node = document.createElement(tag);
  node.className = css;
  node.textContent = value;
  return node;
}

async function api(path, body, key) {
  const headers = {'X-CyberForge':'dashboard'};
  if (key) headers.Authorization = 'Bearer ' + key;
  if (body) headers['Content-Type'] = 'application/json';
  const response = await fetch('/api/' + path, {
    headers, method: body ? 'POST' : 'GET', body: JSON.stringify(body)
  });
  const data = await response.json().catch(() => null);
  if (!response.ok) {
    if ([401,403].includes(response.status) || (!signedIn && response.status === 503)) {
      signedIn = false;
      if (!byId('login').open) byId('login').showModal();
    }
    throw Error(data?.detail || 'API unavailable. Refresh to check the latest state.');
  }
  return data;
}

function eventLine(e) {
  return [stamp(e.timestamp), e.host, e.username, e.source_ip, e.event_type, e.detail, e.source]
    .filter(Boolean).join(' · ');
}

function list(id, nodes, empty) {
  byId(id).replaceChildren(...(nodes.length ? nodes : [element('li', empty)]));
}

function previous(id, rows) {
  list(id, rows.filter(r => r.status === 'resolved').map(r => {
    const row = element('li', r.incident_id + ' · ' + (r.target_ip || r.host));
    const button = element('button', 'View report', 'reopen-btn');
    button.onclick = () => openReport(r.incident_id);
    row.append(element('span', 'Resolved', 'status-resolved'), button);
    return row;
  }), 'No resolved incidents');
}

async function recent() {
  const events = await api('events?limit=12&q=' + encodeURIComponent(byId('event-search').value));
  list('recent', events.map(e => element('li', eventLine(e))), 'No matching events');
}

async function overview(rows, monitor) {
  const active = rows.filter(r => r.status === 'active');
  const scores = active.map(r => r.risk_score?.score).filter(Number.isFinite);
  set('stat-risk', scores.length ? Math.round(scores.reduce((x,y) => x+y,0)/scores.length) : '—');
  set('stat-open', active.length);
  set('stat-resolved', rows.length - active.length);
  set('resolved-count', (rows.length - active.length) + ' resolved');
  set('stat-events', monitor.events);
  byId('sources').replaceChildren(...monitor.sources.map(s =>
    element('span', s.name + ' · ' + s.state + ' · +' + s.added + ' · ' + stamp(s.checked_at),
            s.state === 'ok' ? 'good' : 'warning')));
  if (!monitor.sources.length) set('sources','Collect logs to check configured sources.');
  if (monitor.activity) {
    const {processes, tcp_established} = monitor.activity;
    byId('sources').append(element('span','Local processes ' + (processes ?? 'unavailable') +
      ' · Established TCP connections ' + (tcp_established ?? 'unavailable')));
  }
  byId('incident-grid').replaceChildren(...active.map(r => {
    const card = element('article','','tilt-card');
    const description = [r.incident_type, r.host, r.target_ip].filter(Boolean).join(' · ');
    Object.assign(card.dataset, {id:r.incident_id, desc:description, risk:r.risk_score?.score ?? -1,
                                 created:Date.parse(r.updated_at)});
    const button = element('button','Open investigation →','btn btn-open');
    button.onclick = () => openReport(r.incident_id);
    card.append(element('div',r.approval_state?.status || 'Active incident','eyebrow'),
      element('div',r.incident_id,'inc-id'),element('p',description,'inc-desc'),
      element('span',r.risk_level + ' ' + (r.risk_score?.score ?? ''),'risk-badge risk-'+r.risk_level.toLowerCase()),
      element('div',stamp(r.updated_at),'meta'),button);
    return card;
  }));
  previous('resolved-list',rows);
  rebindControls();
  set('empty-state',active.length ? 'No incidents match your search.' : 'No open incidents.');
  await recent();
}

function renderReport(report, firewall) {
  current = report;
  const a = report.approval_state;
  const score = report.risk_score;
  const rule = firewall.rules.find(r => r.target_ip === report.target_ip);
  const pending = a?.status === 'pending';
  const uncertain = ['approved','uncertain'].includes(a?.status);
  set('incident-id',report.incident_id);
  set('breadcrumb-id',report.incident_id);
  set('incident-desc',report.incident_type + ' · ' + report.status + ' · revision ' + report.revision);
  set('stat-source',report.target_ip);
  set('stat-host',report.host);
  set('stat-seen',stamp(report.evidence[0]?.timestamp));
  set('stat-events',report.evidence.length);
  set('stat-firewall',uncertain ? 'Verification required' : rule ? 'Block recorded' : 'No recorded block');
  byId('target-input').value = report.target_ip || '';
  byId('target-input').readOnly = true;
  byId('target-input').placeholder = report.host || 'Host activity';
  set('header-risk-badge',report.risk_level);
  byId('header-risk-badge').className = 'risk-badge risk-' + report.risk_level.toLowerCase();
  set('summary',report.summary);
  byId('model').hidden = !report.ai_summary;
  set('model','AI commentary · unverified · ' + (report.ai_summary || ''));
  set('gauge-value',score?.score);
  byId('gauge-arc').style.strokeDashoffset = 490 * (1 - (score?.score || 0)/100);
  set('risk-note',score ? report.risk_level + ' · capped at 100' : 'Unassessed');
  list('explain-list',Object.values(score?.breakdown || {}).filter(x => x.points)
    .map(x => element('li','+' + x.points + ' · ' + x.reason,'explain-item explain-item-head')), 'No scored indicators');
  byId('evidence-panel').replaceChildren(...report.evidence.map(e => element('div',eventLine(e),'log-line')));
  if (!report.evidence.length) set('evidence-panel','No matching events');
  list('timeline',report.timeline.map(h => {
    const row = element('li','','done');
    row.append(element('div',h.stage + ' · ' + h.message,'t-title'),
               element('div',stamp(h.at) + ' · ' + h.actor,'t-desc'));
    return row;
  }), 'No recorded activity');
  requestedAction = rule ? 'UNBLOCK' : 'BLOCK';
  set('recommend',pending || uncertain ? [a.action,a.target_ip,a.mode,'requested by '+a.requested_by].join(' · ')
    : rule ? 'A block was recorded in ' + firewall.mode + '.' : report.recommendation);
  byId('request').hidden = pending || uncertain || (rule ? rule.session_id !== report.id :
                           !report.requires_approval || report.status !== 'active');
  set('request','Request ' + requestedAction.toLowerCase() + ' · ' + firewall.mode);
  byId('verify').hidden = !uncertain;
  byId('resolve').hidden = pending || uncertain || report.status !== 'active';
  byId('copy-button').disabled = false;
  set('decision-result',a ? [a.action,a.status,a.analyst,a.result].filter(Boolean).join(' · ') : '');
}

async function refresh() {
  const monitor = await api('monitor');
  signedIn = true;
  byId('logout').hidden = false;
  set('mode',monitor.mode.toUpperCase());
  const rows = await api('sessions');
  if (dashboard) return overview(rows,monitor);
  previous('prev-investigated',rows);
  if (iid) renderReport(await api('incidents/' + encodeURIComponent(iid)),await api('firewall'));
}

async function perform(fn) {
  if (busy) return;
  busy = true;
  const controls = Array.from(document.querySelectorAll('button:not(:disabled)'));
  controls.forEach(button => { button.disabled = true; });
  document.body.setAttribute('aria-busy','true');
  set('notice','');
  try {
    await fn();
  } catch(error) {
    if (byId('login').open) set('login-error',error.message);
    else set('notice',error.message + ' Refresh to check the latest state.');
  } finally {
    controls.forEach(button => { button.disabled = false; });
    if (current) {
      const a = current.approval_state;
      byId('approve-button').disabled = a?.status !== 'pending' || a.mode.toUpperCase() !== byId('mode').textContent;
      byId('reject-button').disabled = a?.status !== 'pending';
      byId('investigate-button').disabled = ['approved','uncertain'].includes(a?.status);
    }
    document.body.removeAttribute('aria-busy');
    busy = false;
  }
}

byId('login').oncancel = e => e.preventDefault();
byId('signin').onsubmit = e => {
  e.preventDefault();
  perform(async () => {
    const key = byId('key').value.trim();
    byId('key').value = '';
    await api('login',{},key);
    await refresh();
    byId('login').close();
  });
};
byId('logout').onclick = () => perform(async () => {
  await api('logout',{});
  location.replace('/');
});

async function review(target) {
  const body = {query:'Review collected events'};
  if (iid && !dashboard) body.incident_id = iid;
  else body.target_ip = target.trim();
  const report = await api('investigate',body);
  if (iid && !dashboard) await refresh();
  else openReport(report.incident_id);
}

if (dashboard) {
  byId('ingest').onclick = () => perform(async () => {
    set('ingest','Collecting…');
    try { await api('logs/ingest',{}); await refresh(); }
    finally { set('ingest','Collect logs'); }
  });
  byId('investigate-form').onsubmit = e => {
    e.preventDefault();
    perform(() => review(byId('new-target').value));
  };
  byId('event-search').onchange = () => perform(recent);
} else {
  byId('investigate-button').onclick = () => perform(() => review(byId('target-input').value));
  byId('resolve').onclick = () => perform(async () => {
    await api('incidents/' + encodeURIComponent(iid) + '/resolve?revision=' + current.revision,{});
    await refresh();
  });
  document.addEventListener('keydown', e => {
    if (e.key.toLowerCase() === 'i' && !e.ctrlKey && !e.altKey && e.target.tagName !== 'INPUT'
        && !byId('login').open) byId('investigate-button').click();
  });
  for (const [id,route] of Object.entries({request:'request','approve-button':'approve','reject-button':'reject',verify:'verify'})) {
    byId(id).onclick = () => perform(async () => {
      const body = {session_id:current.id};
      if (route === 'request') Object.assign(body,{action:requestedAction,revision:current.revision});
      else body.action_id = current.approval_state.action_id;
      if (route === 'approve' && !confirm('Approve ' + current.approval_state.action + ' for ' +
          current.target_ip + ' in ' + current.approval_state.mode + '?')) return;
      await api('approvals/' + route,body);
      await refresh();
    });
  }
  byId('copy-button').onclick = () => perform(async () => {
    await navigator.clipboard.writeText(JSON.stringify({incident:current.incident_id,summary:current.summary,
      timeline:current.timeline, actions:current.actions},null,2));
    set('notice','Audit summary copied.');
  });
}
perform(refresh);
setInterval(() => {
  if (signedIn && !document.hidden && document.activeElement.tagName !== 'INPUT') perform(refresh);
}, 20000);

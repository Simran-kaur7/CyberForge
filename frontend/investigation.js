import { api, start, page, refresh, perform } from './workspace.js';
import { el, node, title, stamp, route, table, badge, toast, empty } from './ui.js';

const iid = new URLSearchParams(location.search).get('id');
const path = 'incidents/' + encodeURIComponent(iid);
let current, requestedAction;
page('investigate');

function renderReport(report, firewall) {
  current = report;
  const a = report.approval_state;
  const score = report.risk_score;
  const rule = firewall.rules.find(r => r.target_ip === report.target_ip);
  const pending = a?.status === 'pending';
  const uncertain = ['approved','uncertain'].includes(a?.status);
  el('report').hidden = el('copy-button').hidden = false;
  el('incident-id').textContent = report.incident_type;
  el('incident-desc').replaceChildren(node('code','',iid),'  ·  '+title(report.status)+'  ·  Revision '+report.revision);
  const input = el('target-input');
  input.value = report.target_ip || '';
  input.readOnly = true;
  input.placeholder = report.host || 'Host activity';
  el('investigate-button').disabled = uncertain;
  el('facts').replaceChildren();
  const fields = [
    ['Source IP',report.target_ip,'stat-source'],['Affected host',report.host,'stat-host'],
    ['First seen',stamp(report.evidence[0]?.timestamp),'stat-seen'],
    ['Severity',badge(report.risk_level),'header-risk-badge'],
    ['Firewall',uncertain ? 'Verification required' : rule ? 'Block recorded' : 'No recorded block','stat-firewall']
  ];
  for (const [label,value,id] of fields) {
    const pair = node('div');
    const data = node('dd',id !== 'stat-firewall' ? 'mono' : '');
    data.id = id;
    data.append(value ?? '—');
    pair.append(node('dt','',label),data);
    el('facts').append(pair);
  }
  const suffix = report.findings.join(' ');
  el('summary').textContent = suffix && report.summary.endsWith(suffix)
    ? report.summary.slice(0,-suffix.length).trim() : report.summary;
  el('findings').replaceChildren(...report.findings.map(f=>node('li','',f)));
  el('model').hidden = !report.ai_summary;
  el('model').replaceChildren(node('strong','','AI commentary · Unverified'),node('p','',report.ai_summary));
  el('risk').replaceChildren(node('strong','',score?.score ?? '—'),node('span','','/ 100'),badge(report.risk_level));
  const meter = node('div','meter');
  const fill = node('div',report.risk_level.toLowerCase());
  fill.style.width = (score?.score || 0)+'%';
  meter.append(fill);
  el('risk').append(meter);
  const factors = Object.values(score?.breakdown || {}).filter(x=>x.points).map(item=>{
    const li = node('li','',item.reason);
    li.append(node('b','','+'+item.points));
    return li;
  });
  el('explain-list').replaceChildren(...(factors.length ? factors :
    [node('li','',score ? 'No scored indicators' : 'Risk unassessed')]));
  el('evidence-count').textContent = report.evidence.length+' events';
  el('evidence-panel').replaceChildren(report.evidence.length ? table(['Time','Event','Details'],report.evidence.map(e=>{
    const description = node('div','',e.detail);
    description.append(node('small','mono',[e.source,e.host,e.username,e.source_ip].filter(Boolean).join(' · ')));
    return {css:'log-line',cells:[node('time','mono',stamp(e.timestamp)),title(e.event_type),description]};
  })) : empty('No evidence','No collected events match this investigation.'));
  el('timeline').replaceChildren(...report.timeline.map(h=>{
    const row = node('li');
    row.append(node('strong','',title(h.stage)),node('small','mono',stamp(h.at)+' · '+h.actor),node('p','',h.message));
    return row;
  }));
  requestedAction = rule ? 'UNBLOCK' : 'BLOCK';
  el('recommend').textContent = pending || uncertain ?
    [a.action,a.target_ip,a.mode,'requested by '+a.requested_by].join(' · ') :
    rule ? 'A block is recorded in '+firewall.mode+'.' : report.recommendation;
  el('request').hidden = pending || uncertain || (rule ? rule.session_id !== report.id :
    !report.requires_approval || report.status !== 'active');
  el('request').textContent = 'Request '+requestedAction.toLowerCase()+' · '+firewall.mode;
  el('verify').hidden = !uncertain;
  el('decisions').hidden = !pending;
  el('approve-button').disabled = !pending || a.mode !== firewall.mode;
  el('reject-button').disabled = !pending;
  el('resolve').hidden = pending || uncertain || report.status !== 'active';
  el('decision-result').textContent = a ? [a.action,a.status,a.analyst,a.result].filter(Boolean).join(' · ') : '';
}

el('review').onsubmit = e => {
  e.preventDefault();
  perform(el('investigate-button'),async () => {
    const body = {query:'Review collected events'};
    if (iid) body.incident_id = iid;
    else body.target_ip = el('target-input').value.trim();
    const report = await api('investigate',body);
    if (!iid) location.assign(route(report.incident_id));
    else {
      await refresh();
      toast('Investigation updated');
    }
  });
};
document.addEventListener('keydown',e=>{
  if (e.key.toLowerCase()==='i' && !e.ctrlKey && !e.altKey && !e.metaKey && !e.repeat &&
      !e.target.matches('input,select,textarea') && !el('login').open) el('investigate-button').click();
});
el('resolve').onclick = () => perform(el('resolve'),async () => {
  await api(path+'/resolve?revision='+current.revision,{});
  await refresh();
  toast('Review closed without firewall changes');
});
for (const [id,operation] of Object.entries({request:'request','approve-button':'approve','reject-button':'reject',verify:'verify'})) {
  el(id).onclick = () => perform(el(id),async () => {
    const body = {session_id:current.id};
    const action = current.approval_state;
    if (operation==='request') Object.assign(body,{action:requestedAction,revision:current.revision});
    else body.action_id=action.action_id;
    if (operation==='approve' && !confirm('Approve '+action.action+' for '+action.target_ip+' in '+action.mode+'?')) return;
    const decision = await api('approvals/'+operation,body);
    await refresh();
    toast(title(decision.status)+' · '+(decision.result || 'Awaiting analyst decision'),
      ['uncertain','failed'].includes(decision.status));
  });
}
el('copy-button').onclick = () => perform(el('copy-button'),async () => {
  await navigator.clipboard.writeText(JSON.stringify({incident:current.incident_id,summary:current.summary,
    timeline:current.timeline, actions:current.actions},null,2));
  toast('Audit summary copied');
});
start(async () => {
  const [rows, report, firewall] = await Promise.all([api('sessions'),iid && api(path),iid && api('firewall')]);
  return () => {
    const previous = rows.filter(s=>s.status==='resolved').map(s=>{
      const link = node('a','link mono',s.incident_id);
      link.href = route(s.incident_id);
      return {cells:[link,s.incident_type,s.target_ip || s.host || '—',badge(s.risk_level),stamp(s.updated_at)],
        open:()=>location.assign(link.href)};
    });
    el('prev-investigated').replaceChildren(previous.length ?
      table(['Incident ID','Incident','Target','Severity','Updated'],previous) :
      empty('No resolved incidents','Completed reviews will appear here.','incidents'));
    if (report) renderReport(report,firewall);
  };
});

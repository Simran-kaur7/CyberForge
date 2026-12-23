import { page } from './workspace.js';
import { el, node, icon } from './ui.js';
page('guide');
const steps = [
  ['events','Monitor activity','Select Collect logs on the overview to read configured sources. Live events shows recent activity and lets you filter by host, type and severity.','Check System monitoring for missing files or denied access.'],
  ['incidents','Open an incident','Choose an active incident to see its host, source IP, risk and response status. You can also start a review by entering an IP address in Investigations.','Reinvestigating a case supersedes pending approval requests.'],
  ['logs','Correlate signals','CyberForge groups activity by time, host and source address. It considers account matches before linking local activity to a recent SSH session.','Events that occur close together can have different causes.'],
  ['search','Review evidence','Read the evidence in time order. Check the account, source and timestamp of each observation against the investigation summary.','Optional AI commentary is unverified. Check it against the evidence.'],
  ['alert','Assess risk','The risk assessment lists the points contributed by each indicator. Scores start at low, reach medium at 30, high at 60 and critical at 80.','An unassessed score means the investigation lacks evidence.'],
  ['lock','Decide on a response','For an eligible incident, request a block. Review the address and firewall mode before approving or rejecting. Closing a review makes no firewall changes.','An analyst must authorize each block and each removal separately.'],
  ['check','Verify containment','Check the response result. A completed action records the verified rule state. If execution was interrupted, use Verify outcome to check without repeating the change.','The simulation mode only changes local simulation data.'],
  ['clock','Review the timeline','The timeline records investigation revisions, analyst decisions and response results. Use Copy audit summary to keep a record in an approved location.','Find past investigations in the Resolved tab of Incidents.']
];
let current = 0;
function show(i) {
  current = i;
  const [symbol,label,text,hint] = steps[i];
  el('steps').querySelectorAll('button').forEach((b,n)=>b.setAttribute('aria-current',i===n?'step':'false'));
  el('progress-count').textContent = 'Step '+(i+1)+' of '+steps.length;
  document.querySelector('progress').value=i+1;
  el('lesson').innerHTML = icon(symbol);
  el('lesson').append(node('h2','',label),node('p','',text),node('p','callout',hint));
  el('prev').disabled=!current;
  el('next').innerHTML = (current===steps.length-1 ? 'Back to overview' : 'Next') + icon('arrow');
}
steps.forEach((step,i)=>{
  const button = node('button','quiet',step[1]);
  button.prepend(node('span','',String(i+1).padStart(2,'0')));
  button.onclick = () => show(i);
  el('steps').append(button);
});
el('next').onclick = () => current===steps.length-1 ? location.assign('index.html') : show(current+1);
el('prev').onclick = () => show(current-1);
document.onkeydown = e=>{
  if (e.altKey || e.ctrlKey || e.metaKey) return;
  if (e.key==='ArrowRight' && current<steps.length-1) show(current+1);
  if (e.key==='ArrowLeft' && current>0) show(current-1);
};
show(0);

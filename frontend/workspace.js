import { el, icon, clock, title, toast } from './ui.js';

const links = [
  ['overview', 'Overview', 'index.html'],
  ['events', 'Live events', 'index.html#live'],
  ['incidents', 'Incidents', 'index.html#active'],
  ['investigate', 'Investigations', 'incident.html'],
  ['sources', 'System monitoring', 'index.html#sources'],
  ['guide', 'Operator guide', 'tutorial.html']
];
const brand = '<a class="brand" href="index.html"><img src="mark.svg" alt="">CyberForge</a>';
const nav = ([id, name, url]) => `<a href="${url}" data-nav="${id}" title="${name}" aria-label="${name}">${icon(id)}<span>${name}</span></a>`;

document.body.insertAdjacentHTML('afterbegin', `
  <a class="skip" href="#main">Skip to content</a>
  <div id="shade"></div>
  <aside id="rail" aria-label="Sidebar">
    ${brand}
    <nav aria-label="Primary">
      <small>Workspace</small>${links.slice(0,4).map(nav).join('')}
      <small>System</small>${nav(links[4])}
    </nav>
    <div class="bottom">
      ${nav(links[5])}
      <div id="identity" hidden>
        <span id="avatar"></span>
        <div><strong id="analyst"></strong><small>Signed in</small></div>
        <button class="square quiet" id="logout" aria-label="Sign out" title="Sign out">${icon('out')}</button>
      </div>
    </div>
  </aside>
  <header id="bar">
    <button class="quiet square" id="collapse" aria-label="Toggle navigation" aria-controls="rail">${icon('panel')}</button>
    <div class="crumb"><span>Workspace</span>${icon('right')}<strong id="crumb"></strong></div>
    <div class="sync" hidden>
      <a id="status" href="index.html#sources"></a>
      <span id="synced"></span>
      <button id="refresh" class="quiet square" title="Refresh data" aria-label="Refresh data">${icon('refresh')}</button>
    </div>
  </header>
  <div id="notices" role="status"></div>
  <dialog id="login" aria-labelledby="login-title" autofocus>
    <div class="gate">
      <header>${brand}<a href="tutorial.html">${icon('guide')} Operator guide ${icon('external')}</a></header>
      <canvas aria-hidden="true"></canvas>
      <form id="signin">
        <div class="finger">${icon('fingerprint')}</div>
        <h1 id="login-title" tabindex="-1">Analyst sign-in</h1>
        <p>Enter your API key to access the workspace.</p>
        <label for="key">API key</label>
        <div class="secret">${icon('key')}<input id="key" type="password" required autocomplete="current-password" placeholder="Enter your API key">
          <span class="visibility"><input id="reveal" type="checkbox" aria-label="Show API key"><span>${icon('eye')}</span></span>
        </div>
        <div role="alert" id="login-error"></div>
        <button type="submit" class="primary">Sign in ${icon('arrow')}</button>
        <details><summary>Where do I find my API key? ${icon('down')}</summary>
        <p>Use the analyst key assigned by your administrator. For a local setup, check <code>CYBERFORGE_API_KEY</code> in your private <code>.env</code> file.</p></details>
      </form>
      <footer>${icon('lock')} Authorized access only</footer>
    </div>
  </dialog>`);

document.querySelectorAll('[data-icon]').forEach(item => item.insertAdjacentHTML('afterbegin', icon(item.dataset.icon)));
document.querySelectorAll('[data-close]').forEach(button => button.onclick = () => button.closest('dialog').close());
const mobile = matchMedia('(max-width: 800px)');
function railState(show = false) {
  const account = mobile.matches ? document.querySelector('.sync') : el('identity');
  if (el('logout').parentElement !== account) account.append(el('logout'));
  document.body.classList.toggle('nav-open', show);
  const expanded = mobile.matches ? show : !document.body.classList.contains('compact');
  el('collapse').setAttribute('aria-expanded',expanded);
  el('rail').inert = mobile.matches && !show;
  el('main').inert = mobile.matches && show;
  if (show) el('rail').querySelector('a').focus();
}
document.body.classList.toggle('compact',localStorage.getItem('compact') === '1');
railState();
mobile.onchange = () => railState();
el('collapse').onclick = () => {
  if (mobile.matches) return railState(true);
  localStorage.setItem('compact',document.body.classList.toggle('compact') ? '1' : '0');
  railState();
};
el('shade').onclick = () => railState();
el('rail').onclick = e => { if (e.target.closest('a')) railState(); };
document.addEventListener('keydown', e => {
  if (e.key === 'Escape' && document.body.classList.contains('nav-open')) {
    railState();
    el('collapse').focus();
  }
});

export function page(id) {
  const name = links.find(link => link[0] === id)[1];
  document.title = name + ' · CyberForge';
  el('crumb').textContent = name;
  document.querySelectorAll('[data-nav]').forEach(a => {
    if (a.dataset.nav === id) a.setAttribute('aria-current','page');
    else a.removeAttribute('aria-current');
  });
}

let signedIn = false, pending = false, updating = false, cycle = 0;
let loadPage, canPoll;
function signInPrompt(message) {
  signedIn = false;
  if (!el('login').open) {
    document.querySelectorAll('dialog[open]').forEach(d => d.close());
    el('login').showModal();
    el('login-title').focus({preventScroll:true});
    import('./terrain.js').then(m => m.paint());
  }
  el('login-error').textContent = message;
}
export async function api(path, body, key, signal) {
  const headers = {'X-CyberForge':'dashboard'};
  if (key) headers.Authorization = 'Bearer ' + key;
  if (body) headers['Content-Type'] = 'application/json';
  const response = await fetch('/api/' + path, {
    headers, method: body ? 'POST' : 'GET', body: JSON.stringify(body), signal
  });
  const data = await response.json().catch(() => null);
  if (!response.ok) {
    if ([401,403].includes(response.status) || (!signedIn && response.status === 503)) {
      signInPrompt(key || response.status === 503 ? data?.detail : signedIn ? 'Session expired. Sign in again.' : '');
    }
    throw Error(data?.detail || 'API unavailable. Refresh to check the latest state.');
  }
  return data;
}

function monitorStatus(monitor) {
  const sources = monitor.sources;
  const attention = sources.some(s => !['ok','more'].includes(s.state));
  const last = sources[0]?.checked_at;
  const recent = last && Date.now() - Date.parse(last) < 90000;
  const status = el('status');
  status.className = attention ? 'warning' : recent ? 'online' : '';
  status.textContent = attention ? 'Check sources' : recent ? 'Monitoring active' :
    last ? 'Last collection ' + clock(last) : 'Awaiting logs';
  status.title = 'View log sources · ' + title(monitor.mode) + ' firewall';
  el('synced').textContent = 'Updated ' + clock(Date.now());
}

export async function refresh() {
  const version = ++cycle;
  updating = true;
  el('refresh').classList.add('spinning');
  try {
    const monitor = await api('monitor');
    if (version !== cycle) return;
    signedIn = true;
    const render = await loadPage(monitor);
    if (version !== cycle || !signedIn) return;
    render();
    monitorStatus(monitor);
    const user = sessionStorage.getItem('actor') || 'Workspace';
    el('analyst').textContent = user;
    el('avatar').textContent = user.slice(0,2).toUpperCase();
    el('identity').hidden = false;
    document.querySelector('.sync').hidden = false;
    el('main').classList.remove('loading');
    el('main').removeAttribute('aria-busy');
  } catch (error) {
    if (version !== cycle || el('login').open && !signedIn) return;
    el('status').textContent = 'Refresh failed';
    el('status').className = 'warning';
    if (el('login').open) el('login-error').textContent = error.message;
    else {
      document.querySelector('.sync').hidden = false;
      toast(error.message,true);
    }
  } finally {
    if (version === cycle) {
      updating = false;
      el('refresh').classList.remove('spinning');
    }
  }
}

// Keep the clicked control disabled until the server's current state is visible.
export async function perform(button, action, feedback) {
  if (pending) return;
  pending = true;
  if (feedback) feedback.textContent = '';
  button.disabled = true;
  button.classList.add('busy');
  try {
    await action();
  } catch (error) {
    if (feedback && !el('login').open) feedback.textContent = error.message;
    else if (!el('login').open) toast(error.message, true);
    else if (!el('login-error').textContent) el('login-error').textContent = error.message;
  } finally {
    button.classList.remove('busy');
    button.disabled = false;
    pending = false;
  }
}

el('login').oncancel = e => e.preventDefault();
el('reveal').onchange = () => {
  const visible = el('reveal').checked;
  el('key').type = visible ? 'text' : 'password';
  el('reveal').nextElementSibling.innerHTML = icon(visible ? 'hide' : 'eye');
};
el('signin').onsubmit = e => {
  e.preventDefault();
  perform(el('signin').querySelector('[type=submit]'),async () => {
    const key = el('key').value.trim();
    if (!key) return;
    el('key').value = '';
    if (el('reveal').checked) el('reveal').click();
    const user = await api('login', {}, key);
    sessionStorage.setItem('actor',user.analyst);
    el('login-error').textContent = '';
    el('login').close();
    await refresh();
  });
};
el('logout').onclick = () => perform(el('logout'),async () => {
  await api('logout',{});
  sessionStorage.removeItem('actor');
  location.replace('index.html');
});
el('refresh').onclick = () => { if (!updating && !pending) refresh(); };
export function start(load, polling = () => true) {
  loadPage = load;
  canPoll = polling;
  el('main').classList.add('loading');
  el('main').setAttribute('aria-busy','true');
  refresh();
  setInterval(() => {
    if (signedIn && !document.hidden && !pending && !updating && canPoll() &&
        !document.querySelector('dialog[open]') && !document.activeElement.matches('input,select')) refresh();
  },20000);
}

'use strict';
/* Launcher interface. Talks to the main process only through window.hbg
   (see preload.js). All text built from data goes through esc(). */
(function () {
  const view = document.getElementById('view');
  const S = { app: null, docker: null, options: null, install: null, pollTimer: null, advanced: {}, settings: null };

  const esc = (s) => String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  const ask = (name, ...args) => window.hbg.request(name, ...args);

  let toastTimer = null;
  function toast(text) {
    const el = document.getElementById('toast');
    el.textContent = text;
    el.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove('show'), 2600);
  }

  function render(html) {
    clearInterval(S.pollTimer);
    S.pollTimer = null;
    view.innerHTML = '<div class="wrap">' + html + '</div>';
    view.scrollTop = 0;
    const focus = view.querySelector('[autofocus]');
    if (focus) focus.focus();
  }

  function fail(error, target) {
    const box = document.getElementById(target || 'msg');
    if (box) box.innerHTML = '<div class="note err"><b>That did not work</b>' + esc(error.message || error) + '</div>';
    else toast(error.message || String(error));
  }

  // ── Welcome ───────────────────────────────────────────────────────────────
  function showWelcome() {
    document.getElementById('switch-mode').hidden = true;
    render(
      '<h1>How do you want to use Hunting Bad Guys?</h1>'
      + '<p class="lede">You can change this later. A server holds the cases and does the scanning; everyone else connects to it.</p>'
      + '<div class="choices">'
      + '<button class="choice" data-go="server" autofocus><span class="kicker">Host</span><b>Run a server on this computer</b>'
      + '<span>Sets up everything here so you, and your team if you want, can investigate from this machine.</span>'
      + '<small>Needs Docker and about 6 GB of free disk space.</small></button>'
      + '<button class="choice" data-go="client"><span class="kicker">Join</span><b>Connect to a server</b>'
      + '<span>Someone already runs a server. Enter the address they gave you and sign in.</span>'
      + '<small>Nothing else to install.</small></button>'
      + '</div>'
      + (S.app && S.app.shortcutOffer ? '<div class="note ok" id="shortcut-offer"><b>Want an icon on your desktop?</b>'
        + 'The app is already in your applications menu, and the command <span class="mono">huntingbadguys</span> starts it from a terminal.'
        + '<div class="actions"><button class="btn small primary" data-act="shortcut">Add a desktop shortcut</button>'
        + '<button class="btn small" data-act="shortcut-dismiss">No thanks</button></div></div>' : ''),
    );
  }

  // ── Server: Docker check ──────────────────────────────────────────────────
  const DOCKER_TEXT = {
    missing: ['Docker is not installed', 'The server runs inside Docker, a free tool that keeps the scanner, the database and their tools in one place. Install it, then come back and check again.'],
    'no-compose': ['Docker is too old', 'This Docker installation has no "docker compose" command. Update Docker, then check again.'],
    stopped: ['Docker is installed but not running', 'Start Docker and wait until it reports that it is running, then check again.'],
    permission: ['Docker refuses this account', 'Your user is not allowed to use Docker. On Linux, add it to the docker group (sudo usermod -aG docker $USER), sign out and back in, then check again.'],
    error: ['Docker did not answer', 'Docker is installed but returned an error. Restart it, then check again.'],
  };

  async function showDocker() {
    render(steps(0) + '<h1>Checking Docker</h1><p>Looking for Docker on this computer.</p>');
    try { S.docker = await ask('docker:detect'); } catch (e) { S.docker = { state: 'error', detail: e.message }; }
    const d = S.docker;
    if (d.state === 'ready') { showOptions(); return; }
    const [title, body] = DOCKER_TEXT[d.state] || DOCKER_TEXT.error;
    const canStart = d.state === 'stopped' && S.app.platform !== 'linux';
    render(
      steps(0) + '<h1>' + esc(title) + '</h1><p class="lede">' + esc(body) + '</p>'
      + (d.detail ? '<p class="mono selectable">' + esc(d.detail) + '</p>' : '')
      + '<div class="actions">'
      + (canStart ? '<button class="btn primary" data-act="docker-start">Start Docker</button>' : '')
      + (d.state === 'missing' || d.state === 'no-compose' ? '<button class="btn primary" data-act="docker-help">How to install Docker</button>' : '')
      + '<button class="btn" data-act="docker-check">Check again</button>'
      + '<button class="btn" data-go="welcome">Back</button></div><div id="msg"></div>',
    );
  }

  function steps(active) {
    const names = ['Docker', 'Access', 'Install', 'Ready'];
    return '<div class="steps">' + names.map((n, i) =>
      '<span class="' + (i < active ? 'done' : i === active ? 'on' : '') + '">' + (i + 1) + ' ' + n + '</span>').join('') + '</div>';
  }

  // ── Server: options ───────────────────────────────────────────────────────
  function showOptions() {
    const a = S.app;
    const o = S.options || { exposure: a.lanAddress ? 'lan' : 'local', port: a.suggestedPort, adminUser: 'admin', domain: '', email: '' };
    S.options = o;
    const opt = (value, title, text) =>
      '<label class="option"><input type="radio" name="exposure" value="' + value + '"' + (o.exposure === value ? ' checked' : '') + '>'
      + '<div><b>' + title + '</b><span>' + text + '</span></div></label>';
    render(
      steps(1) + '<h1>Who should be able to connect?</h1>'
      + '<div class="options" id="exposure">'
      + opt('local', 'Only this computer', 'Nobody else can reach the server. Good for working alone.')
      + (a.lanAddress ? opt('lan', 'People on my network', 'Teammates on the same network connect to <span class="mono">' + esc(a.lanAddress) + '</span>. Traffic is not encrypted inside the network.') : '')
      + opt('domain', 'The internet, with my domain name', 'For a machine reachable from outside. Uses HTTPS with an automatic certificate; the domain must already point to this machine and ports 80 and 443 must be open.')
      + '</div>'
      + '<div class="row"><div class="field" id="port-f"><label for="port">Port</label><input type="number" id="port" min="1024" max="65535" value="' + esc(o.port) + '">'
      + '<small>The number at the end of the address. The suggested one is free.</small></div>'
      + '<div class="field" id="domain-f"><label for="domain">Domain name</label><input type="text" id="domain" placeholder="hunt.example.com" value="' + esc(o.domain) + '" spellcheck="false">'
      + '<small>Without https:// in front.</small></div>'
      + '<div class="field"><label for="admin">Administrator name</label><input type="text" id="admin" value="' + esc(o.adminUser) + '" maxlength="32" spellcheck="false">'
      + '<small>A strong password is generated for you.</small></div></div>'
      + '<p><button class="link" data-act="advanced-install">Advanced settings</button> '
      + (Object.keys(S.advanced).length ? '<b>' + Object.keys(S.advanced).length + ' changed</b>' : 'Optional: outbound proxy, single sign-on, email, AI assistant, limits.') + '</p>'
      + '<div class="actions"><button class="btn primary" data-act="install">Install the server</button><button class="btn" data-go="welcome">Back</button></div>'
      + '<div id="msg"></div>',
    );
    syncExposure();
  }

  function syncExposure() {
    const picked = (view.querySelector('input[name=exposure]:checked') || {}).value;
    const domain = picked === 'domain';
    const p = document.getElementById('port-f'), d = document.getElementById('domain-f');
    if (p) p.hidden = domain;
    if (d) d.hidden = !domain;
  }

  function readOptions() {
    return {
      exposure: (view.querySelector('input[name=exposure]:checked') || {}).value || 'local',
      port: Number(document.getElementById('port').value),
      adminUser: document.getElementById('admin').value.trim(),
      domain: document.getElementById('domain').value.trim(),
      email: '',
      advanced: S.advanced,
    };
  }

  // ── Server: install ───────────────────────────────────────────────────────
  const STAGE = { download: 'Downloading the server', start: 'Starting the services', wait: 'Waiting for the application', done: 'Ready' };

  async function runInstall() {
    S.options = readOptions();
    render(
      steps(2) + '<h1 id="stage">Preparing</h1>'
      + '<p>The first download is large (about 4.7 GB) and can take a while. You can leave this window open and do something else.</p>'
      + '<div class="log selectable" id="log"></div><div id="msg"></div>',
    );
    try {
      S.install = await ask('server:install', S.options);
      S.app = await ask('app:state');
      showCredentials();
    } catch (e) {
      fail(e);
      const msg = document.getElementById('msg');
      if (msg) msg.insertAdjacentHTML('beforeend', '<div class="actions"><button class="btn primary" data-act="options">Back to the settings</button></div>');
    }
  }

  function onProgress(p) {
    const stage = document.getElementById('stage'), log = document.getElementById('log');
    if (stage && STAGE[p.stage]) stage.textContent = STAGE[p.stage];
    if (log && p.line) {
      log.textContent += p.line + '\n';
      // Keep the log bounded: pulls print thousands of progress lines.
      if (log.textContent.length > 20000) log.textContent = log.textContent.slice(-12000);
      log.scrollTop = log.scrollHeight;
    }
  }

  function kvRow(label, value, copy) {
    return '<dt>' + esc(label) + '</dt><dd>' + esc(value) + '</dd><dd>'
      + (copy ? '<button class="btn small" data-act="copy" data-text="' + esc(value) + '">Copy</button>' : '') + '</dd>';
  }

  function showCredentials() {
    const r = S.install;
    render(
      steps(3) + '<h1>Your server is running</h1>'
      + '<div class="note ok"><b>Save these now</b>The administrator password is shown here'
      + (r.credentialsKept ? ' and can be shown again from the dashboard on this computer.' : ' only once: this system cannot store it safely.') + '</div>'
      + '<dl class="kv">'
      + kvRow('Address', r.server.publicUrl, true)
      + kvRow('Administrator', r.credentials.adminUser, true)
      + kvRow('Password', r.credentials.adminPassword, true)
      + kvRow('Invite code', r.credentials.inviteCode, true)
      + '</dl>'
      + (r.reachable === false ? unreachableNote(r.server.publicUrl) : '')
      + '<p>Teammates install this app, choose <b>Connect to a server</b> and enter the address. They create their account with the invite code, or you create it for them in the admin console.</p>'
      + '<div class="actions"><button class="btn primary" data-act="open-server" autofocus>Open the app</button><button class="btn" data-go="dashboard">Go to the dashboard</button></div>',
    );
  }

  function unreachableNote(url) {
    return '<div class="note"><b>The server runs, but this computer cannot open ' + esc(url) + ' yet</b>'
      + 'Check that the domain name points to this machine and that ports 80 and 443 are open to the internet. '
      + 'The certificate is requested as soon as the address is reachable. If the address works from another network, you can ignore this.</div>';
  }

  // ── Server: advanced settings ─────────────────────────────────────────────
  /* where: "install" keeps the changes for the coming install, "server"
     writes them to the running server and restarts it. */
  async function showSettings(where) {
    let list;
    try { list = await ask('server:settings'); } catch (e) { fail(e); return; }
    if (where === 'install') {
      list = list.map((item) => (Object.prototype.hasOwnProperty.call(S.advanced, item.key) ? { ...item, value: S.advanced[item.key] } : item));
      for (const key of Object.keys(S.advanced)) {
        if (!list.some((item) => item.key === key)) list.push({ key, value: S.advanced[key], default: '', help: 'Added by you.', group: 'Other', secret: false });
      }
    }
    S.settings = { where, initial: Object.fromEntries(list.map((item) => [item.key, item.value])) };
    const groups = [];
    for (const item of list) {
      let group = groups.find((g) => g.name === item.group);
      if (!group) { group = { name: item.group, items: [] }; groups.push(group); }
      group.items.push(item);
    }
    const field = (item) =>
      '<div class="field setting" data-search="' + esc((item.key + ' ' + item.help).toLowerCase()) + '">'
      + '<label for="s-' + esc(item.key) + '">' + esc(item.key) + '</label>'
      + '<input type="' + (item.secret ? 'password' : 'text') + '" id="s-' + esc(item.key) + '" data-key="' + esc(item.key) + '" value="' + esc(item.value) + '" spellcheck="false" autocomplete="off">'
      + '<small>' + esc(item.help) + (item.default && item.default.length < 60 ? ' Default: ' + esc(item.default) : '') + '</small></div>';
    render(
      '<h1>Advanced settings</h1>'
      + '<p class="lede">Optional. Every setting has a working default; change only what you need. '
      + (where === 'server' ? 'Saving restarts the server, which takes about a minute.' : 'They are applied when the server is installed and can be changed later from the dashboard.') + '</p>'
      + '<div class="field"><label for="s-filter">Find a setting</label><input type="text" id="s-filter" placeholder="proxy, smtp, oidc, llm ..." spellcheck="false" autocomplete="off"></div>'
      + groups.map((g, i) => '<details class="group"' + (i === 0 ? ' open' : '') + '><summary>' + esc(g.name) + '<span>' + g.items.length + '</span></summary>'
        + g.items.map(field).join('') + '</details>').join('')
      + '<details class="group"><summary>Add another variable<span>HUNTER_*</span></summary>'
      + '<div class="row"><div class="field"><label for="s-new-key">Name</label><input type="text" id="s-new-key" placeholder="HUNTER_..." spellcheck="false" autocomplete="off"></div>'
      + '<div class="field"><label for="s-new-value">Value</label><input type="text" id="s-new-value" spellcheck="false" autocomplete="off"></div></div>'
      + '<small>For an application setting that is not listed above. Access, ports, passwords and the image are managed by the app and cannot be set here.</small></details>'
      + '<div class="actions"><button class="btn primary" data-act="settings-save">' + (where === 'server' ? 'Save and restart the server' : 'Use these settings') + '</button>'
      + '<button class="btn" data-act="settings-back">Back</button></div><div id="msg"></div>',
    );
  }

  function changedSettings() {
    const changed = {};
    for (const input of view.querySelectorAll('input[data-key]')) {
      if (input.value !== S.settings.initial[input.dataset.key]) changed[input.dataset.key] = input.value;
    }
    const key = document.getElementById('s-new-key').value.trim().toUpperCase();
    if (key) changed[key] = document.getElementById('s-new-value').value;
    return changed;
  }

  function filterSettings(text) {
    const needle = text.trim().toLowerCase();
    for (const group of view.querySelectorAll('details.group')) {
      const fields = group.querySelectorAll('.setting');
      if (!fields.length) continue;
      let shown = 0;
      for (const f of fields) {
        f.hidden = Boolean(needle) && !f.dataset.search.includes(needle);
        if (!f.hidden) shown += 1;
      }
      group.hidden = shown === 0;
      if (needle && shown) group.open = true;
    }
  }

  // ── Server: dashboard ─────────────────────────────────────────────────────
  async function showDashboard() {
    document.getElementById('switch-mode').hidden = false;
    render('<h1>Server</h1><div class="status"><span class="dot busy"></span><div class="grow"><b>Checking</b></div></div>');
    await refreshDashboard();
    S.pollTimer = setInterval(refreshDashboard, 8000);
  }

  async function refreshDashboard() {
    let st;
    try { st = await ask('server:status'); } catch (e) { fail(e); return; }
    if (!st.installed) { showWelcome(); return; }
    if (!document.getElementById('dash')) {
      view.querySelector('.wrap').innerHTML = '<h1>Server</h1><div id="dash"></div><div id="msg"></div><div id="extra"></div>';
    }
    const info = st.info;
    let dot = 'off', title = 'Stopped', sub = 'Press Start to bring it up.';
    if (st.docker !== 'ready') { title = 'Docker is not running'; sub = 'Start Docker, then press Start.'; }
    else if (st.running && st.healthy) { dot = 'on'; title = 'Running'; sub = 'Version ' + (st.version || info.version); }
    else if (st.running) { dot = 'busy'; title = 'Starting'; sub = 'The application is not answering yet.'; }
    const up = st.running && st.healthy;
    const outdated = info.version !== S.app.version;
    document.getElementById('dash').innerHTML =
      '<div class="status"><span class="dot ' + dot + '"></span><div class="grow"><b>' + esc(title) + '</b><br><span>' + esc(sub) + '</span></div>'
      + (up ? '<button class="btn primary" data-act="open-server">Open the app</button>' : '<button class="btn primary" data-act="start">Start</button>')
      + (st.running ? '<button class="btn" data-act="stop">Stop</button>' : '') + '</div>'
      + (outdated ? '<div class="note"><b>Server update available</b>The server runs version ' + esc(info.version) + ' and this app is version ' + esc(S.app.version)
        + '. <button class="link" data-act="update">Update the server</button></div>' : '')
      + (up && info.exposure === 'domain' && st.reachable === false ? unreachableNote(info.publicUrl) : '')
      + '<h2>Share with your team</h2><dl class="kv">' + kvRow('Address', info.publicUrl, true)
      + '<dt>Access</dt><dd>' + esc({ local: 'Only this computer', lan: 'People on my network', domain: 'Internet (HTTPS)' }[info.exposure] || info.exposure) + '</dd><dd></dd></dl>'
      + '<h2>Manage</h2><div class="actions">'
      + '<button class="btn" data-act="credentials">Show the admin credentials</button>'
      + '<button class="btn" data-act="backup">Back up the database</button>'
      + '<button class="btn" data-act="logs">View logs</button>'
      + '<button class="btn" data-act="advanced-server">Advanced settings</button>'
      + '<button class="btn danger" data-act="remove-ask">Remove the server</button></div>';
  }

  async function busy(button, label, work) {
    const old = button.textContent;
    button.disabled = true;
    button.textContent = label;
    try { await work(); } catch (e) { fail(e); } finally { button.disabled = false; button.textContent = old; }
    if (document.getElementById('dash')) refreshDashboard();
  }

  // ── Client ────────────────────────────────────────────────────────────────
  function showClient() {
    document.getElementById('switch-mode').hidden = false;
    const saved = S.app.clients || [];
    render(
      '<h1>Connect to a server</h1>'
      + (saved.length ? '<h2>Saved servers</h2><div class="saved">' + saved.map((c) =>
        '<div class="saved-item"><div class="grow"><b>' + esc(c.name) + '</b><span>' + esc(c.url) + '</span></div>'
        + '<button class="btn primary small" data-act="client-open" data-id="' + esc(c.id) + '">Open</button>'
        + '<button class="btn small" data-act="client-remove" data-id="' + esc(c.id) + '">Forget</button></div>').join('') + '</div>' : '')
      + '<h2>' + (saved.length ? 'Add another' : 'Server address') + '</h2>'
      + '<p>Ask whoever runs the server for its address. It looks like <span class="mono">192.168.1.20:8457</span> or <span class="mono">hunt.example.com</span>.</p>'
      + '<div class="row"><div class="field"><label for="curl">Address</label><input type="text" id="curl" spellcheck="false" autocomplete="off"' + (saved.length ? '' : ' autofocus') + '></div>'
      + '<div class="field"><label for="cname">Name (optional)</label><input type="text" id="cname" maxlength="60" placeholder="Team server"></div></div>'
      + '<div class="actions"><button class="btn primary" data-act="client-add">Connect</button></div><div id="msg"></div>',
    );
  }

  // ── Events ────────────────────────────────────────────────────────────────
  const GO = { welcome: showWelcome, server: () => (S.app.serverInstalled ? showDashboard() : showDocker()), client: showClient, dashboard: showDashboard };

  view.addEventListener('change', (e) => { if (e.target.name === 'exposure') syncExposure(); });
  view.addEventListener('input', (e) => { if (e.target.id === 's-filter') filterSettings(e.target.value); });
  view.addEventListener('keydown', (e) => {
    if (e.key !== 'Enter') return;
    if (e.target.id === 'curl' || e.target.id === 'cname') view.querySelector('[data-act="client-add"]').click();
  });

  view.addEventListener('click', async (e) => {
    const go = e.target.closest('[data-go]');
    if (go) {
      if (go.dataset.go === 'server' || go.dataset.go === 'client') {
        try { await ask('app:setMode', go.dataset.go); S.app = await ask('app:state'); } catch (x) { /* keep going */ }
      }
      GO[go.dataset.go]();
      return;
    }
    const el = e.target.closest('[data-act]');
    if (!el) return;
    const act = el.dataset.act;
    try {
      if (act === 'copy') { await ask('app:copy', el.dataset.text); toast('Copied'); }
      else if (act === 'shortcut' || act === 'shortcut-dismiss') {
        await ask(act === 'shortcut' ? 'app:shortcut' : 'app:shortcutDismiss');
        if (S.app) S.app.shortcutOffer = false;
        const offer = document.getElementById('shortcut-offer');
        if (offer) offer.remove();
        if (act === 'shortcut') toast('Shortcut added to your desktop');
      }
      else if (act === 'docker-check') showDocker();
      else if (act === 'docker-help') await ask('docker:help');
      else if (act === 'docker-start') {
        el.disabled = true; el.textContent = 'Starting Docker';
        await ask('docker:start');
        // Docker Desktop takes a while to come up: look again every few seconds.
        for (let i = 0; i < 40; i++) {
          await new Promise((r) => setTimeout(r, 3000));
          const d = await ask('docker:detect');
          if (d.state === 'ready') break;
        }
        showDocker();
      }
      else if (act === 'advanced-install') { S.options = readOptions(); await showSettings('install'); }
      else if (act === 'advanced-server') await showSettings('server');
      else if (act === 'settings-back') { if (S.settings.where === 'server') showDashboard(); else showOptions(); }
      else if (act === 'settings-save') {
        const changed = changedSettings();
        if (S.settings.where === 'install') {
          const merged = { ...S.advanced, ...changed };
          await ask('server:checkSettings', merged);
          S.advanced = merged;
          showOptions();
          toast(Object.keys(merged).length ? 'Settings kept for the install' : 'Nothing changed');
        } else if (!Object.keys(changed).length) {
          toast('Nothing changed');
        } else {
          el.disabled = true; el.textContent = 'Saving and restarting';
          try {
            await ask('server:configure', changed);
            showDashboard();
            toast('Settings saved, server restarted');
          } finally { if (el.isConnected) { el.disabled = false; el.textContent = 'Save and restart the server'; } }
        }
      }
      else if (act === 'options') showOptions();
      else if (act === 'install') runInstall();
      else if (act === 'open-server') await ask('server:open');
      else if (act === 'start') await busy(el, 'Starting', () => ask('server:start'));
      else if (act === 'stop') await busy(el, 'Stopping', () => ask('server:stop'));
      else if (act === 'update') await busy(el, 'Updating', async () => { await ask('server:update'); S.app = await ask('app:state'); toast('Server updated'); });
      else if (act === 'backup') await busy(el, 'Saving', async () => {
        const out = await ask('server:backup');
        if (out) toast('Backup saved (' + (out.bytes / 1048576).toFixed(1) + ' MB)');
      });
      else if (act === 'logs') {
        const text = await ask('server:logs');
        document.getElementById('extra').innerHTML = '<h2>Logs</h2><div class="log selectable" id="logs"></div>';
        const box = document.getElementById('logs');
        box.textContent = text || 'No log output.';
        box.scrollTop = box.scrollHeight;
      }
      else if (act === 'credentials') {
        const c = await ask('server:credentials');
        document.getElementById('extra').innerHTML = c
          ? '<h2>Admin credentials</h2><dl class="kv">' + kvRow('Administrator', c.adminUser, true) + kvRow('Password', c.adminPassword, true) + kvRow('Invite code', c.inviteCode, true) + '</dl>'
            + '<p>This is the password generated at install. If you changed it in the app, use the new one.</p>'
          : '<div class="note">The credentials were shown once at install and are not stored on this system.</div>';
      }
      else if (act === 'remove-ask') {
        document.getElementById('extra').innerHTML = '<h2>Remove the server</h2><div class="note err"><b>This deletes everything on this server</b>'
          + 'Every case, scan, report and account stored here is erased and cannot be recovered. Back up the database first if you may need it.</div>'
          + '<div class="row"><div class="field"><label for="confirm">Type DELETE to confirm</label><input type="text" id="confirm" autocomplete="off" spellcheck="false"></div></div>'
          + '<div class="actions"><button class="btn danger" data-act="remove">Delete the server and its data</button></div>';
        document.getElementById('confirm').focus();
      }
      else if (act === 'remove') {
        await busy(el, 'Removing', async () => {
          await ask('server:remove', document.getElementById('confirm').value.trim());
          S.app = await ask('app:state');
          showWelcome();
        });
      }
      else if (act === 'client-add') {
        el.disabled = true; el.textContent = 'Checking';
        try {
          const found = await ask('client:check', document.getElementById('curl').value);
          const clients = await ask('client:add', found.url, document.getElementById('cname').value);
          S.app.clients = clients;
          const mine = clients[clients.length - 1];
          await ask('client:open', mine.id);
          showClient();
          toast('Connected to version ' + found.version);
        } finally { if (el.isConnected) { el.disabled = false; el.textContent = 'Connect'; } }
      }
      else if (act === 'client-open') await ask('client:open', el.dataset.id);
      else if (act === 'client-remove') { S.app.clients = await ask('client:remove', el.dataset.id); showClient(); }
    } catch (x) { fail(x); }
  });

  document.getElementById('switch-mode').addEventListener('click', showWelcome);
  document.getElementById('update-note').addEventListener('click', () => ask('app:openReleases').catch(() => {}));
  window.hbg.on('server:progress', onProgress);
  window.hbg.on('server:changed', () => { if (document.getElementById('dash')) refreshDashboard(); });

  // ── Boot ──────────────────────────────────────────────────────────────────
  (async function boot() {
    try { S.app = await ask('app:state'); } catch (e) { render('<h1>Could not start</h1><p>' + esc(e.message) + '</p>'); return; }
    document.getElementById('version').textContent = 'v' + S.app.version;
    if (S.app.serverInstalled && S.app.mode !== 'client') showDashboard();
    else if (S.app.mode === 'client' && (S.app.clients || []).length) showClient();
    else showWelcome();
    // Quiet check for a newer release; failures are ignored (offline is fine).
    ask('app:checkUpdate').then((u) => {
      if (!u.newer) return;
      const note = document.getElementById('update-note');
      note.textContent = 'Version ' + u.latest + ' is available';
      note.hidden = false;
    }).catch(() => {});
  })();
})();

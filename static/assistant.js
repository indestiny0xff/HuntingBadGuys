/* Assistant drawer, first-run guide and tour for the main app.
   Loaded after the inline script of index.html and uses its globals
   (esc, showToast, activeCaseId, casesData, currentResults, _graphData,
   _loadMdLibs, _rptInsertAtCursor, _rptTemplate). */
(function () {
  'use strict';

  const DEFAULT_AGENT = {
    case: 'case-investigator', result: 'result-triage', file: 'binary-reverser',
    graph: 'graph-analyst', report: 'report-writer', node: 'explainer',
  };
  const KIND_LABEL = { case: 'Case', result: 'Result', file: 'File', graph: 'Graph', report: 'Report', node: 'Node' };

  const S = {
    status: null, scope: null, agent: null, tab: 'run', run: null,
    pollT: null, history: [], histAll: false, username: '', models: {}, mine: null,
  };

  const $ = id => document.getElementById(id);
  const h = s => esc(s == null ? '' : String(s));

  async function api(path, opts) {
    const o = opts || {};
    if (o.body && typeof o.body !== 'string') {
      o.body = JSON.stringify(o.body);
      o.headers = Object.assign({ 'Content-Type': 'application/json' }, o.headers || {});
    }
    const r = await fetch(path, o);
    let data = null;
    try { data = await r.json(); } catch (e) { /* empty body */ }
    if (!r.ok) {
      const det = data && data.detail;
      const msg = typeof det === 'string' ? det
        : Array.isArray(det) ? det.map(x => x.msg || '').join('; ') : 'Request failed (' + r.status + ')';
      throw new Error(msg);
    }
    return data;
  }

  // ── DOM scaffolding ────────────────────────────────────────────────────────
  function build() {
    if ($('ai-drawer')) return;
    const d = document.createElement('div');
    d.id = 'ai-drawer';
    d.setAttribute('role', 'dialog');
    d.setAttribute('aria-label', 'Assistant');
    d.innerHTML =
      '<div class="ai-head"><h2>Assistant</h2><span class="ai-using" id="ai-using"></span>'
      + '<button class="btn btn-sm" id="ai-close" aria-label="Close assistant">&#10005;</button></div>'
      + '<div class="ai-tabs" role="tablist">'
      + '<button class="ai-tab" data-tab="run" role="tab">Analyse</button>'
      + '<button class="ai-tab" data-tab="history" role="tab">Saved runs</button>'
      + '<button class="ai-tab" data-tab="settings" role="tab">Settings</button></div>'
      + '<div class="ai-body" id="ai-body"></div>';
    document.body.appendChild(d);
    $('ai-close').addEventListener('click', close);
    d.querySelector('.ai-tabs').addEventListener('click', e => {
      const t = e.target.closest('.ai-tab');
      if (t) setTab(t.dataset.tab);
    });
    $('ai-body').addEventListener('click', onBodyClick);
    $('ai-body').addEventListener('change', onBodyChange);
    $('ai-body').addEventListener('keydown', onBodyKey);
    $('ai-body').addEventListener('input', e => { if (e.target.id === 'ai-model-filter') fillModels(); });

    const g = document.createElement('div');
    g.id = 'guide-pop';
    document.body.appendChild(g);
    g.addEventListener('click', onGuideClick);

    const t = document.createElement('div');
    t.id = 'tour-ov';
    t.innerHTML = '<div id="tour-hole"></div><div id="tour-card" role="dialog" aria-live="polite"></div>';
    document.body.appendChild(t);
    t.addEventListener('click', onTourClick);

    document.addEventListener('keydown', e => {
      if (e.key !== 'Escape') return;
      if ($('tour-ov').classList.contains('open')) Tour.end();
      else if ($('guide-pop').classList.contains('open')) $('guide-pop').classList.remove('open');
      else if ($('ai-drawer').classList.contains('open')) close();
    });
    window.addEventListener('resize', () => { if ($('tour-ov').classList.contains('open')) Tour.place(); });
  }

  // ── Status ────────────────────────────────────────────────────────────────
  async function refreshStatus() {
    try { S.status = await api('/llm/status'); } catch (e) { S.status = null; }
    const st = S.status;
    const btn = $('btn-assistant');
    if (btn) btn.style.display = st && st.enabled ? '' : 'none';
    document.body.classList.toggle('ai-off', !(st && st.enabled));
    const dot = $('ai-dot');
    if (dot) dot.className = 'ai-dot' + (st && st.running ? ' busy' : st && st.configured ? ' ready' : '');
    const using = $('ai-using');
    if (using) {
      using.textContent = st && st.configured
        ? st.provider_label + ' · ' + st.model + (st.source === 'user' ? ' · your key' : ' · team key')
        : 'No provider configured';
    }
    return st;
  }

  // ── Open / close ──────────────────────────────────────────────────────────
  function caseName(id) {
    const c = (typeof casesData !== 'undefined' ? casesData : []).find(x => x.id === id);
    return c ? c.name : '';
  }

  function grabSelection() {
    try {
      const t = String(window.getSelection() || '').trim();
      return t.length >= 12 && t.length <= 20000 ? t : '';
    } catch (e) { return ''; }
  }

  async function open(scope, agentId) {
    build();
    const selection = grabSelection();
    await refreshStatus();
    if (!S.status || !S.status.enabled) { showToast('The assistant is disabled on this instance'); return; }
    S.scope = scope || (typeof activeCaseId !== 'undefined' && activeCaseId
      ? { type: 'case', case_id: activeCaseId, label: caseName(activeCaseId) } : null);
    if (S.scope && selection && !S.scope.selection) S.scope.selection = selection;
    S.agent = agentId || (S.scope ? DEFAULT_AGENT[S.scope.type] : null);
    S.run = null;
    stopPoll();
    $('ai-drawer').classList.add('open');
    setTab(S.status.configured || !S.scope ? 'run' : 'settings');
  }

  function close() {
    stopPoll();
    const d = $('ai-drawer');
    if (d) d.classList.remove('open');
  }

  function setTab(tab) {
    S.tab = tab;
    document.querySelectorAll('#ai-drawer .ai-tab').forEach(b => b.classList.toggle('active', b.dataset.tab === tab));
    if (tab !== 'run') stopPoll();
    if (tab === 'run') renderRun();
    else if (tab === 'history') loadHistory();
    else renderSettings();
  }

  // ── Analyse tab ───────────────────────────────────────────────────────────
  function scopeHtml(sc) {
    const sub = sc.type === 'file' ? (sc.sub_path || sc.path)
      : sc.type === 'report' ? 'Publication draft and every result of the case'
      : sc.type === 'graph' ? 'Relationship graph of the case'
      : sc.type === 'case' ? 'Every result, the computed overlaps and your notes'
      : sc.type === 'node' ? 'Graph node and its connections' : 'One scan result';
    return '<div class="ai-scope"><span class="ai-scope-kind">' + h(KIND_LABEL[sc.type] || sc.type) + '</span>'
      + '<div style="min-width:0"><div class="ai-scope-name">' + h(sc.label || sc.type) + '</div>'
      + '<div class="ai-scope-sub">' + h(sub) + '</div></div></div>';
  }

  // A case also offers the agents that work on its graph: the graph is another
  // view of the same case, and hiding them until the graph is open made them
  // hard to find.
  function agentsFor(type) {
    const types = type === 'case' ? ['case', 'graph'] : [type];
    return S.status.agents.filter(a => a.scopes.some(x => types.includes(x)));
  }

  // Scope an agent actually runs on when it was picked from a case.
  function scopeFor(agentId, scope) {
    const sc = Object.assign({}, scope);
    delete sc.label;
    const a = S.status.agents.find(x => x.id === agentId);
    if (a && sc.type === 'case' && !a.scopes.includes('case') && a.scopes.includes('graph')) sc.type = 'graph';
    return sc;
  }

  function renderRun() {
    const body = $('ai-body');
    const st = S.status;
    if (S.run) { renderRunView(); return; }
    let html = '';
    if (!st.configured) {
      html += '<div class="ai-callout"><b>No AI provider is configured</b>'
        + 'Agents need a model to run. Add your own provider key'
        + (st.is_admin ? ', or set one for the whole team in the admin console' : '')
        + '.<div class="ai-row" style="margin-top:.5rem"><button class="btn btn-sm" data-act="tab-settings">Open settings</button></div></div>';
    }
    if (!S.scope) {
      html += '<div class="ai-empty">Select a case in the sidebar, then open the assistant to investigate it.'
        + '<br>The <span class="ai-btn" style="cursor:default">AI</span> button on a case, a result card, an analysed file, '
        + 'the graph or the publication editor starts an agent on that item.</div>';
      body.innerHTML = html;
      return;
    }
    const agents = agentsFor(S.scope.type);
    if (!agents.some(a => a.id === S.agent)) S.agent = agents.length ? agents[0].id : null;
    html += scopeHtml(S.scope);
    if (S.scope.selection) {
      html += '<div><span class="ai-chip">Selected text included (' + S.scope.selection.length
        + ' characters)<button data-act="drop-selection" aria-label="Remove selected text">&#10005;</button></span></div>';
    }
    html += '<div class="ai-label">Agent</div><div class="ai-agents">'
      + agents.map(a => '<button class="ai-agent' + (a.id === S.agent ? ' active' : '') + '" data-act="agent" data-id="' + h(a.id) + '">'
        + '<b>' + h(a.label) + (a.builtin ? '' : '<em>custom</em>') + '</b><span>' + h(a.description) + '</span></button>').join('')
      + '</div>'
      + '<div class="ai-field"><label class="ai-label" for="ai-question">Question or focus (optional)</label>'
      + '<textarea class="ai-textarea" id="ai-question" maxlength="4000" placeholder="Leave empty for the agent\'s standard analysis, or ask something specific."></textarea></div>'
      + '<div class="ai-row"><button class="ai-run-btn" data-act="run"' + (st.configured && S.agent ? '' : ' disabled') + '>Run agent</button>'
      + '<span class="ai-help">A digest of this evidence is sent to ' + h(st.provider_label || 'the configured provider') + '. The answer is saved.</span></div>'
      + '<div id="ai-run-err"></div>';
    body.innerHTML = html;
  }

  async function startRun() {
    const q = $('ai-question') ? $('ai-question').value : '';
    const sc = scopeFor(S.agent, S.scope);
    const err = $('ai-run-err');
    try {
      S.run = await api('/llm/runs', { method: 'POST', body: { agent: S.agent, scope: sc, question: q } });
    } catch (e) {
      if (err) err.innerHTML = '<div class="ai-callout err">' + h(e.message) + '</div>';
      return;
    }
    renderRunView();
    poll();
    refreshStatus();
  }

  async function followUp() {
    const prev = S.run, box = $('ai-follow-q');
    const q = box ? box.value.trim() : '';
    if (!prev || !q) { if (box) box.focus(); return; }
    try {
      S.run = await api('/llm/runs', { method: 'POST', body: { agent: prev.agent, scope: prev.scope, question: q, follow_up_of: prev.id } });
    } catch (e) {
      $('ai-follow-err').innerHTML = '<div class="ai-callout err">' + h(e.message) + '</div>';
      return;
    }
    renderRunView();
    poll();
    refreshStatus();
  }

  function stopPoll() { clearTimeout(S.pollT); S.pollT = null; }

  function poll() {
    stopPoll();
    S.pollT = setTimeout(async () => {
      if (!S.run) return;
      try { S.run = await api('/llm/runs/' + encodeURIComponent(S.run.id)); } catch (e) { /* keep last state */ }
      if (S.tab === 'run') renderRunView();
      if (S.run && S.run.status === 'running') poll();
      else {
        refreshStatus();
        // The page may keep what a finished run saved under a file (AI cleaned source).
        try { window.dispatchEvent(new CustomEvent('hbg:run-finished', { detail: S.run })); } catch (e) { /* old browser */ }
      }
    }, 2200);
  }

  function fmtDate(s) {
    const d = new Date(s);
    return isNaN(d) ? '' : d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
  }

  function mdToHtml(md) {
    if (!window.marked || !window.DOMPurify) return '<pre style="white-space:pre-wrap">' + h(md) + '</pre>';
    const raw = window.marked.parse(md || '', { gfm: true, breaks: false });
    // Model output is untrusted: no images, no inline styles, no forms.
    return window.DOMPurify.sanitize(raw, {
      FORBID_TAGS: ['img', 'style', 'form', 'input', 'button', 'iframe', 'svg', 'video', 'audio'],
      FORBID_ATTR: ['style', 'srcset'],
    });
  }

  async function renderRunView() {
    const run = S.run, body = $('ai-body');
    if (!run) return;
    const steps = (run.steps || []).map(s => '<div><i class="' + (s.ok ? '' : 'bad') + '">' + (s.ok ? '+' : 'x') + '</i>' + h(s.detail || s.tool) + '</div>').join('');
    let html = '<div class="ai-run-head"><button class="btn btn-sm" data-act="back">&#8592; Back</button>'
      + '<b>' + h(run.agent_label || run.agent) + '</b><span class="ai-badge ' + h(run.status) + '">' + h(run.status) + '</span></div>'
      + scopeHtml(Object.assign({ label: run.title }, run.scope));
    if (run.question) html += '<div class="ai-help"><b style="color:var(--dim)">Asked:</b> ' + h(run.question) + '</div>';
    if (run.follow_up_of) html += '<div class="ai-row"><span class="ai-chip">Follow-up</span><button class="btn btn-sm" data-act="hist-open" data-id="' + h(run.follow_up_of) + '">View the earlier answer</button></div>';
    if (steps) html += '<div class="ai-steps">' + steps + '</div>';
    if (run.status === 'running') {
      html += '<div class="ai-working"><span class="ai-spin"></span>'
        + (run.steps && run.steps.length ? 'Reading the evidence and reasoning' : 'Building the evidence digest and reasoning')
        + '. Long cases can take a few minutes; you can close this panel, the run continues.</div>'
        + '<div class="ai-row"><button class="btn btn-sm btn-danger" data-act="delete">Cancel run</button></div>';
      body.innerHTML = html;
      return;
    }
    if (run.status !== 'done') {
      html += '<div class="ai-callout err"><b>' + (run.status === 'refused' ? 'The provider declined this request' : 'The run did not finish') + '</b>' + h(run.error || '') + '</div>'
        + '<div class="ai-actions"><button class="btn btn-sm" data-act="rerun">Run again</button>'
        + '<button class="btn btn-sm btn-danger" data-act="delete">Delete</button></div>';
      body.innerHTML = html;
      return;
    }
    try { await _loadMdLibs(); } catch (e) { /* falls back to plain text */ }
    if (S.run !== run || S.tab !== 'run') return;
    const tokens = (run.input_tokens || run.output_tokens)
      ? ' · ' + (run.input_tokens || 0).toLocaleString() + ' in / ' + (run.output_tokens || 0).toLocaleString() + ' out tokens' : '';
    const secs = Math.round((new Date(run.finished_at) - new Date(run.created_at)) / 1000);
    const took = secs > 0 ? ' · ' + (secs >= 90 ? Math.round(secs / 60) + ' min' : secs + ' s') : '';
    html += '<div class="ai-meta">' + h(run.model || '') + tokens + took + ' · ' + h(fmtDate(run.finished_at || run.created_at)) + '</div>'
      + '<div class="ai-out md-preview" id="ai-out">' + mdToHtml(run.output_md) + '</div>'
      + '<div class="ai-field ai-follow"><label class="ai-label" for="ai-follow-q">Ask a follow-up</label>'
      + '<div class="ai-follow-row"><textarea class="ai-textarea" id="ai-follow-q" rows="2" maxlength="4000" placeholder="Dig into this answer: why, how sure are you, what about..."></textarea>'
      + '<button class="ai-run-btn" data-act="follow">Ask</button></div><div id="ai-follow-err"></div></div>'
      + '<div class="ai-actions"><button class="btn btn-sm" data-act="copy">Copy markdown</button>'
      + (run.scope && run.scope.case_id ? '<button class="btn btn-sm" data-act="to-report">Add to publication</button>' : '')
      + '<button class="btn btn-sm" data-act="download">Download .md</button>'
      + '<button class="btn btn-sm" data-act="rerun">Run again</button>'
      + '<button class="btn btn-sm btn-danger" data-act="delete">Delete</button></div>';
    body.innerHTML = html;
    body.querySelectorAll('#ai-out a').forEach(a => { a.target = '_blank'; a.rel = 'noopener noreferrer nofollow'; });
  }

  async function addToReport(run) {
    const cid = run.scope.case_id;
    const block = '\n\n' + run.output_md.trim() + '\n';
    const editorOpen = $('report-overlay') && $('report-overlay').classList.contains('open')
      && typeof activeCaseId !== 'undefined' && activeCaseId === cid;
    if (editorOpen) { _rptInsertAtCursor(block); showToast('Inserted at the cursor'); return; }
    try {
      const rep = await api('/cases/' + encodeURIComponent(cid) + '/report');
      const base = rep.notes_md || _rptTemplate(rep.case_name || caseName(cid));
      await api('/cases/' + encodeURIComponent(cid) + '/report', { method: 'PUT', body: { notes_md: base + block } });
      showToast('Added to the case publication');
    } catch (e) { showToast('Could not update the publication: ' + e.message); }
  }

  // ── Saved runs tab ────────────────────────────────────────────────────────
  async function loadHistory() {
    const body = $('ai-body');
    body.innerHTML = '<div class="ai-empty">Loading</div>';
    const cid = S.scope && S.scope.case_id;
    const q = cid && !S.histAll ? '?case_id=' + encodeURIComponent(cid) : '';
    try { S.history = await api('/llm/runs' + q); } catch (e) { S.history = []; }
    let html = '';
    if (cid) {
      html += '<div class="ai-row"><button class="btn btn-sm" data-act="hist-scope">'
        + (S.histAll ? 'Show this case only' : 'Show runs of every case') + '</button></div>';
    }
    if (!S.history.length) {
      html += '<div class="ai-empty">No saved runs yet. Every agent answer is kept here so it can be read again without paying for it twice.</div>';
    } else {
      html += '<div class="ai-hist">' + S.history.map(r =>
        '<button class="ai-hist-item" data-act="hist-open" data-id="' + h(r.id) + '"><div class="ai-hist-top">'
        + '<span class="ai-badge ' + h(r.status) + '">' + h(r.status) + '</span><b>' + h(r.agent_label || r.agent) + ' · ' + h(r.title) + '</b>'
        + '<span class="ai-meta">' + h(fmtDate(r.created_at)) + '</span></div>'
        + (r.question ? '<div class="ai-hist-ex"><b>Asked:</b> ' + h(r.question) + '</div>' : '')
        + '<div class="ai-hist-ex">' + h(r.excerpt || r.error || '') + '</div></button>').join('') + '</div>';
    }
    if (S.tab === 'history') body.innerHTML = html;
  }

  async function openSaved(id) {
    try { S.run = await api('/llm/runs/' + encodeURIComponent(id)); } catch (e) { showToast(e.message); return; }
    S.tab = 'run';
    document.querySelectorAll('#ai-drawer .ai-tab').forEach(b => b.classList.toggle('active', b.dataset.tab === 'run'));
    renderRunView();
    if (S.run.status === 'running') poll();
  }

  // ── Settings tab ──────────────────────────────────────────────────────────
  async function renderSettings(note) {
    const body = $('ai-body');
    const st = S.status;
    let mine = null;
    try { mine = (await api('/llm/settings')).settings; } catch (e) { /* none */ }
    S.mine = mine;
    const cur = mine || { provider: 'anthropic', model: '', base_url: '', effort: 'high' };
    const using = st.configured
      ? '<div class="ai-callout ok"><b>Ready</b>Runs use ' + h(st.provider_label) + ' (' + h(st.model) + ') with '
        + (st.source === 'user' ? 'your own key.' : 'the key configured for this instance.') + '</div>'
      : '<div class="ai-callout"><b>Not configured</b>Paste a provider key below to enable the agents.</div>';
    if (!st.user_keys_allowed) {
      body.innerHTML = using + '<div class="ai-help">Personal provider keys are turned off on this instance. '
        + (st.is_admin ? 'Set the team key in the admin console, Assistant tab.' : 'Ask an administrator to configure the team key.') + '</div>';
      return;
    }
    const provs = st.providers.filter(p => !p.custom_url || st.is_admin);
    body.innerHTML = using + (note || '')
      + (mine && !mine.usable ? '<div class="ai-callout err"><b>Stored key unreadable</b>The server secret changed since this key was saved. Enter it again.</div>' : '')
      + '<div class="ai-label">Your provider key</div>'
      + '<div class="ai-help">Overrides the team key for your runs only. The key is encrypted on the server and never shown again.</div>'
      + '<div class="ai-field"><label class="ai-label" for="ai-prov">Provider</label><select class="ai-select" id="ai-prov">'
      + provs.map(p => '<option value="' + h(p.id) + '"' + (p.id === cur.provider ? ' selected' : '') + '>' + h(p.label) + '</option>').join('') + '</select></div>'
      + '<div class="ai-field" id="ai-url-f"><label class="ai-label" for="ai-url">Base URL</label>'
      + '<input class="ai-input" id="ai-url" type="url" value="' + h(cur.base_url) + '" placeholder="http://ollama:11434/v1"><small>Any server that speaks the OpenAI chat completions API: Ollama, vLLM, LM Studio, OpenRouter, Mistral.</small></div>'
      + '<div class="ai-field"><label class="ai-label" for="ai-key">API key</label>'
      + '<input class="ai-input" id="ai-key" type="password" autocomplete="off" placeholder="' + (mine && mine.has_key ? 'stored (' + h(mine.key_hint) + ') - leave empty to keep it' : 'paste your key') + '"></div>'
      + '<div class="ai-field"><label class="ai-label" for="ai-model">Model</label>'
      + '<input class="ai-input" id="ai-model-filter" type="search" placeholder="Filter the model list" style="display:none;margin-bottom:.3rem" aria-label="Filter models">'
      + '<div class="ai-follow-row"><select class="ai-select" id="ai-model-sel" style="display:none" aria-label="Model"></select>'
      + '<input class="ai-input" id="ai-model" value="' + h(cur.model) + '" autocomplete="off">'
      + '<button class="btn btn-sm" data-act="load-models" style="white-space:nowrap">Load models</button></div><small id="ai-model-h"></small></div>'
      + '<div class="ai-field" id="ai-effort-f"><label class="ai-label" for="ai-effort">Reasoning effort</label><select class="ai-select" id="ai-effort">'
      + ['low', 'medium', 'high', 'xhigh', 'max'].map(e => '<option' + (e === cur.effort ? ' selected' : '') + '>' + e + '</option>').join('')
      + '</select><small>Higher effort reads more of the evidence and costs more tokens. High suits most investigations.</small></div>'
      + '<div class="ai-row"><button class="ai-run-btn" data-act="save-settings">Save</button>'
      + '<button class="btn btn-sm" data-act="test-settings">Test connection</button>'
      + (mine ? '<button class="btn btn-sm btn-danger" data-act="remove-settings">Remove my key</button>' : '') + '</div>'
      + '<div id="ai-set-msg"></div>'
      + '<div class="ai-help">What leaves this server: when you run an agent, a digest of the selected evidence (targets, DNS, WHOIS, headers, '
      + 'file strings, decompiled code, extracted indicators and your notes) is sent to the provider above. Nothing is sent until you press Run.</div>'
      + (st.is_admin ? '<div class="ai-help">Administrator: the key shared by every account is set in the <a href="/admin#assistant" target="_blank" rel="noopener" style="color:var(--accent)">admin console, Assistant tab</a>.</div>' : '');
    syncProviderFields();
  }

  function syncProviderFields() {
    const sel = $('ai-prov');
    if (!sel) return;
    const p = S.status.providers.find(x => x.id === sel.value) || {};
    $('ai-url-f').style.display = p.custom_url ? '' : 'none';
    $('ai-effort-f').style.display = p.effort ? '' : 'none';
    $('ai-model').placeholder = p.default_model || 'model name as the provider expects it';
    $('ai-model-h').textContent = (p.default_model ? 'Leave empty for ' + p.default_model + '. ' : 'Required for this provider. ')
      + 'Load models lists what your key can use.';
    fillModels();
    // A key is already known for this provider: fetch its models without asking.
    const known = (S.mine && S.mine.provider === sel.value && S.mine.usable)
      || (S.status.configured && S.status.provider === sel.value) || $('ai-key').value;
    if (!S.models[sel.value] && known && (!p.custom_url || $('ai-url').value)) loadModels(true);
  }

  async function loadModels(silent) {
    const prov = $('ai-prov').value, hint = $('ai-model-h');
    const body = { provider: prov };
    if ($('ai-key').value) body.api_key = $('ai-key').value;
    if ($('ai-url').value.trim()) body.base_url = $('ai-url').value.trim();
    if (!silent) hint.textContent = 'Asking the provider for its models';
    let r;
    try { r = await api('/llm/models', { method: 'POST', body }); } catch (e) { r = { ok: false, detail: e.message }; }
    if (!$('ai-prov') || $('ai-prov').value !== prov) return;
    if (!r.ok) { if (!silent) hint.textContent = r.detail || 'Could not list the models.'; return; }
    S.models[prov] = r.models || [];
    if (!S.models[prov].length && !silent) hint.textContent = 'The provider returned no models for this key.';
    fillModels();
  }

  // Swap the free-text model field for a picker once the provider's list is known.
  function fillModels() {
    const sel = $('ai-model-sel'), inp = $('ai-model');
    if (!sel) return;
    const prov = $('ai-prov').value;
    const p = S.status.providers.find(x => x.id === prov) || {};
    const list = S.models[prov] || [];
    if (!list.length) { sel.style.display = 'none'; inp.style.display = ''; return; }
    let cur = inp.value.trim();
    if (!cur && !p.default_model) { cur = list[0]; inp.value = cur; }
    // Aggregators list hundreds of models: a filter keeps the picker usable.
    const filter = $('ai-model-filter');
    filter.style.display = list.length > 25 ? '' : 'none';
    const needle = filter.style.display === 'none' ? '' : filter.value.trim().toLowerCase();
    const shown = list.filter(m => !needle || m.toLowerCase().includes(needle) || m === cur);
    sel.innerHTML = (p.default_model ? '<option value="">Default (' + h(p.default_model) + ')</option>' : '')
      + shown.map(m => '<option value="' + h(m) + '">' + h(m) + '</option>').join('')
      + '<option value="__other">Type another name</option>';
    const other = cur && !list.includes(cur);
    sel.value = other ? '__other' : cur;
    sel.style.display = '';
    inp.style.display = other ? '' : 'none';
    $('ai-model-h').textContent = (needle ? shown.length + ' of ' : '') + list.length + ' models available to this key.';
  }

  async function saveSettings() {
    const msg = $('ai-set-msg');
    const key = $('ai-key').value;
    const body = {
      provider: $('ai-prov').value, model: $('ai-model').value.trim(),
      base_url: $('ai-url').value.trim(), effort: $('ai-effort').value,
    };
    if (key) body.api_key = key;
    try {
      await api('/llm/settings', { method: 'PUT', body });
      delete S.models[body.provider];
      await refreshStatus();
      renderSettings('<div class="ai-callout ok">Saved. Use Test connection to verify the key.</div>');
    } catch (e) { msg.innerHTML = '<div class="ai-callout err">' + h(e.message) + '</div>'; }
  }

  async function testSettings(btn) {
    const msg = $('ai-set-msg');
    btn.disabled = true;
    msg.innerHTML = '<div class="ai-working"><span class="ai-spin"></span>Contacting the provider</div>';
    try {
      const r = await api('/llm/settings/test', { method: 'POST' });
      msg.innerHTML = r.ok
        ? '<div class="ai-callout ok"><b>Connection works</b>' + h(r.model) + ' answered using ' + (r.source === 'user' ? 'your key' : 'the team key') + '.</div>'
        : '<div class="ai-callout err"><b>Connection failed</b>' + h(r.detail) + '</div>';
    } catch (e) { msg.innerHTML = '<div class="ai-callout err">' + h(e.message) + '</div>'; }
    btn.disabled = false;
  }

  // ── Event delegation ──────────────────────────────────────────────────────
  function onBodyChange(e) {
    const id = e.target.id;
    if (id === 'ai-prov') {
      // A model name of the previous provider means nothing to the new one.
      $('ai-model').value = S.mine && S.mine.provider === e.target.value ? (S.mine.model || '') : '';
      syncProviderFields();
    } else if (id === 'ai-model-sel') {
      const inp = $('ai-model');
      if (e.target.value === '__other') { inp.value = ''; inp.style.display = ''; inp.focus(); }
      else { inp.value = e.target.value; inp.style.display = 'none'; }
    } else if (id === 'ai-key' && e.target.value) {
      delete S.models[$('ai-prov').value];
      loadModels(true);
    }
  }

  function onBodyKey(e) {
    if (e.key !== 'Enter' || !(e.ctrlKey || e.metaKey)) return;
    if (e.target.id === 'ai-question') { e.preventDefault(); startRun(); }
    else if (e.target.id === 'ai-follow-q') { e.preventDefault(); followUp(); }
  }

  async function onBodyClick(e) {
    const el = e.target.closest('[data-act]');
    if (!el) return;
    const act = el.dataset.act, run = S.run;
    if (act === 'tab-settings') setTab('settings');
    else if (act === 'agent') { S.agent = el.dataset.id; const q = $('ai-question') ? $('ai-question').value : ''; renderRun(); if ($('ai-question')) $('ai-question').value = q; }
    else if (act === 'drop-selection') { delete S.scope.selection; renderRun(); }
    else if (act === 'run') { el.disabled = true; el.textContent = 'Starting'; await startRun(); }
    else if (act === 'follow') followUp();
    else if (act === 'load-models') loadModels(false);
    else if (act === 'back') { stopPoll(); S.run = null; S.scope ? renderRun() : setTab('history'); }
    else if (act === 'copy' && run) { try { await navigator.clipboard.writeText(run.output_md); showToast('Copied'); } catch (x) { showToast('Copy failed'); } }
    else if (act === 'download' && run) {
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([run.output_md], { type: 'text/markdown' }));
      a.download = (run.agent + '-' + (run.title || 'run')).replace(/[^a-z0-9._-]+/gi, '_').slice(0, 80) + '.md';
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 2000);
    }
    else if (act === 'to-report' && run) addToReport(run);
    else if (act === 'rerun' && run) {
      S.scope = Object.assign({ label: run.title }, run.scope);
      S.agent = run.agent; S.run = null; renderRun();
      if ($('ai-question')) $('ai-question').value = run.question || '';
    }
    else if (act === 'delete' && run) {
      try { await api('/llm/runs/' + encodeURIComponent(run.id), { method: 'DELETE' }); } catch (x) { /* already gone */ }
      stopPoll(); S.run = null; refreshStatus();
      S.scope ? renderRun() : setTab('history');
    }
    else if (act === 'hist-scope') { S.histAll = !S.histAll; loadHistory(); }
    else if (act === 'hist-open') openSaved(el.dataset.id);
    else if (act === 'save-settings') saveSettings();
    else if (act === 'test-settings') testSettings(el);
    else if (act === 'remove-settings') { try { await api('/llm/settings', { method: 'DELETE' }); } catch (x) { /* ignore */ } await refreshStatus(); renderSettings(); }
  }

  // ── Entry points used by index.html ───────────────────────────────────────
  function resultLabel(id) {
    const list = typeof currentResults !== 'undefined' ? currentResults : [];
    const r = list.find(x => x._id === id);
    return r ? r.target : id;
  }

  const Entry = {
    openCase(id) { return open({ type: 'case', case_id: id, label: caseName(id) || 'Case' }); },
    openResult(id, label) { return open({ type: 'result', result_id: id, label: label || resultLabel(id) }); },
    openFile(resultId, path, subPath) {
      return open({ type: 'file', result_id: resultId, path: path, sub_path: subPath || undefined, label: resultLabel(resultId) });
    },
    openGraph() {
      if (typeof activeCaseId === 'undefined' || !activeCaseId) return;
      return open({ type: 'graph', case_id: activeCaseId, label: caseName(activeCaseId) });
    },
    openNode(nodeId) {
      const g = typeof _graphData !== 'undefined' ? _graphData : null;
      if (!g) return;
      const meta = (g.node_meta || {})[nodeId] || {};
      const names = Object.fromEntries(g.nodes.map(n => [n.id, n]));
      const links = g.edges.filter(x => x.from === nodeId || x.to === nodeId).slice(0, 60).map(x => {
        const other = names[x.from === nodeId ? x.to : x.from] || {};
        return { relation: x.label, direction: x.from === nodeId ? 'out' : 'in', node: (other.group || '') + ':' + (other.label || '') };
      });
      return open({
        type: 'node', case_id: (typeof activeCaseId !== 'undefined' && activeCaseId) || undefined,
        label: meta.label || nodeId, node: { label: meta.label, type: meta.type, properties: meta, connections: links },
      });
    },
    openReport() {
      if (typeof activeCaseId === 'undefined' || !activeCaseId) return;
      return open({ type: 'report', case_id: activeCaseId, label: caseName(activeCaseId) });
    },
  };

  // ── Guide checklist ───────────────────────────────────────────────────────
  const Guide = {
    data: null,
    async load() { try { this.data = await api('/onboarding'); } catch (e) { this.data = null; } return this.data; },
    async toggle() {
      build();
      const pop = $('guide-pop');
      if (pop.classList.contains('open')) { pop.classList.remove('open'); return; }
      await this.load();
      this.render();
      pop.classList.add('open');
    },
    render() {
      const d = this.data, pop = $('guide-pop');
      if (!d) { pop.innerHTML = '<div class="ai-empty">Could not load the guide.</div>'; return; }
      const steps = d.steps.filter(s => d.llm_enabled || !/^llm/.test(s.id));
      const done = steps.filter(s => s.done).length;
      pop.innerHTML = '<div class="guide-head"><b>Getting started</b><span class="ai-meta">' + done + ' / ' + steps.length + '</span>'
        + '<button class="btn btn-sm" data-g="close" aria-label="Close guide">&#10005;</button></div>'
        + '<div class="guide-bar"><i style="width:' + Math.round(100 * done / Math.max(1, steps.length)) + '%"></i></div>'
        + '<div class="guide-list">' + steps.map(s =>
          '<div class="guide-step' + (s.done ? ' done' : '') + '"><span class="guide-check">' + (s.done ? '&#10003;' : '') + '</span><div>'
          + '<div class="guide-t">' + h(s.label) + (s.admin ? '<span class="guide-tag">admin</span>' : '') + (s.optional ? '<span class="guide-tag">optional</span>' : '') + '</div>'
          + '<div class="guide-h">' + h(s.hint) + '</div></div></div>').join('') + '</div>'
        + '<div class="guide-foot"><button class="btn btn-sm" data-g="tour">Replay the tour</button>'
        + (d.llm_enabled ? '<button class="btn btn-sm" data-g="ai">Assistant settings</button>' : '')
        + (d.is_admin ? '<a class="btn btn-sm" href="/admin" target="_blank" rel="noopener" style="text-decoration:none">Admin console</a>' : '') + '</div>';
    },
  };

  function onGuideClick(e) {
    const el = e.target.closest('[data-g]');
    if (!el) return;
    $('guide-pop').classList.remove('open');
    if (el.dataset.g === 'tour') Tour.start();
    else if (el.dataset.g === 'ai') open(null).then(() => setTab('settings'));
  }

  // ── Tour ──────────────────────────────────────────────────────────────────
  const Tour = {
    steps: [], i: 0,
    build(isAdmin, llm) {
      const s = [
        { title: 'Welcome', body: '<p>This platform investigates suspicious domains and IP addresses: DNS, WHOIS, HTTP redirects, certificates, exposed files, screenshots, hosting and more, stored per case.</p><p>This tour takes about a minute. You can replay it any time from <b>Guide</b> in the header.</p>' },
        { sel: '#cases-panel', title: 'Start with a case', body: '<p>A <b>case</b> groups the scans of one investigation. Create one with the document icon, then click its name to make it the active case.</p><p>Folders are optional and only organise cases.</p>' },
        { sel: '#targets', title: 'Add targets', body: '<p>Paste domains, URLs or IP addresses, one per line. Switch between <b>Domain</b> and <b>IP</b> below: a domain scan covers the website, an IP scan covers hosting, routing and exposed services.</p>' },
        { sel: '#domain-opts', title: 'Choose what to collect', body: '<p>The defaults suit most scans. Worth knowing: <b>EFI</b> extracts indicators from pages and files, <b>EFA</b> analyses the files it finds, <b>NT</b> records network traffic in a sandboxed browser, and <b>Random IP</b> routes the scan through Tor.</p>' },
        { sel: '#btn-analyse', title: 'Run the scan', body: '<p>Press <b>Analyse</b>. Result cards appear on the right; open a section to read it. Results are saved to the active case.</p>' },
        { sel: '.query-bar', title: 'Filter what you collected', body: '<p>The query bar searches every saved result, for example <b>dns.A == "1.2.3.4"</b> to find every domain on one server. The <b>?</b> button lists the fields and operators.</p>' },
        { sel: '.hdr-tools', title: 'Case tools', body: '<p>With a case selected, <b>Dashboard</b> charts it, <b>Graph</b> draws how the targets connect, and <b>Publication</b> opens the report editor.</p>' },
      ];
      if (llm) {
        s.push({ sel: '#btn-assistant', title: 'The assistant', body: '<p>Agents read what the platform collected and reason over it like a senior analyst: investigate a whole case, triage a result, reverse a file, read the graph, draft the report or write detections.</p><p>Look for the <b>AI</b> button on cases, result cards, analysed files, the graph and the editor. Every answer is saved.</p>' });
        s.push({ sel: '#btn-assistant', title: 'Connect a model', body: isAdmin
          ? '<p>Agents need a provider key. As an administrator you can set one key for the whole team in the <b>admin console, Assistant tab</b>, or let each analyst add their own under <b>Assistant, Settings</b>.</p><p>Claude, OpenAI and any OpenAI-compatible server (Ollama, vLLM) are supported.</p>'
          : '<p>Agents need a provider key. If your administrator configured one, it already works. Otherwise open <b>Assistant, Settings</b> and paste your own key for Claude or OpenAI.</p>' });
      }
      s.push({ sel: '#user-chip', title: 'API keys for integrations', body: '<p><b>API</b> creates personal keys for the <b>/api/v1</b> interface, so a SOAR, a SIEM or a script can scan targets, export indicators' + (llm ? ' and start agent runs' : '') + '. The API reference is linked from that panel.</p>' });
      if (isAdmin) s.push({ sel: '#nav-admin', title: 'Administrator setup', body: '<p>The <b>Admin</b> console manages accounts, shows logs' + (llm ? ', and holds the team AI key' : '') + '.</p><p>On a new install, replace the generated admin password there first.</p>' });
      s.push({ sel: '#btn-guide', title: 'You are set', body: '<p><b>Guide</b> keeps a checklist of the setup steps and marks them done as you go.</p>' });
      this.steps = s;
    },
    async start() {
      build();
      const d = Guide.data || await Guide.load() || {};
      this.build(!!d.is_admin, d.llm_enabled !== false && S.status && S.status.enabled);
      this.i = 0;
      $('tour-ov').classList.add('open');
      this.show();
    },
    end() {
      $('tour-ov').classList.remove('open');
      try { localStorage.setItem('hbg-tour-done:' + S.username, '1'); } catch (e) { /* private mode */ }
    },
    target() {
      const st = this.steps[this.i];
      if (!st || !st.sel) return null;
      const el = document.querySelector(st.sel);
      if (!el) return null;
      const r = el.getBoundingClientRect();
      return r.width && r.height ? el : null;
    },
    show() {
      const st = this.steps[this.i], last = this.i === this.steps.length - 1;
      $('tour-card').innerHTML = '<div class="tour-n">Step ' + (this.i + 1) + ' of ' + this.steps.length + '</div><h3>' + h(st.title) + '</h3>' + st.body
        + '<div class="tour-foot"><div class="tour-dots">' + this.steps.map((x, n) => '<i class="' + (n === this.i ? 'on' : '') + '"></i>').join('') + '</div>'
        + (last ? '' : '<button class="btn btn-sm" data-t="skip">Skip</button>')
        + (this.i ? '<button class="btn btn-sm" data-t="back">Back</button>' : '')
        + '<button class="btn btn-sm btn-accent" data-t="next">' + (last ? 'Open the checklist' : 'Next') + '</button></div>';
      const el = this.target();
      if (el) el.scrollIntoView({ block: 'nearest', inline: 'nearest' });
      this.place();
      const next = $('tour-card').querySelector('[data-t="next"]');
      if (next) next.focus();
    },
    place() {
      const hole = $('tour-hole'), card = $('tour-card'), el = this.target();
      const vw = window.innerWidth, vh = window.innerHeight;
      const cw = card.offsetWidth, ch = card.offsetHeight;
      if (!el) {
        hole.style.cssText = 'top:50%;left:50%;width:0;height:0';
        card.style.left = Math.max(12, (vw - cw) / 2) + 'px';
        card.style.top = Math.max(12, (vh - ch) / 2) + 'px';
        return;
      }
      const r = el.getBoundingClientRect(), pad = 6;
      hole.style.cssText = 'top:' + (r.top - pad) + 'px;left:' + (r.left - pad) + 'px;width:' + (r.width + 2 * pad) + 'px;height:' + (r.height + 2 * pad) + 'px';
      let left, top;
      if (r.right + cw + 24 < vw) { left = r.right + 18; top = r.top; }
      else if (r.left - cw - 24 > 0) { left = r.left - cw - 18; top = r.top; }
      else { left = r.left; top = r.bottom + ch + 24 < vh ? r.bottom + 16 : r.top - ch - 16; }
      card.style.left = Math.min(Math.max(12, left), vw - cw - 12) + 'px';
      card.style.top = Math.min(Math.max(12, top), vh - ch - 12) + 'px';
    },
  };

  function onTourClick(e) {
    const el = e.target.closest('[data-t]');
    if (!el) return;
    const act = el.dataset.t;
    if (act === 'skip') Tour.end();
    else if (act === 'back') { Tour.i = Math.max(0, Tour.i - 1); Tour.show(); }
    else if (Tour.i >= Tour.steps.length - 1) { Tour.end(); Guide.toggle(); }
    else { Tour.i += 1; Tour.show(); }
  }

  // ── Boot hook called by onLoggedIn ────────────────────────────────────────
  async function onLogin(username) {
    S.username = username || '';
    build();
    await refreshStatus();
    const d = await Guide.load();
    let seen = false;
    try { seen = !!localStorage.getItem('hbg-tour-done:' + S.username); } catch (e) { seen = true; }
    // First visit on an account with nothing in it: walk the user through.
    if (d && d.fresh && !seen) Tour.start();
  }

  window.HBGAI = Object.assign({ open, close, onLogin, refreshStatus, guide: () => Guide.toggle(), tour: () => Tour.start() }, Entry);
})();

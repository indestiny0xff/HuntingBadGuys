/* Teams, roles and report review in the main app.
   Loaded after the inline script of index.html and uses its globals
   (esc, showToast, activeCaseId, casesData, renderFolderSidebar). The server
   enforces every permission; this file only adapts the interface to them. */
(function () {
  'use strict';

  const PERMS = ['case.view', 'export', 'case.write', 'report.write', 'report.review', 'report.publish',
    'alert.manage', 'scan.run', 'probe.run', 'llm.run', 'team.manage'];
  const S = { me: null, roles: [], review: null };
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
      throw new Error(typeof det === 'string' ? det : Array.isArray(det) ? det.map(x => x.msg || '').join('; ') : 'Request failed (' + r.status + ')');
    }
    return data;
  }

  function roleName(id) {
    const r = S.roles.find(x => x.id === id);
    return r ? r.name : (id || 'none');
  }

  // ── Permissions on what is on screen ──────────────────────────────────────
  function caseOf(id) {
    return (typeof casesData !== 'undefined' ? casesData : []).find(c => c.id === id);
  }

  /* Rights that apply to the current view: those on the active case when one
     is selected, the caller's personal ones otherwise. */
  function activePerms() {
    const c = typeof activeCaseId !== 'undefined' && activeCaseId ? caseOf(activeCaseId) : null;
    if (c && c.permissions) return c.permissions;
    return S.me ? S.me.permissions : PERMS;
  }

  function can(perm) { return activePerms().includes(perm); }

  function applyPerms() {
    const perms = activePerms();
    PERMS.forEach(p => document.body.classList.toggle('deny-' + p.replace('.', '-'), !perms.includes(p)));
    const btn = $('btn-analyse');
    if (btn) btn.title = perms.includes('scan.run') ? '' : 'Your role on this case does not allow scanning';
    decorateCases();
  }

  /* Per-case buttons and the team tag in the sidebar tree. */
  function decorateCases() {
    document.querySelectorAll('.case-item[data-case-id]').forEach(el => {
      const c = caseOf(el.dataset.caseId);
      if (!c) return;
      const perms = c.permissions || PERMS;
      el.querySelectorAll('[data-perm]').forEach(b => { b.style.display = perms.includes(b.dataset.perm) ? '' : 'none'; });
      const name = el.querySelector('.case-item-name');
      if (name && c.team_name && !el.querySelector('.team-tag')) {
        const tag = document.createElement('span');
        tag.className = 'team-tag';
        tag.textContent = c.team_name;
        tag.title = 'Team case: ' + c.team_name + (c.mine ? '' : ' (created by a teammate)');
        name.after(tag);
      }
    });
  }

  /* Team choices in the "new case" dialog: teams where the caller may create cases. */
  function fillTeamSelect() {
    const sel = $('case-team-select');
    if (!sel || !S.me) return;
    const teams = S.me.teams.filter(t => t.permissions.includes('case.write'));
    sel.innerHTML = '<option value="">Personal (only you)</option>'
      + teams.map(t => '<option value="' + h(t.id) + '">' + h(t.name) + '</option>').join('');
    sel.closest('.alert-field').style.display = teams.length ? '' : 'none';
    const btn = $('btn-teams');
    if (btn) btn.style.display = S.me.teams.length ? '' : 'none';
  }

  // ── Modal shell ───────────────────────────────────────────────────────────
  function modal(title) {
    let m = $('iam-modal');
    if (!m) {
      m = document.createElement('div');
      m.id = 'iam-modal';
      m.innerHTML = '<div class="iam-box" role="dialog"><div class="iam-head"><b id="iam-title"></b>'
        + '<button class="btn btn-sm" id="iam-close" aria-label="Close">&#10005;</button></div><div class="iam-body" id="iam-body"></div></div>';
      document.body.appendChild(m);
      m.addEventListener('click', e => { if (e.target === m) m.classList.remove('open'); });
      $('iam-close').addEventListener('click', () => m.classList.remove('open'));
      $('iam-body').addEventListener('click', onClick);
      document.addEventListener('keydown', e => { if (e.key === 'Escape') m.classList.remove('open'); });
    }
    $('iam-title').textContent = title;
    m.classList.add('open');
    return $('iam-body');
  }

  // ── My teams ──────────────────────────────────────────────────────────────
  async function openTeams() {
    const body = modal('Your teams');
    body.innerHTML = '<div class="ai-empty">Loading</div>';
    let data;
    try { data = await api('/teams'); } catch (e) { body.innerHTML = '<div class="ai-callout err">' + h(e.message) + '</div>'; return; }
    S.roles = data.roles;
    if (!data.teams.length) {
      body.innerHTML = '<div class="ai-empty">You are not in a team yet. An administrator adds accounts to teams in the admin console.</div>';
      return;
    }
    const cands = {};
    await Promise.all(data.teams.filter(t => t.permissions.includes('team.manage')).map(async t => {
      try { cands[t.id] = await api('/teams/' + encodeURIComponent(t.id) + '/candidates'); } catch (e) { cands[t.id] = []; }
    }));
    body.innerHTML = data.teams.map(t => {
      const manage = t.permissions.includes('team.manage');
      const roleOpts = sel => data.roles.map(r => '<option value="' + h(r.id) + '"' + (r.id === sel ? ' selected' : '') + '>' + h(r.name) + '</option>').join('');
      return '<div class="iam-team"><div class="iam-team-h"><b>' + h(t.name) + '</b>'
        + '<span class="ai-chip">Your role: ' + h(roleName(t.role_id) || 'administrator') + '</span>'
        + '<span class="ai-meta">' + t.case_count + ' cases</span></div>'
        + (t.description ? '<div class="ai-help">' + h(t.description) + '</div>' : '')
        + '<table class="iam-table">' + t.members.map(m => '<tr><td>' + h(m.username) + '</td><td>'
          + (manage
            ? '<select class="ai-select iam-role" data-team="' + h(t.id) + '" data-user="' + h(m.user_id) + '">' + roleOpts(m.role_id) + '</select>'
            : h(roleName(m.role_id))) + '</td><td>'
          + (manage ? '<button class="btn btn-sm btn-danger" data-act="member-remove" data-team="' + h(t.id) + '" data-user="' + h(m.user_id) + '">Remove</button>' : '')
          + '</td></tr>').join('') + '</table>'
        + (manage && (cands[t.id] || []).length
          ? '<div class="ai-row"><select class="ai-select" id="add-user-' + h(t.id) + '" style="flex:1">'
            + cands[t.id].map(u => '<option value="' + h(u.user_id) + '">' + h(u.username) + '</option>').join('') + '</select>'
            + '<select class="ai-select" id="add-role-' + h(t.id) + '" style="flex:1">' + roleOpts('analyst') + '</select>'
            + '<button class="btn btn-sm btn-accent" data-act="member-add" data-team="' + h(t.id) + '">Add member</button></div>'
          : '')
        + '</div>';
    }).join('') + '<div id="iam-msg"></div>';
    body.querySelectorAll('.iam-role').forEach(s => s.addEventListener('change', async () => {
      try { await api('/teams/' + encodeURIComponent(s.dataset.team) + '/members/' + encodeURIComponent(s.dataset.user), { method: 'PUT', body: { role_id: s.value } }); showToast('Role updated'); }
      catch (e) { showToast(e.message); openTeams(); }
    }));
  }

  // ── Report review ─────────────────────────────────────────────────────────
  const STATE_LABEL = { pending: 'Waiting', approved: 'Approved', changes_requested: 'Changes requested' };

  async function refreshReviewChip() {
    const chip = $('report-review-btn');
    if (!chip || typeof activeCaseId === 'undefined' || !activeCaseId) return;
    try { S.review = await api('/cases/' + encodeURIComponent(activeCaseId) + '/review'); } catch (e) { S.review = null; }
    const r = S.review && S.review.review;
    chip.className = 'btn btn-sm rv-btn' + (r ? ' rv-' + r.status : '');
    chip.textContent = !r ? 'Review' : r.my_turn ? 'Review: your turn' : 'Review: ' + STATE_LABEL[r.status].toLowerCase();
  }

  async function openReview() {
    if (typeof activeCaseId === 'undefined' || !activeCaseId) return;
    const body = modal('Report review');
    body.innerHTML = '<div class="ai-empty">Loading</div>';
    await refreshReviewChip();
    const d = S.review;
    if (!d) { body.innerHTML = '<div class="ai-callout err">Could not load the review.</div>'; return; }
    const r = d.review;
    let html = '<div class="ai-help">Like a pull request: reviewers approve the report before it can be published. Editing the report afterwards dismisses their approval.</div>';
    if (r) {
      html += '<div class="ai-callout ' + (r.status === 'approved' ? 'ok' : r.status === 'changes_requested' ? 'err' : '') + '"><b>' + h(STATE_LABEL[r.status]) + '</b>'
        + 'Requested by ' + h(r.requested_by) + (r.message ? ': ' + h(r.message) : '') + '</div>'
        + '<table class="iam-table">' + r.reviewers.map(x => '<tr><td>' + h(x.username) + (x.me ? ' (you)' : '') + '</td>'
          + '<td><span class="rv-state rv-' + h(x.state) + '">' + h(STATE_LABEL[x.state]) + '</span>' + (x.dismissed ? ' <span class="ai-meta">approval dismissed by an edit</span>' : '') + '</td>'
          + '<td class="ai-help">' + h(x.comment) + '</td></tr>').join('') + '</table>';
      if (r.my_turn) {
        html += '<div class="ai-field"><label class="ai-label" for="rv-comment">Your review</label>'
          + '<textarea class="ai-textarea" id="rv-comment" maxlength="2000" placeholder="Comment (required when asking for changes)"></textarea></div>'
          + '<div class="ai-row"><button class="ai-run-btn" data-act="rv-approve">Approve</button>'
          + '<button class="btn btn-sm btn-danger" data-act="rv-changes">Request changes</button></div>';
      }
    } else {
      html += '<div class="ai-callout">' + (d.blocking ? h(d.blocking) : 'No review requested. The report can be published as it is.') + '</div>';
    }
    if (can('report.write')) {
      html += '<div class="ai-label" style="margin-top:.3rem">' + (r ? 'Ask again' : 'Request a review') + '</div>';
      if (!d.candidates.length) {
        html += '<div class="ai-help">Nobody else can review this report yet. A reviewer needs the review permission on this case.</div>';
      } else {
        const picked = new Set(r ? r.reviewers.map(x => x.user_id) : []);
        html += '<div class="rv-cands">' + d.candidates.map(c => '<label class="opt"><input type="checkbox" class="rv-cand" value="' + h(c.user_id) + '"' + (picked.has(c.user_id) ? ' checked' : '') + '> ' + h(c.username) + '</label>').join('') + '</div>'
          + '<input class="ai-input" id="rv-message" maxlength="1000" placeholder="Note for the reviewers (optional)">'
          + '<div class="ai-row"><button class="btn btn-sm btn-accent" data-act="rv-request">' + (r ? 'Request again' : 'Request review') + '</button>'
          + (r ? '<button class="btn btn-sm" data-act="rv-cancel">Withdraw the request</button>' : '') + '</div>';
      }
    }
    body.innerHTML = html + '<div id="iam-msg"></div>';
  }

  /* Called before the publish dialog opens: false when a review blocks it. */
  async function canPublish() {
    await refreshReviewChip();
    if (S.review && S.review.blocking) {
      showToast(S.review.blocking, 5000);
      openReview();
      return false;
    }
    return true;
  }

  async function refreshBadge() {
    const btn = document.querySelector('.hdr-tools .tool-amber');
    if (!btn) return;
    let n = 0;
    try { n = (await api('/reviews')).waiting.length; } catch (e) { /* ignore */ }
    let b = $('review-badge');
    if (!b) { b = document.createElement('span'); b.id = 'review-badge'; b.className = 'rv-badge'; btn.appendChild(b); }
    b.textContent = n || '';
    b.style.display = n ? '' : 'none';
    b.title = n + ' report' + (n === 1 ? '' : 's') + ' waiting for your review';
  }

  async function onClick(e) {
    const el = e.target.closest('[data-act]');
    if (!el) return;
    const act = el.dataset.act, msg = $('iam-msg');
    const cid = typeof activeCaseId !== 'undefined' ? activeCaseId : null;
    const fail = x => { if (msg) msg.innerHTML = '<div class="ai-callout err">' + h(x.message) + '</div>'; };
    try {
      if (act === 'member-remove') {
        await api('/teams/' + encodeURIComponent(el.dataset.team) + '/members/' + encodeURIComponent(el.dataset.user), { method: 'DELETE' });
        openTeams();
      } else if (act === 'member-add') {
        const t = el.dataset.team;
        await api('/teams/' + encodeURIComponent(t) + '/members/' + encodeURIComponent($('add-user-' + t).value), { method: 'PUT', body: { role_id: $('add-role-' + t).value } });
        openTeams();
      } else if (act === 'rv-request') {
        const ids = [...document.querySelectorAll('.rv-cand:checked')].map(x => x.value);
        if (!ids.length) throw new Error('Choose at least one reviewer');
        if (typeof saveReport === 'function') saveReport(true);
        await new Promise(r => setTimeout(r, 400));  // let the save land so the reviewed text is the current one
        await api('/cases/' + encodeURIComponent(cid) + '/review', { method: 'POST', body: { reviewers: ids, message: $('rv-message').value } });
        showToast('Review requested');
        openReview();
      } else if (act === 'rv-cancel') {
        await api('/cases/' + encodeURIComponent(cid) + '/review', { method: 'DELETE' });
        openReview();
      } else if (act === 'rv-approve' || act === 'rv-changes') {
        await api('/cases/' + encodeURIComponent(cid) + '/review/decision', {
          method: 'POST', body: { decision: act === 'rv-approve' ? 'approved' : 'changes_requested', comment: $('rv-comment').value },
        });
        showToast(act === 'rv-approve' ? 'Approved' : 'Changes requested');
        openReview();
        refreshBadge();
      }
    } catch (x) { fail(x); }
  }

  // ── Edit lock on the report editor ────────────────────────────────────────
  const L = { timer: null, mine: false, caseId: null };

  function reportLocked() { return !!L.caseId && !L.mine; }

  function setLockUi(message) {
    const ov = $('report-overlay'), bar = $('report-lock-banner'), ta = $('report-md'), title = $('report-title');
    if (!ov) return;
    ov.classList.toggle('report-locked', !!message);
    if (ta) ta.readOnly = !!message;
    if (title) title.readOnly = !!message;
    if (bar) { bar.textContent = message || ''; bar.style.display = message ? '' : 'none'; }
  }

  async function tryLock(announce) {
    const cid = L.caseId;
    if (!cid) return;
    let r;
    try {
      r = await fetch('/cases/' + encodeURIComponent(cid) + '/lock', { method: 'POST' });
    } catch (e) { return; }
    if (L.caseId !== cid) return;   // the editor moved on while we waited
    if (r.ok) {
      const was = L.mine;
      L.mine = true;
      setLockUi(null);
      if (!was && announce) {
        // The case just became free: load what the other editor saved.
        try {
          const rep = await api('/cases/' + encodeURIComponent(cid) + '/report');
          $('report-title').value = rep.report_title || '';
          $('report-md').value = rep.notes_md || '';
          if (typeof renderReportPreview === 'function') renderReportPreview();
        } catch (e) { /* keep what is shown */ }
        showToast('The case is free: you can edit it now', 4000);
      }
      return;
    }
    L.mine = false;
    const d = await r.json().catch(() => ({}));
    const msg = r.status === 423 ? d.detail
      : r.status === 403 ? 'Read-only: your role on this case does not allow editing its report.'
      : 'Read-only: the case could not be opened for editing.';
    setLockUi(msg);
  }

  /* Called when the report editor opens: take the case, or show who has it. */
  async function lockReport() {
    unlockTimer();
    L.caseId = typeof activeCaseId !== 'undefined' ? activeCaseId : null;
    L.mine = false;
    await tryLock(false);
    // Renew while editing; when someone else holds it, keep asking until free.
    L.timer = setInterval(() => tryLock(true), 25000);
  }

  function unlockTimer() { clearInterval(L.timer); L.timer = null; }

  /* Called when the editor closes. */
  function releaseReport() {
    unlockTimer();
    const cid = L.caseId, mine = L.mine;
    L.caseId = null; L.mine = false;
    setLockUi(null);
    if (cid && mine) fetch('/cases/' + encodeURIComponent(cid) + '/lock', { method: 'DELETE', keepalive: true }).catch(() => {});
  }
  window.addEventListener('pagehide', () => { if (L.caseId && L.mine) releaseReport(); });

  // ── Case activity ─────────────────────────────────────────────────────────
  const ACTION = {
    'case.create': 'created the case', 'case.update': 'changed the case', 'case.delete': 'deleted the case',
    'case.edit.start': 'started editing', 'case.edit.unlock': 'unlocked the case',
    'report.save': 'saved the report', 'report.publish': 'published the report', 'report.draft': 'saved a blog draft',
    'report.unpublish': 'unpublished the report', 'result.update': 'changed a result', 'result.delete': 'deleted a result',
    'scan.domain': 'scanned', 'review.request': 'requested a review', 'review.approved': 'approved the report',
    'review.changes_requested': 'requested changes', 'agent.run': 'ran an agent',
  };

  async function openActivity(caseId, name) {
    const body = modal('Activity' + (name ? ' - ' + name : ''));
    body.innerHTML = '<div class="ai-empty">Loading</div>';
    let rows;
    try { rows = await api('/cases/' + encodeURIComponent(caseId) + '/activity'); }
    catch (e) { body.innerHTML = '<div class="ai-callout err">' + h(e.message) + '</div>'; return; }
    if (!rows.length) { body.innerHTML = '<div class="ai-empty">Nothing recorded on this case yet.</div>'; return; }
    body.innerHTML = '<table class="iam-table">' + rows.map(e => {
      const d = new Date(e.at);
      const when = isNaN(d) ? '' : d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
      return '<tr><td class="ai-meta" style="white-space:nowrap">' + h(when) + '</td><td><b>' + h(e.username) + '</b> ' + h(ACTION[e.action] || e.action)
        + (e.target ? ' <span class="ai-help">' + h(e.target) + '</span>' : '') + '</td><td class="ai-help">' + h(e.detail) + '</td></tr>';
    }).join('') + '</table>';
  }

  // ── Boot hook called by onLoggedIn ────────────────────────────────────────
  async function onLogin(me) {
    S.me = me && me.permissions ? me : null;
    try { S.roles = (await api('/teams')).roles; } catch (e) { /* ignore */ }
    fillTeamSelect();
    applyPerms();
    refreshBadge();
  }

  window.HBGIAM = {
    onLogin, applyPerms, decorateCases, fillTeamSelect, can, openTeams, openReview, refreshReviewChip, canPublish,
    refreshBadge, lockReport, releaseReport, reportLocked, openActivity,
  };
})();

"""Control-plane approval console and panel widget (no upstream fork)."""
import re

CONSOLE_HTML = r"""<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ARTEX Control · Aprovações</title>
<style>
:root { color-scheme: dark; --bg:#0d1117; --panel:#161b22; --line:#30363d; --text:#e6edf3; --muted:#8b949e; --accent:#2f81f7; --ok:#3fb950; --bad:#f85149; --warn:#d29922; }
* { box-sizing: border-box; }
body { margin:0; font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, sans-serif; background:var(--bg); color:var(--text); }
header { display:flex; align-items:center; gap:12px; padding:12px 20px; border-bottom:1px solid var(--line); background:var(--panel); position:sticky; top:0; z-index:5; }
header h1 { font-size:16px; margin:0; flex:1; }
header a { color:var(--muted); font-size:13px; text-decoration:none; }
button, input, select { font:inherit; color:var(--text); background:#21262d; border:1px solid var(--line); border-radius:6px; padding:7px 10px; }
button { cursor:pointer; }
button:hover { border-color:var(--accent); }
button.primary { background:var(--accent); border-color:var(--accent); color:#fff; }
button.ok { border-color:var(--ok); color:var(--ok); }
button.bad { border-color:var(--bad); color:var(--bad); }
button:disabled { opacity:.5; cursor:not-allowed; }
main { padding:18px 20px; max-width:1500px; margin:0 auto; }
.hidden { display:none !important; }
#login { max-width:380px; margin:70px auto; background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:22px; }
#login h2 { margin:0 0 14px; font-size:18px; }
#login label { display:block; font-size:12px; color:var(--muted); margin:10px 0 4px; }
#login input { width:100%; }
.error { color:var(--bad); font-size:13px; margin-top:10px; min-height:18px; }
.toolbar { display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin-bottom:12px; }
.toolbar .spacer { flex:1; }
.meta { color:var(--muted); font-size:12px; }
.badge { display:inline-flex; align-items:center; justify-content:center; min-width:20px; padding:1px 6px; border-radius:999px; background:var(--warn); color:#0d1117; font-weight:700; font-size:11px; }
table { width:100%; border-collapse:collapse; background:var(--panel); border:1px solid var(--line); border-radius:8px; overflow:hidden; }
th, td { text-align:left; padding:9px 10px; border-bottom:1px solid var(--line); vertical-align:top; font-size:13px; }
th { color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:.04em; background:#1c2128; }
tr:last-child td { border-bottom:0; }
tr.pending td:first-child { border-left:3px solid var(--warn); }
.mono { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; }
.summary { max-width:620px; white-space:pre-wrap; word-break:break-word; }
.pill { display:inline-block; padding:2px 7px; border-radius:999px; font-size:11px; border:1px solid var(--line); text-transform:uppercase; }
.pill.high,.pill.critical { border-color:var(--bad); color:var(--bad); }
.pill.medium { border-color:var(--warn); color:var(--warn); }
.pill.low { border-color:var(--ok); color:var(--ok); }
.pill.pending { border-color:var(--warn); color:var(--warn); }
.pill.approved,.pill.consumed { border-color:var(--ok); color:var(--ok); }
.pill.denied,.pill.expired { border-color:var(--bad); color:var(--bad); }
.empty { padding:26px; text-align:center; color:var(--muted); }
</style>
</head>
<body>
<header>
  <h1>ARTEX Control · Aprovações do runner</h1>
  <a href="/control/ui/tasks">Tarefas</a>
  <a href="/function/tasks/">Painel</a>
  <span id="who" class="meta"></span>
  <button id="refresh" class="hidden">Atualizar</button>
  <button id="logout" class="hidden">Sair</button>
</header>
<main>
  <section id="login">
    <h2>Entrar no control-plane</h2>
    <form id="loginForm">
      <label for="username">Usuário</label>
      <input id="username" name="username" autocomplete="username" required>
      <label for="password">Senha</label>
      <input id="password" name="password" type="password" autocomplete="current-password" required>
      <div style="margin-top:14px"><button class="primary" type="submit" style="width:100%">Entrar</button></div>
      <div id="loginError" class="error"></div>
    </form>
  </section>
  <section id="app" class="hidden">
    <div class="toolbar">
      <strong>Aprovações</strong>
      <span id="pendingCount" class="badge">0</span>
      <span class="meta">pendentes</span>
      <select id="statusFilter" title="Status">
        <option value="pending">Pendentes</option>
        <option value="">Todos os status</option>
        <option value="approved">Aprovadas</option>
        <option value="denied">Negadas</option>
        <option value="consumed">Consumidas</option>
        <option value="expired">Expiradas</option>
      </select>
      <input id="taskFilter" placeholder="task_id (ex.: 8)" size="14">
      <button id="applyFilter">Filtrar</button>
      <span class="spacer"></span>
      <span id="refreshInfo" class="meta"></span>
    </div>
    <div id="message" class="error"></div>
    <table>
      <thead>
        <tr>
          <th>Status</th><th>ID</th><th>Task</th><th>Risco</th><th>Resumo / comando</th><th>Alvo</th><th>Criado / expira</th><th>Ações</th>
        </tr>
      </thead>
      <tbody id="rows"></tbody>
    </table>
    <div id="empty" class="empty hidden">Nenhuma aprovação encontrada.</div>
  </section>
</main>
<script>
(function () {
  'use strict';
  var TOKEN_KEY = 'artex_control_console_token';
  var state = { token: '', role: '', canDecide: false, timer: null, busy: false };
  function $(id) { return document.getElementById(id); }
  function token() { return state.token || sessionStorage.getItem(TOKEN_KEY) || ''; }
  function setToken(value) {
    state.token = value || '';
    if (value) sessionStorage.setItem(TOKEN_KEY, value); else sessionStorage.removeItem(TOKEN_KEY);
  }
  function api(path, options) {
    options = options || {};
    var headers = Object.assign({'Accept': 'application/json'}, options.headers || {});
    if (options.body !== undefined) headers['Content-Type'] = 'application/json';
    if (token()) headers['Authorization'] = 'Bearer ' + token();
    return fetch(path, { method: options.method || 'GET', headers: headers, body: options.body !== undefined ? JSON.stringify(options.body) : undefined, cache: 'no-store' })
      .then(function (res) {
        return res.text().then(function (text) {
          var data = null;
          try { data = text ? JSON.parse(text) : null; } catch (e) { data = { raw: text }; }
          if (!res.ok) {
            var msg = (data && data.error && (data.error.message || data.error)) || ('HTTP ' + res.status);
            var err = new Error(String(msg)); err.status = res.status; throw err;
          }
          return data;
        });
      });
  }
  function showLogin(message) {
    if (state.timer) { clearInterval(state.timer); state.timer = null; }
    $('app').classList.add('hidden'); $('login').classList.remove('hidden');
    $('refresh').classList.add('hidden'); $('logout').classList.add('hidden');
    $('who').textContent = '';
    if (message) $('loginError').textContent = message;
  }
  function showApp() {
    $('login').classList.add('hidden'); $('app').classList.remove('hidden');
    $('refresh').classList.remove('hidden'); $('logout').classList.remove('hidden');
  }
  function fmtDate(value) {
    if (!value) return '—';
    var d = new Date(value);
    if (isNaN(d.getTime())) return String(value);
    return d.toLocaleString();
  }
  function pill(text, cls) {
    var el = document.createElement('span'); el.className = 'pill ' + (cls || ''); el.textContent = text || ''; return el;
  }
  function cell(content, cls) {
    var td = document.createElement('td'); if (cls) td.className = cls;
    if (content instanceof Node) td.appendChild(content); else td.textContent = content == null ? '' : String(content);
    return td;
  }
  function approveRow(item) {
    if (!state.canDecide || item.status !== 'pending') return document.createTextNode('—');
    var wrap = document.createElement('div'); wrap.style.display = 'flex'; wrap.style.gap = '6px'; wrap.style.flexWrap = 'wrap';
    function decide(decision) {
      var label = decision === 'allow' ? 'Aprovar' : 'Negar';
      var reason = window.prompt(label + ' ' + item.id + ' — motivo (opcional):', '');
      if (reason === null) return;
      state.busy = true;
      api('/control/approvals/' + encodeURIComponent(item.id) + '/decide', { method: 'POST', body: { decision: decision, reason: reason || '' } })
        .then(function () { $('message').textContent = ''; return load(); })
        .catch(function (err) { $('message').textContent = err.message; })
        .finally(function () { state.busy = false; });
    }
    var allow = document.createElement('button'); allow.className = 'ok'; allow.textContent = 'Aprovar'; allow.onclick = function () { decide('allow'); };
    var deny = document.createElement('button'); deny.className = 'bad'; deny.textContent = 'Negar'; deny.onclick = function () { decide('deny'); };
    wrap.appendChild(allow); wrap.appendChild(deny); return wrap;
  }
  function render(data) {
    var items = (data && data.approvals) || [];
    $('pendingCount').textContent = String((data && data.pending_count !== undefined) ? data.pending_count : items.filter(function (x) { return x.status === 'pending'; }).length);
    var tbody = $('rows'); tbody.textContent = '';
    $('empty').classList.toggle('hidden', items.length !== 0);
    items.forEach(function (item) {
      var tr = document.createElement('tr'); if (item.status === 'pending') tr.className = 'pending';
      tr.appendChild(cell(pill(item.status, item.status)));
      tr.appendChild(cell(item.id, 'mono'));
      tr.appendChild(cell(item.task_id, 'mono'));
      tr.appendChild(cell(pill(item.risk, item.risk)));
      var summary = document.createElement('div'); summary.className = 'summary';
      summary.appendChild(document.createTextNode(item.summary || ''));
      if (item.action_hash) {
        var h = document.createElement('div'); h.className = 'mono meta'; h.style.marginTop = '4px'; h.textContent = item.action_hash; summary.appendChild(h);
      }
      if (item.decision_reason) {
        var r = document.createElement('div'); r.className = 'meta'; r.style.marginTop = '4px'; r.textContent = 'Decisão: ' + item.decision_reason; summary.appendChild(r);
      }
      tr.appendChild(cell(summary));
      tr.appendChild(cell(item.target || '—', 'mono'));
      var dates = document.createElement('div');
      dates.appendChild(document.createTextNode('Criado: ' + fmtDate(item.created_at)));
      var br = document.createElement('br'); dates.appendChild(br);
      dates.appendChild(document.createTextNode('Expira: ' + fmtDate(item.expires_at)));
      tr.appendChild(cell(dates, 'meta'));
      tr.appendChild(cell(approveRow(item)));
      tbody.appendChild(tr);
    });
    $('refreshInfo').textContent = 'Atualizado ' + new Date().toLocaleTimeString();
  }
  function load() {
    if (!token() || state.busy) return Promise.resolve();
    var params = new URLSearchParams();
    var status = $('statusFilter').value; if (status) params.set('status', status);
    var task = $('taskFilter').value.trim(); if (task) params.set('task_id', task);
    params.set('limit', '200');
    return api('/control/approvals?' + params.toString()).then(function (data) {
      render(data);
    }).catch(function (err) {
      if (err.status === 401) { setToken(''); showLogin('Sessão expirada. Faça login novamente.'); }
      else $('message').textContent = err.message;
    });
  }
  function checkSession() {
    if (!token()) { showLogin(''); return; }
    api('/control/me').then(function (me) {
      state.role = (me && me.role) || '';
      state.canDecide = state.role === 'admin' || state.role === 'approver';
      $('who').textContent = (me && me.principal ? me.principal : '') + (state.role ? ' (' + state.role + ')' : '');
      try { if (token()) localStorage.setItem('artex_token', token()); } catch (e) {}
      showApp();
      load();
      if (state.timer) clearInterval(state.timer);
      state.timer = setInterval(load, 5000);
    }).catch(function () { setToken(''); showLogin(''); });
  }
  $('loginForm').addEventListener('submit', function (ev) {
    ev.preventDefault();
    $('loginError').textContent = '';
    api('/api/auth/login', { method: 'POST', body: { username: $('username').value.trim(), password: $('password').value } })
      .then(function (data) {
        if (!data || !data.token) throw new Error('login não retornou token');
        setToken(data.token); try { localStorage.setItem('artex_token', data.token); } catch (e) {} $('password').value = ''; checkSession();
      }).catch(function (err) { $('loginError').textContent = err.message; });
  });
  $('logout').onclick = function () { setToken(''); showLogin(''); };
  $('refresh').onclick = function () { load(); };
  $('applyFilter').onclick = function () { load(); };
  $('statusFilter').onchange = function () { load(); };
  $('taskFilter').addEventListener('keydown', function (ev) { if (ev.key === 'Enter') load(); });
  var params = new URLSearchParams(location.search);
  if (params.get('task_id')) $('taskFilter').value = params.get('task_id');
  if (params.get('status') !== null) $('statusFilter').value = params.get('status');
  checkSession();
})();
</script>
</body>
</html>
"""

WIDGET_JS = r"""(function () {
  'use strict';
  if (window.__artexControlWidgetLoaded) return;
  window.__artexControlWidgetLoaded = true;
  var m = location.pathname.match(/\/function\/tasks\/detail\/?/);
  if (!m) return;
  var taskId = new URLSearchParams(location.search).get('id');
  if (!taskId) return;
  var JWT_RE = /^eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
  function getToken() {
    var stores = [window.localStorage, window.sessionStorage];
    var keys = ['token', 'artex_token', 'auth_token', 'access_token', 'artex.token', 'jwt'];
    for (var s = 0; s < stores.length; s++) {
      try {
        var st = stores[s]; if (!st) continue;
        for (var i = 0; i < keys.length; i++) {
          var v = st.getItem(keys[i]);
          if (v && (JWT_RE.test(v) || v.length > 40)) return v;
        }
        for (var j = 0; j < st.length; j++) {
          var k = st.key(j); var val = st.getItem(k);
          if (val && JWT_RE.test(val)) return val;
        }
      } catch (e) {}
    }
    return '';
  }
  function el(tag, cls, text) { var n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined) n.textContent = text; return n; }
  var style = document.createElement('style');
  style.textContent = '#artex-cw-btn{position:fixed;right:18px;bottom:18px;z-index:2147483000;padding:9px 12px;border-radius:999px;border:1px solid #d29922;background:#161b22;color:#e6edf3;font:12px system-ui,sans-serif;cursor:pointer;box-shadow:0 4px 18px #0008;display:none;align-items:center;gap:8px}'
    + '#artex-cw-btn b{display:inline-flex;min-width:18px;height:18px;align-items:center;justify-content:center;border-radius:999px;background:#d29922;color:#0d1117;font-size:11px;padding:0 5px}'
    + '#artex-cw-drawer{position:fixed;right:18px;bottom:62px;z-index:2147483000;width:min(560px,calc(100vw - 36px));max-height:min(70vh,620px);overflow:auto;background:#161b22;color:#e6edf3;border:1px solid #30363d;border-radius:10px;box-shadow:0 10px 36px #000a;padding:12px;font:12px system-ui,sans-serif;display:none}'
    + '#artex-cw-drawer h3{margin:0 0 8px;font-size:14px;display:flex;gap:8px;align-items:center}'
    + '#artex-cw-drawer .cw-row{border-top:1px solid #30363d;padding:10px 0;display:flex;gap:8px;flex-direction:column}'
    + '#artex-cw-drawer .cw-sum{white-space:pre-wrap;word-break:break-word;font-family:ui-monospace,Menlo,monospace;font-size:11px}'
    + '#artex-cw-drawer .cw-meta{color:#8b949e;font-size:11px}'
    + '#artex-cw-drawer button{font:11px system-ui,sans-serif;padding:5px 8px;border-radius:6px;border:1px solid #30363d;background:#21262d;color:#e6edf3;cursor:pointer;margin-right:6px}'
    + '#artex-cw-drawer button.ok{border-color:#3fb950;color:#3fb950}'
    + '#artex-cw-drawer button.bad{border-color:#f85149;color:#f85149}'
    + '#artex-cw-drawer a{color:#2f81f7}'
    + '#artex-cw-task{position:fixed;right:18px;bottom:56px;z-index:2147483000;padding:7px 10px;border-radius:999px;border:1px solid #30363d;background:#161b22;color:#e6edf3;font:11px system-ui,sans-serif;text-decoration:none;box-shadow:0 4px 18px #0008;display:none}'
    + '#artex-cw-task.warn{border-color:#d29922;color:#d29922}'
    + '#artex-cw-task.bad{border-color:#f85149;color:#f85149}';
  document.head.appendChild(style);
  var btn = el('button'); btn.id = 'artex-cw-btn'; btn.type = 'button';
  btn.appendChild(document.createTextNode('Aprovações do control'));
  var count = el('b'); count.textContent = '0'; btn.appendChild(count);
  var drawer = el('div'); drawer.id = 'artex-cw-drawer';
  var taskLink = el('a'); taskLink.id = 'artex-cw-task';
  taskLink.href = '/control/ui/tasks/' + encodeURIComponent(taskId);
  taskLink.target = '_blank'; taskLink.rel = 'noopener';
  document.body.appendChild(taskLink); document.body.appendChild(btn); document.body.appendChild(drawer);
  function pollTask() {
    if (!getToken()) { taskLink.style.display = 'none'; return Promise.resolve(); }
    return api('/control/tasks/' + encodeURIComponent(taskId) + '/summary').then(function (d) {
      if (!d || !d.id) { taskLink.style.display = 'none'; return; }
      var tokens = d.tokens || {}, turns = d.turns || {};
      var suffix = '';
      if (tokens.remaining !== null && tokens.remaining !== undefined) suffix += ' · tokens ' + tokens.remaining.toLocaleString();
      if (d.deadline_remaining_seconds !== null && d.deadline_remaining_seconds !== undefined) suffix += ' · ' + Math.max(0, Math.round(d.deadline_remaining_seconds / 60)) + 'm';
      taskLink.textContent = 'Task #' + taskId + ' · ' + (d.status_label || d.status || 'status') + suffix;
      taskLink.className = (d.terminal && (d.limit_hit || d.status === 'timeout')) ? 'bad' : ((d.paused || (d.warnings && d.warnings.length)) ? 'warn' : '');
      taskLink.style.display = 'inline-block';
      taskLink.title = (d.warnings || []).join(', ');
    }).catch(function () { taskLink.style.display = 'none'; });
  }
  var pending = [];
  function api(path, opts) {
    opts = opts || {};
    var h = {'Accept': 'application/json'}; var t = getToken(); if (t) h['Authorization'] = 'Bearer ' + t;
    if (opts.body !== undefined) h['Content-Type'] = 'application/json';
    return fetch(path, {method: opts.method || 'GET', headers: h, body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined, cache: 'no-store'})
      .then(function (r) { return r.text().then(function (txt) { var d = null; try { d = txt ? JSON.parse(txt) : null; } catch (e) {} if (!r.ok) { var err = new Error((d && d.error && (d.error.message || d.error)) || ('HTTP ' + r.status)); err.status = r.status; throw err; } return d; }); });
  }
  function render() {
    btn.style.display = pending.length ? 'inline-flex' : 'none';
    count.textContent = String(pending.length);
    if (!pending.length) { drawer.style.display = 'none'; return; }
    drawer.textContent = '';
    var h = el('h3'); h.appendChild(document.createTextNode('Aprovações pendentes da task #' + taskId));
    var link = el('a', '', 'abrir console'); link.href = '/control/ui/approvals?task_id=' + encodeURIComponent(taskId); h.appendChild(link);
    drawer.appendChild(h);
    pending.forEach(function (item) {
      var row = el('div', 'cw-row');
      var top = el('div'); top.appendChild(el('strong', '', item.risk || '')); top.appendChild(document.createTextNode(' ' + item.id + ' · ' + (item.action_class || '')));
      row.appendChild(top);
      row.appendChild(el('div', 'cw-sum', item.summary || ''));
      row.appendChild(el('div', 'cw-meta', 'Alvo: ' + (item.target || '—') + ' · expira: ' + (item.expires_at || '—')));
      var actions = el('div');
      function decide(decision) {
        var reason = window.prompt((decision === 'allow' ? 'Aprovar' : 'Negar') + ' ' + item.id + ' — motivo (opcional):', '');
        if (reason === null) return;
        api('/control/approvals/' + encodeURIComponent(item.id) + '/decide', {method: 'POST', body: {decision: decision, reason: reason || ''}})
          .then(function () { return poll(); }).catch(function (err) { alert(err.message); });
      }
      var allow = el('button', 'ok', 'Aprovar'); allow.type = 'button'; allow.onclick = function () { decide('allow'); };
      var deny = el('button', 'bad', 'Negar'); deny.type = 'button'; deny.onclick = function () { decide('deny'); };
      actions.appendChild(allow); actions.appendChild(deny); row.appendChild(actions);
      drawer.appendChild(row);
    });
  }
  function poll() {
    if (!getToken()) { pending = []; btn.style.display = 'none'; return Promise.resolve(); }
    return api('/control/approvals?status=pending&task_id=' + encodeURIComponent(taskId) + '&limit=100').then(function (d) {
      pending = (d && d.approvals) || [];
      render();
    }).catch(function () { if (pending.length) return; });
  }
  btn.onclick = function () { if (!pending.length) return; var open = drawer.style.display === 'block'; drawer.style.display = open ? 'none' : 'block'; if (!open) render(); };
  poll(); pollTask();
  setInterval(function () { poll(); pollTask(); }, 5000);
})();
"""

TASKS_HTML = r"""<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ARTEX Control · Tasks</title>
<style>
:root{color-scheme:dark;--bg:#0d1117;--panel:#161b22;--line:#30363d;--text:#e6edf3;--muted:#8b949e;--accent:#2f81f7;--ok:#3fb950;--bad:#f85149;--warn:#d29922}
*{box-sizing:border-box}body{margin:0;font-family:ui-sans-serif,system-ui,sans-serif;background:var(--bg);color:var(--text)}
header{display:flex;gap:12px;align-items:center;padding:12px 20px;border-bottom:1px solid var(--line);background:var(--panel);position:sticky;top:0;z-index:5}header h1{font-size:16px;margin:0;flex:1}header a{color:var(--muted);text-decoration:none;font-size:13px}
button,input,select{font:inherit;color:var(--text);background:#21262d;border:1px solid var(--line);border-radius:6px;padding:7px 10px}button{cursor:pointer}button:hover{border-color:var(--accent)}button.primary{background:var(--accent);border-color:var(--accent);color:#fff}
main{padding:18px 20px;max-width:1600px;margin:0 auto}.hidden{display:none!important}
#login{max-width:380px;margin:70px auto;background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:22px}#login label{display:block;font-size:12px;color:var(--muted);margin:10px 0 4px}#login input{width:100%}.error{color:var(--bad);font-size:13px;margin-top:8px;min-height:18px}
.toolbar{display:flex;gap:8px;align-items:center;margin-bottom:12px;flex-wrap:wrap}.spacer{flex:1}.meta{color:var(--muted);font-size:12px}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line);border-radius:8px;overflow:hidden}th,td{padding:9px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top;font-size:13px}th{background:#1c2128;color:var(--muted);font-size:11px;text-transform:uppercase}tr:last-child td{border-bottom:0}
.mono{font-family:ui-monospace,Menlo,monospace;font-size:12px}.pill{display:inline-block;padding:2px 7px;border-radius:999px;border:1px solid var(--line);font-size:11px}.pill.ok{color:var(--ok);border-color:var(--ok)}.pill.warn{color:var(--warn);border-color:var(--warn)}.pill.bad{color:var(--bad);border-color:var(--bad)}.pill.muted{color:var(--muted)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:12px;margin-bottom:16px}.card{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:12px}.card h3{margin:0 0 8px;font-size:12px;color:var(--muted);text-transform:uppercase}.card .big{font-size:18px;font-weight:600;margin-bottom:4px}
.bar{height:6px;background:#21262d;border-radius:999px;overflow:hidden;margin-top:6px}.bar>i{display:block;height:100%;background:var(--accent)}.bar.warn>i{background:var(--warn)}.bar.bad>i{background:var(--bad)}
a.link{color:var(--accent);text-decoration:none}.empty{padding:22px;text-align:center;color:var(--muted)}.warnbox{border:1px solid var(--warn);color:var(--warn);padding:8px 10px;border-radius:6px;margin-bottom:12px;font-size:13px}
</style>
</head>
<body>
<header><h1>ARTEX Control · Tasks</h1><a href="/control/ui/approvals">Aprovações</a><a href="/function/tasks/">Painel</a><span id="who" class="meta"></span><button id="refresh" class="hidden">Atualizar</button><button id="logout" class="hidden">Sair</button></header>
<main>
<section id="login"><h2>Entrar no control-plane</h2><form id="loginForm"><label for="username">Usuário</label><input id="username" autocomplete="username" required><label for="password">Senha</label><input id="password" type="password" autocomplete="current-password" required><div style="margin-top:14px"><button class="primary" type="submit" style="width:100%">Entrar</button></div><div id="loginError" class="error"></div></form></section>
<section id="app" class="hidden">
<div class="toolbar"><strong>Tarefas</strong><span id="pendingCount" class="pill muted">0</span><select id="statusFilter"><option value="">Todos os status</option><option value="created">Criadas/ativas</option><option value="timeout">Timeout</option><option value="done">Concluídas</option><option value="failed">Falhas</option></select><label class="meta"><input id="archivedCheck" type="checkbox" style="vertical-align:middle"> incluir arquivadas</label><button id="apply">Filtrar</button><span class="spacer"></span><span id="info" class="meta"></span></div>
<div id="message" class="error"></div>
<table><thead><tr><th>ID</th><th>Task</th><th>Status / motivo</th><th>Goals</th><th>Tokens</th><th>Turns</th><th>Deadline</th><th>Findings</th><th>Ações</th></tr></thead><tbody id="rows"></tbody></table>
<div id="empty" class="empty hidden">Nenhuma tarefa encontrada.</div>
</section>
</main>
<script>
(function(){
'use strict';
var TOKEN_KEY='artex_control_console_token', state={token:'',timer:null};
function $(id){return document.getElementById(id)}
function token(){return state.token||sessionStorage.getItem(TOKEN_KEY)||''}
function setToken(v){state.token=v||'';if(v)sessionStorage.setItem(TOKEN_KEY,v);else sessionStorage.removeItem(TOKEN_KEY)}
function api(path,opts){opts=opts||{};var h={'Accept':'application/json'};if(token())h['Authorization']='Bearer '+token();if(opts.body!==undefined)h['Content-Type']='application/json';return fetch(path,{method:opts.method||'GET',headers:h,body:opts.body!==undefined?JSON.stringify(opts.body):undefined,cache:'no-store'}).then(function(r){return r.text().then(function(t){var d=null;try{d=t?JSON.parse(t):null}catch(e){d={raw:t}}if(!r.ok){var m=(d&&d.error&&(d.error.message||d.error))||('HTTP '+r.status);var e=new Error(String(m));e.status=r.status;throw e}return d})})}
function showLogin(msg){if(state.timer)clearInterval(state.timer);$('app').classList.add('hidden');$('login').classList.remove('hidden');$('refresh').classList.add('hidden');$('logout').classList.add('hidden');$('who').textContent='';if(msg)$('loginError').textContent=msg}
function showApp(){$('login').classList.add('hidden');$('app').classList.remove('hidden');$('refresh').classList.remove('hidden');$('logout').classList.remove('hidden')}
function fmtDur(s){if(s===null||s===undefined)return '—';var n=Math.max(0,Math.round(s));var m=Math.floor(n/60),sec=n%60;if(m>=60){var h=Math.floor(m/60);m=m%60}return (h?h+'h ':'')+m+'m'}
function fmtDate(v){if(!v)return '—';var d=new Date(v);return isNaN(d.getTime())?String(v):d.toLocaleString()}
function pill(text,cls){var e=document.createElement('span');e.className='pill '+cls;e.textContent=text;return e}
function cell(content,cls){var td=document.createElement('td');if(cls)td.className=cls;if(content instanceof Node)td.appendChild(content);else td.textContent=(content===null||content===undefined)?'':String(content);return td}
function statusClass(t){if(t.terminal&&(t.limit_hit||t.status==='timeout'))return 'bad';if(t.paused||t.warnings&&t.warnings.length)return 'warn';if(t.status==='done')return 'ok';return 'muted'}
function render(data){var items=(data&&data.tasks)||[];$('pendingCount').textContent=String(items.length);$('info').textContent='Atualizado '+new Date().toLocaleTimeString();var tb=$('rows');tb.textContent='';$('empty').classList.toggle('hidden',items.length!==0);items.forEach(function(t){var tr=document.createElement('tr');tr.appendChild(cell(t.id,'mono'));tr.appendChild(cell(t.name||'—'));var st=document.createElement('div');st.appendChild(pill(t.status_label||t.status,statusClass(t)));if(t.limit_hit){var x=document.createElement('div');x.className='meta';x.textContent='motivo: '+t.limit_hit;st.appendChild(x)}if(t.paused){var p=document.createElement('div');p.className='meta';p.textContent='pausada em '+fmtDate(t.paused_at);st.appendChild(p)}tr.appendChild(cell(st));tr.appendChild(cell((t.goals?t.goals.met:0)+'/'+(t.goals?t.goals.total:0)));var tk=t.tokens||{};var tok=document.createElement('div');tok.textContent=(tk.used||0).toLocaleString()+(tk.limit?' / '+tk.limit.toLocaleString():'');if(tk.remaining!==null&&tk.remaining!==undefined)tok.appendChild(Object.assign(document.createElement('div'),{className:'meta',textContent:'resta '+tk.remaining.toLocaleString()+' · reserva '+(tk.reserve||0).toLocaleString()}));tr.appendChild(cell(tok));var tu=t.turns||{};var turn=document.createElement('div');turn.textContent=(tu.used||0)+(tu.limit?' / '+tu.limit:'');if(tu.remaining!==null&&tu.remaining!==undefined)turn.appendChild(Object.assign(document.createElement('div'),{className:'meta',textContent:'resta '+tu.remaining+' · reserva '+(tu.reserve||0)}));tr.appendChild(cell(turn));var dl=document.createElement('div');dl.textContent=fmtDur(t.deadline_remaining_seconds);dl.appendChild(Object.assign(document.createElement('div'),{className:'meta',textContent:fmtDate(t.deadline_at)}));tr.appendChild(cell(dl));var f=t.findings||{};tr.appendChild(cell((f.total||0)+' total · '+(f.verified||0)+' verificados'));var act=document.createElement('div');var a=document.createElement('a');a.className='link';a.href='/control/ui/tasks/'+encodeURIComponent(t.id);a.textContent='detalhes';act.appendChild(a);var a2=document.createElement('a');a2.className='link';a2.href='/function/tasks/detail/?id='+encodeURIComponent(t.id);a2.textContent=' · painel';a2.style.marginLeft='6px';act.appendChild(a2);tr.appendChild(cell(act));tb.appendChild(tr)})}
function load(){if(!token())return Promise.resolve();var params=new URLSearchParams();params.set('limit','100');var s=$('statusFilter').value;if(s)params.set('status',s);if($('archivedCheck').checked)params.set('include_archived','1');return api('/control/tasks?'+params.toString()).then(render).catch(function(e){if(e.status===401){setToken('');showLogin('Sessão expirada.')}else $('message').textContent=e.message})}
function check(){if(!token()){showLogin('');return}api('/control/me').then(function(me){$('who').textContent=(me&&me.principal?me.principal:'')+(me&&me.role?' ('+me.role+')':'');try{if(token())localStorage.setItem('artex_token',token())}catch(e){}showApp();load();if(state.timer)clearInterval(state.timer);state.timer=setInterval(load,5000)}).catch(function(){setToken('');showLogin('')})}
$('loginForm').addEventListener('submit',function(ev){ev.preventDefault();$('loginError').textContent='';api('/api/auth/login',{method:'POST',body:{username:$('username').value.trim(),password:$('password').value}}).then(function(d){if(!d||!d.token)throw new Error('login não retornou token');setToken(d.token);try{localStorage.setItem('artex_token',d.token)}catch(e){}$('password').value='';check()}).catch(function(e){$('loginError').textContent=e.message})});
$('logout').onclick=function(){setToken('');showLogin('')};$('refresh').onclick=function(){load()};$('apply').onclick=function(){load()};$('statusFilter').onchange=function(){load()};$('archivedCheck').onchange=function(){load()};check();
})();
</script>
</body></html>"""

TASK_DETAIL_HTML = r"""<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ARTEX Control · Task</title>
<style>
:root{color-scheme:dark;--bg:#0d1117;--panel:#161b22;--line:#30363d;--text:#e6edf3;--muted:#8b949e;--accent:#2f81f7;--ok:#3fb950;--bad:#f85149;--warn:#d29922}
*{box-sizing:border-box}body{margin:0;font-family:ui-sans-serif,system-ui,sans-serif;background:var(--bg);color:var(--text)}
header{display:flex;gap:12px;align-items:center;padding:12px 20px;border-bottom:1px solid var(--line);background:var(--panel);position:sticky;top:0;z-index:5}header h1{font-size:16px;margin:0;flex:1}header a{color:var(--muted);text-decoration:none;font-size:13px}
button,input{font:inherit;color:var(--text);background:#21262d;border:1px solid var(--line);border-radius:6px;padding:7px 10px}button{cursor:pointer}button:hover{border-color:var(--accent)}button.primary{background:var(--accent);border-color:var(--accent);color:#fff}
main{padding:18px 20px;max-width:1600px;margin:0 auto}.hidden{display:none!important}
#login{max-width:380px;margin:70px auto;background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:22px}#login label{display:block;font-size:12px;color:var(--muted);margin:10px 0 4px}#login input{width:100%}.error{color:var(--bad);font-size:13px;margin-top:8px;min-height:18px}
.meta{color:var(--muted);font-size:12px}.mono{font-family:ui-monospace,Menlo,monospace;font-size:12px}.pill{display:inline-block;padding:2px 7px;border-radius:999px;border:1px solid var(--line);font-size:11px}.pill.ok{color:var(--ok);border-color:var(--ok)}.pill.warn{color:var(--warn);border-color:var(--warn)}.pill.bad{color:var(--bad);border-color:var(--bad)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:12px;margin-bottom:16px}.card{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:12px}.card h3{margin:0 0 8px;font-size:12px;color:var(--muted);text-transform:uppercase}.card .big{font-size:18px;font-weight:600;margin-bottom:4px}
.bar{height:6px;background:#21262d;border-radius:999px;overflow:hidden;margin-top:6px}.bar>i{display:block;height:100%;background:var(--accent)}.bar.warn>i{background:var(--warn)}.bar.bad>i{background:var(--bad)}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line);border-radius:8px;overflow:hidden}th,td{padding:9px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top;font-size:13px}th{background:#1c2128;color:var(--muted);font-size:11px;text-transform:uppercase}tr:last-child td{border-bottom:0}.warnbox{border:1px solid var(--warn);color:var(--warn);padding:8px 10px;border-radius:6px;margin-bottom:12px;font-size:13px}.actions{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px}.link{color:var(--accent);text-decoration:none}.empty{padding:22px;text-align:center;color:var(--muted)}
</style>
</head>
<body>
<header><h1>ARTEX Control · Task</h1><a href="/control/ui/tasks">← Tasks</a><a href="/control/ui/approvals">Aprovações</a><a id="panelLink" class="link" href="/function/tasks/">Painel</a><span id="who" class="meta"></span><button id="refresh" class="hidden">Atualizar</button><button id="logout" class="hidden">Sair</button></header>
<main>
<section id="login"><h2>Entrar no control-plane</h2><form id="loginForm"><label for="username">Usuário</label><input id="username" autocomplete="username" required><label for="password">Senha</label><input id="password" type="password" autocomplete="current-password" required><div style="margin-top:14px"><button class="primary" type="submit" style="width:100%">Entrar</button></div><div id="loginError" class="error"></div></form></section>
<section id="app" class="hidden">
<div class="actions"><button id="dlMd" class="primary">Baixar relatório Markdown</button><button id="dlJson">Baixar relatório JSON</button><span id="msg" class="error"></span></div>
<div id="warnings"></div>
<div id="cards" class="cards"></div>
<div class="card" style="margin-bottom:16px"><h3>Dados da task</h3><div id="taskInfo" class="meta"></div></div>
<h2 style="font-size:15px">Achados</h2>
<div id="findings"></div>
</section>
</main>
<script>
(function(){
'use strict';
var TOKEN_KEY='artex_control_console_token',state={token:'',timer:null};
var m=location.pathname.match(/\/control\/ui\/tasks\/([0-9]+)/);var TASK_ID=m?m[1]:'';
function $(id){return document.getElementById(id)}
function token(){return state.token||sessionStorage.getItem(TOKEN_KEY)||''}
function setToken(v){state.token=v||'';if(v)sessionStorage.setItem(TOKEN_KEY,v);else sessionStorage.removeItem(TOKEN_KEY)}
function api(path,opts){opts=opts||{};var h={'Accept':'application/json'};if(token())h['Authorization']='Bearer '+token();if(opts.body!==undefined)h['Content-Type']='application/json';return fetch(path,{method:opts.method||'GET',headers:h,body:opts.body!==undefined?JSON.stringify(opts.body):undefined,cache:'no-store'}).then(function(r){return r.text().then(function(t){var d=null;try{d=t?JSON.parse(t):null}catch(e){d={raw:t}}if(!r.ok){var msg=(d&&d.error&&(d.error.message||d.error))||('HTTP '+r.status);var e=new Error(String(msg));e.status=r.status;throw e}return {data:d,text:t}})})}
function showLogin(msg){if(state.timer)clearInterval(state.timer);$('app').classList.add('hidden');$('login').classList.remove('hidden');$('refresh').classList.add('hidden');$('logout').classList.add('hidden');if(msg)$('loginError').textContent=msg}
function showApp(){$('login').classList.add('hidden');$('app').classList.remove('hidden');$('refresh').classList.remove('hidden');$('logout').classList.remove('hidden')}
function fmtDur(s){if(s===null||s===undefined)return '—';var n=Math.max(0,Math.round(s)),m=Math.floor(n/60),sec=n%60;if(m>=60){var h=Math.floor(m/60);m=m%60}return (h?h+'h ':'')+m+'m'}
function fmtDate(v){if(!v)return '—';var d=new Date(v);return isNaN(d.getTime())?String(v):d.toLocaleString()}
function pill(text,cls){var e=document.createElement('span');e.className='pill '+cls;e.textContent=text;return e}
function card(title,big,small,barClass,barPct){var d=document.createElement('div');d.className='card';d.appendChild(Object.assign(document.createElement('h3'),{textContent:title}));d.appendChild(Object.assign(document.createElement('div'),{className:'big',textContent:big}));if(small)d.appendChild(Object.assign(document.createElement('div'),{className:'meta',textContent:small}));if(barPct!==null&&barPct!==undefined){var b=document.createElement('div');b.className='bar '+(barClass||'');var i=document.createElement('i');i.style.width=Math.max(0,Math.min(100,barPct))+'%';b.appendChild(i);d.appendChild(b)}return d}
function statusClass(t){if(t.terminal&&(t.limit_hit||t.status==='timeout'))return 'bad';if(t.paused||t.warnings&&t.warnings.length)return 'warn';if(t.status==='done')return 'ok';return ''}
function renderSummary(t,cb){document.title='Task #'+t.id+' · ARTEX Control';$('panelLink').href=t.panel_url||('/function/tasks/detail/?id='+encodeURIComponent(t.id));var warn=$('warnings');warn.textContent='';if(t.warnings&&t.warnings.length){var w=document.createElement('div');w.className='warnbox';w.textContent='Avisos: '+t.warnings.join(', ');warn.appendChild(w)}
var cards=$('cards');cards.textContent='';
var tk=t.tokens||{};var pct=(tk.limit&&tk.used!==undefined)?(tk.used/tk.limit*100):null;cards.appendChild(card('Tokens',(tk.used||0).toLocaleString()+' / '+(tk.limit||'—'),'restante '+(tk.remaining!==null&&tk.remaining!==undefined?tk.remaining.toLocaleString():'—')+' · reserva '+(tk.reserve||0).toLocaleString(),pct>=95?'bad':(pct>=80?'warn':''),pct));
var tu=t.turns||{};var p2=(tu.limit&&tu.used!==undefined)?(tu.used/tu.limit*100):null;cards.appendChild(card('Turns',(tu.used||0)+' / '+(tu.limit||'—'),'restante '+(tu.remaining!==null&&tu.remaining!==undefined?tu.remaining:'—')+' · reserva '+(tu.reserve||0),p2>=95?'bad':(p2>=80?'warn':''),p2));
cards.appendChild(card('Deadline',fmtDur(t.deadline_remaining_seconds),fmtDate(t.deadline_at),t.deadline_remaining_seconds!==null&&t.deadline_remaining_seconds<=600?'warn':''));
var f=t.findings||{};cards.appendChild(card('Goals / Achados',(t.goals?t.goals.met:0)+'/'+(t.goals?t.goals.total:0)+' goals',(f.total||0)+' achados · '+(f.verified||0)+' verificados'));
cards.appendChild(card('Status',t.status_label||t.status,'motivo: '+(t.limit_hit||t.end_reason||'—')));
var info=$('taskInfo');info.textContent='';
function line(label,value){var d=document.createElement('div');d.textContent=label+': '+(value===null||value===undefined?'—':value);info.appendChild(d)}
line('ID',t.id);line('Nome',t.name);line('Status bruto',t.status);line('End reason',t.end_reason);line('Deadline',fmtDate(t.deadline_at));line('Criada',fmtDate(t.created_at));line('Concluída',fmtDate(t.completed_at));line('Elapsed',fmtDur(t.elapsed_seconds));line('Captura',t.capture&&t.capture.traffic_capture?'ligada':'desligada');line('Auto-binding',t.capture&&t.capture.agent_traffic_binding?'ligado':'desligado');line('Aprovações control pendentes',t.approvals_pending);if(cb)line('Control budget',cb.status?JSON.stringify(cb.status.task||cb.status):'—');line('Goal',t.goal)}
function renderFindings(d){var box=$('findings');box.textContent='';var items=(d&&d.findings)||[];if(!items.length){box.appendChild(Object.assign(document.createElement('div'),{className:'empty',textContent:'Nenhum achado registrado.'}));return}var table=document.createElement('table');var thead=document.createElement('thead');thead.innerHTML='<tr><th>ID</th><th>Severidade</th><th>Status</th><th>Verificação / PoE</th><th>Report</th><th>Bindings</th><th>Resumo</th></tr>';table.appendChild(thead);var tb=document.createElement('tbody');items.forEach(function(x){var tr=document.createElement('tr');tr.appendChild(Object.assign(document.createElement('td'),{className:'mono',textContent:'#'+x.id}));tr.appendChild(Object.assign(document.createElement('td'),{textContent:x.severity}));tr.appendChild(Object.assign(document.createElement('td'),{textContent:x.status||'—'}));tr.appendChild(Object.assign(document.createElement('td'),{textContent:(x.verification_status||'—')+' · L'+(x.poe_level===null||x.poe_level===undefined?'—':x.poe_level)}));tr.appendChild(Object.assign(document.createElement('td'),{textContent:(x.report_state||'—')+' · '+(x.report_length||0)+' bytes'}));var bd=document.createElement('td');if(x.bindings&&x.bindings.length){x.bindings.forEach(function(b){var d=document.createElement('div');d.className='mono';d.textContent=(b.role||'proof')+': '+(b.source_traffic_id||b.snapshot_id);bd.appendChild(d)})}else bd.textContent='0';tr.appendChild(bd);tr.appendChild(Object.assign(document.createElement('td'),{textContent:(x.summary||'').slice(0,600)}));tb.appendChild(tr)});table.appendChild(tb);box.appendChild(table)}
function load(){if(!token()||!TASK_ID)return;api('/control/tasks/'+encodeURIComponent(TASK_ID)+'/summary').then(function(r){var t=r.data;return Promise.all([api('/control/tasks/'+encodeURIComponent(TASK_ID)+'/findings').catch(function(){return {data:{findings:[]}}}),api('/control/budgets/status?task_id='+encodeURIComponent(TASK_ID)).then(function(x){return x.data}).catch(function(){return null})]).then(function(res){renderSummary(t,res[1]);renderFindings(res[0].data)})}).catch(function(e){if(e.status===401){setToken('');showLogin('Sessão expirada.')}else $('msg').textContent=e.message})}
function download(fmt){api('/control/tasks/'+encodeURIComponent(TASK_ID)+'/report?format='+fmt).then(function(r){var blob=new Blob([r.text],{type:fmt==='markdown'?'text/markdown':'application/json'});var a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download='task-'+TASK_ID+'.'+(fmt==='markdown'?'md':'json');document.body.appendChild(a);a.click();setTimeout(function(){URL.revokeObjectURL(a.href);a.remove()},1000)}).catch(function(e){$('msg').textContent=e.message})}
function check(){if(!token()){showLogin('');return}if(!TASK_ID){$('msg').textContent='task id ausente';return}api('/control/me').then(function(me){$('who').textContent=(me&&me.principal?me.principal:'')+(me&&me.role?' ('+me.role+')':'');showApp();load();if(state.timer)clearInterval(state.timer);state.timer=setInterval(load,5000)}).catch(function(){setToken('');showLogin('')})}
$('loginForm').addEventListener('submit',function(ev){ev.preventDefault();$('loginError').textContent='';api('/api/auth/login',{method:'POST',body:{username:$('username').value.trim(),password:$('password').value}}).then(function(r){var d=r.data;if(!d||!d.token)throw new Error('login não retornou token');setToken(d.token);try{localStorage.setItem('artex_token',d.token)}catch(e){}$('password').value='';check()}).catch(function(e){$('loginError').textContent=e.message})});
$('logout').onclick=function(){setToken('');showLogin('')};$('refresh').onclick=function(){load()};$('dlMd').onclick=function(){download('markdown')};$('dlJson').onclick=function(){download('json')};check();
})();
</script>
</body></html>"""

NAV_JS = r"""
(function () {
  'use strict';
  if (window.__artexControlNavLoaded) return;
  window.__artexControlNavLoaded = true;
  var MARK = 'data-artex-control-nav';
  var FALLBACK = 'data-artex-control-nav-fallback';
  var scheduled = false;
  function removeFallback() {
    var falls = document.querySelectorAll('[' + FALLBACK + ']');
    for (var i = 0; i < falls.length; i++) falls[i].remove();
  }
  function addSidebar() {
    if (document.querySelector('[' + MARK + ']')) {
      removeFallback();
      return true;
    }
    var sidebar = document.querySelector('[data-sidebar="sidebar"]');
    if (!sidebar) return false;
    var candidates = Array.prototype.slice.call(sidebar.querySelectorAll('a[data-sidebar="menu-button"][href="/function/tasks/"]'));
    var tasksLink = null;
    var taskLabel = '';
    for (var c = 0; c < candidates.length; c++) {
      var label = (candidates[c].innerText || '').trim();
      if (!label || label.indexOf('ARTEX') === 0) continue;
      tasksLink = candidates[c];
      taskLabel = label;
      break;
    }
    if (!tasksLink) return false;
    var item = tasksLink.closest('li[data-sidebar="menu-item"]') || tasksLink.parentElement;
    if (!item || !item.parentElement) return false;
    var clone = item.cloneNode(true);
    var link = clone.querySelector('a[data-sidebar="menu-button"]') || clone.querySelector('a');
    if (!link) return false;
    link.setAttribute('href', '/control/ui/tasks');
    link.setAttribute('title', 'ARTEX Control');
    link.setAttribute('data-active', 'false');
    var replaced = false;
    var spans = link.querySelectorAll('span');
    for (var i = 0; i < spans.length; i++) {
      var spanLabel = (spans[i].textContent || '').trim();
      if (spanLabel === taskLabel || spanLabel === 'Tasks' || spanLabel === 'Tarefas') {
        spans[i].textContent = 'ARTEX Control';
        replaced = true;
        break;
      }
    }
    if (!replaced) {
      var label = document.createElement('span');
      label.textContent = 'ARTEX Control';
      link.appendChild(label);
    }
    clone.setAttribute(MARK, '1');
    item.parentElement.insertBefore(clone, item.nextSibling);
    removeFallback();
    return true;
  }
  function addFallback() {
    var hasSidebar = !!document.querySelector('[data-sidebar="sidebar"]');
    if (hasSidebar || document.querySelector('[' + FALLBACK + ']')) return;
    // Anonymous access to /function/tasks is redirected by the panel to /login.
    // The login page has no sidebar, so keep a visible Control entry in the DOM.
    var isLogin = location.pathname.indexOf('/login') === 0 || !!document.querySelector('input[type="password"]');
    if (!isLogin) return;
    var a = document.createElement('a');
    a.href = '/control/ui/tasks';
    a.textContent = 'ARTEX Control';
    a.setAttribute(FALLBACK, '1');
    a.setAttribute('aria-label', 'ARTEX Control');
    a.style.cssText = 'position:fixed;top:16px;right:16px;z-index:2147483000;display:inline-flex;align-items:center;gap:6px;padding:8px 12px;border-radius:8px;border:1px solid rgba(148,163,184,.45);background:rgba(15,23,42,.92);color:#f8fafc;font:600 13px/1.2 ui-sans-serif,system-ui,sans-serif;text-decoration:none;box-shadow:0 4px 16px rgba(0,0,0,.18)';
    a.addEventListener('mouseenter', function () { a.style.background = 'rgba(30,41,59,.98)'; });
    a.addEventListener('mouseleave', function () { a.style.background = 'rgba(15,23,42,.92)'; });
    document.body.appendChild(a);
  }
  function run() {
    scheduled = false;
    if (addSidebar()) return;
    addFallback();
  }
  function schedule() {
    if (scheduled) return;
    scheduled = true;
    setTimeout(run, 0);
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', schedule);
  else schedule();
  // Keep observing through client-side redirects/hydration (e.g. /tasks -> /login).
  var observer = new MutationObserver(function () { schedule(); });
  observer.observe(document.documentElement, {childList: true, subtree: true});
})();
"""

_ASSETS = {
    "/control/ui": ("text/html; charset=utf-8", CONSOLE_HTML),
    "/control/ui/": ("text/html; charset=utf-8", CONSOLE_HTML),
    "/control/ui/approvals": ("text/html; charset=utf-8", CONSOLE_HTML),
    "/control/ui/approvals/": ("text/html; charset=utf-8", CONSOLE_HTML),
    "/control/ui/tasks": ("text/html; charset=utf-8", TASKS_HTML),
    "/control/ui/tasks/": ("text/html; charset=utf-8", TASKS_HTML),
    "/control/ui/widget.js": ("application/javascript; charset=utf-8", WIDGET_JS),
    "/control/ui/nav.js": ("application/javascript; charset=utf-8", NAV_JS),
}


def asset_for_path(path: str):
    if path in _ASSETS:
        return _ASSETS[path]
    if re.fullmatch(r"/control/ui/tasks/[0-9]+(?:/findings)?/?", path):
        return ("text/html; charset=utf-8", TASK_DETAIL_HTML)
    return None



def inject_widget(html: str) -> str:
    if not html:
        return html
    if "/control/ui/widget.js?v=3" in html:
        return html
    snippet = (
        '<script src="/control/ui/nav.js?v=1" defer></script>'
        '<script src="/control/ui/widget.js?v=3" defer></script>'
    )
    lower = html.lower()
    idx = lower.rfind("</body>")
    if idx >= 0:
        return html[:idx] + snippet + html[idx:]
    return html + snippet

/* The app's own settings on its Settings tab (Podman settings protocol 2, app-settings/README.md): a form built from
   the fields the app's package declares, its maintenance actions and the state of the last background apply. The
   package checks, stores and applies every value; a secret typed here goes to the service helper's stdin only and
   is kept in memory until it is sent. Omnigent's protocol 1 page (omnigent-settings.js) keeps its own form. Labels,
   descriptions, values and logs come from the package and are shown with textContent only. The answer of
   app-settings-get is shared with the Info (version) and Documents tabs. */
window.woowPackageSettings = (() => {
  'use strict';
  const helper = '/usr/local/libexec/woowtech-cockpit-services';
  // Apps whose Podman package carries the settings contract, by main service: APP_SETTINGS of
  // services/service-manager.py (tests/test_services.py compares the two lists).
  const PACKAGES = ['pi-web.service', 'emqx.service', 'n8n.service', 'nextcloud-app.service', 'odoo.service',
    'litellm.service', 'hermes-agent.service', 'omnigent-server.service', 'open-design.service', 'code-server.service',
    'headscale.service', 'woow-cf-tunnel.service', 'woowtechbot.service', 'woow-tailscale.service'];
  // A background apply is followed every 5 s at first and more calmly the longer the page follows it (an install-mode
  // change may run an upgrade script for 15 minutes or more); measured with the browser's clock, never against the
  // host's timestamps. The engine's apply_timeout ends every job, so the page never gives up.
  // [followed for less than (ms), poll interval (ms)]
  const POLL_STEPS = [[60000, 5000], [300000, 10000], [900000, 15000], [Infinity, 30000]];
  // Longer than the helper can take, so that the helper always answers first: waiting for a free place (10 s), the
  // call's own deadline (get 120 s, apply and action 90 s, doc 60 s) and stopping it (at most 35 s when systemd is
  // slow); apply and action make a fresh get first and write an audit line. A page that stops waiting closes the
  // channel, which ends the helper and stops the call.
  const TIMEOUT = { get: 180000, apply: 330000, action: 330000, doc: 120000 };
  const APPLY = {
    runtime: '儲存後重新啟動服務生效（已停止的應用不會被啟動，下次啟動時生效）',
    install: '套用時會重新執行安裝程式並重新啟動服務',
    first: '只在第一次安裝時使用'
  };
  // install.sh starts the app's units like a manual re-install, even when the owner stopped the app. A package may
  // wrap it differently (the CF Tunnel package only updates a stopped tunnel); its field descriptions say so.
  const STOPPED_INSTALL = '這項設定要重新執行安裝程式才會生效；應用目前已停止，套用後通常會被啟動（欄位說明另有寫明時以說明為準）。';
  const PROBLEMS = {
    'not-an-option': '設定檔裡目前的值不在選項中，請重新選擇。',
    'not-a-number': '設定檔裡目前的值不是數字，請重新填寫。',
    'not-a-boolean': '設定檔裡目前的值無法判斷是開或關，請重新設定。',
    'invalid-value': '設定檔裡目前的值不符合規則，請重新填寫。',
    'inconsistent': '設定檔裡對應的幾個值不一致；儲存這一項後會統一。',
    'env-block-invalid': '自訂環境變數區塊的格式不正確；儲存後會重新寫入。',
    'secret-unknown': '暫時無法確認這個值是否已設定。'
  };
  const FAILURES = {
    'install-failed': '安裝程式停止了', 'action-failed': '維護動作的程式停止了', 'restart-failed': '服務沒有成功重新啟動',
    timeout: '沒有在時間內完成', 'start-failed': '無法啟動背景套用', 'unknown-action': '這個維護動作已不在目前的套件版本裡',
    partial: '只保存了一部分'
  };
  const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
  // The app and the account it belongs to (stacks.js): alice's n8n and bob's n8n are told apart in every heading,
  // confirmation and result.
  const who = app => window.woowStacks?.who?.(app) || `「${app?.name ?? ''}」`;
  const owner = app => window.woowStacks?.owner?.(app) || '';
  // Package text in a dialog or status line: one line, cut to `max` (stacks.js). Every dialog ends with the app and
  // its account, written by the page: package text in between cannot pass for another account or another question.
  const line = (text, max = 200) => window.woowStacks.oneLine(text, max);
  const target = app => `\n\n對象：${who(app)}`;
  // The helper stopped an apply or action at its deadline, or the page stopped waiting: what happened is not known.
  const UNCONFIRMED = '結果未確認：頁面沒有收到可靠的回覆，操作可能已經完成、還在進行或已被中止。請按「重新讀取設定」查看目前的值與上次作業的狀態，確認前不要重複執行。';
  // The package refused because another run was going on (a second tab, another admin); that run has ended.
  const OTHER_ENDED = '另一個作業已經結束；剛才在這裡送出的操作沒有執行，需要時請確認目前的設定後再送出一次。';
  const NOT_RUN = '這裡送出的操作沒有執行。';
  const states = new Map();

  function el(tag, text, cls) { const n = document.createElement(tag); if (text !== undefined) n.textContent = text; if (cls) n.className = cls; return n; }
  function button(text, cls, fn) { const b = el('button', text, cls); b.type = 'button'; b.addEventListener('click', fn); return b; }
  const key = app => `${app.scope}/${app.main.id}`;
  const running = s => ['queued', 'running'].includes(s.data?.apply?.state);
  const control = value => [...value].some(ch => ch.codePointAt(0) < 32 || ch.codePointAt(0) === 127);
  // The engine writes the host's local time as 2026-12-09T10:15:00+0800; shown in the browser's time zone.
  const iso = t => typeof t === 'string' ? t.replace(/([+-]\d\d)(\d\d)$/, '$1:$2') : '';
  const when = t => {
    const d = new Date(iso(t));
    return Number.isFinite(d.getTime()) ? d.toLocaleString('zh-TW', { hour12: false, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' }) : '';
  };
  const startedAt = a => Date.parse(iso(a?.started_at || a?.requested_at));
  const duration = seconds => seconds >= 60 ? `${Math.floor(seconds / 60)} 分 ${seconds % 60} 秒` : `${seconds} 秒`;
  // Read-only exactly as the manifest says: the engine marks a first-install field readonly once the package is
  // installed, and apply: first alone is enough for the page too.
  const locked = (s, f) => f.readonly === true || (f.apply === 'first' && s.data?.installed !== false);
  const stopped = app => !['active', 'activating', 'reloading'].includes(app?.main?.active);
  const focusable = node => node?.matches?.('input, select, textarea') ? node : node?.querySelector?.('input, select, textarea') || null;

  // The package requires a real node name. Only the browser can omit an edit to a known, valid name.
  const tailscaleHostname = (s, f) => s.app.main.id === 'woow-tailscale.service' &&
    s.data.schema === 2 && s.data.app === 'woow-tailscale' && f.key === 'hostname' &&
    f.type === 'text' && f.env === 'TS_HOSTNAME' && f.apply === 'install' && f.required === true;

  function canKeepHostname(s, f) {
    if (!tailscaleHostname(s, f) || s.data.installed !== true || locked(s, f) || !f.confirm_change ||
        s.data.problems?.hostname || s.readFailed) return false;
    const name = s.data.values?.hostname;
    return typeof name === 'string' && name !== 'woow-node' &&
      /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(name);
  }

  function supports(app) {
    return Boolean(app && !app.other && !app.unmanaged && PACKAGES.includes(app.main?.id) && String(app.scope).startsWith('user:'));
  }

  function stateOf(app) {
    if (!states.has(key(app))) {
      states.set(key(app), { app, data: null, error: '', loading: null, draft: {}, clear: new Set(), notice: '', invalid: '',
        fieldError: '', focus: '', applying: false, refused: false, replay: false, timer: 0, pollStarted: 0, section: null, ctx: {}, docs: {},
        advancedOpen: false, advancedActionsOpen: false });
    }
    const s = states.get(key(app));
    s.app = app;
    return s;
  }

  function run(args, input, timeout) {
    return new Promise((resolve, reject) => {
      let out = '', done = false;
      const proc = window.cockpit.spawn([helper, ...args], { superuser: 'require', err: 'message' });
      const timer = setTimeout(() => { if (done) return; done = true; proc.close?.('timeout'); reject(Object.assign(Error('操作逾時，請重新讀取確認狀態。'), { unconfirmed: true })); }, timeout);
      proc.stream(chunk => { out += chunk; });
      if (input !== undefined) proc.input(input);
      proc.then(rest => {
        if (done) return; done = true; clearTimeout(timer);
        try { const v = JSON.parse(out + (rest || '')); if (v.error) throw Error(v.error); resolve(v); } catch (e) { reject(e); }
      }, (e, rest) => {
        if (done) return; done = true; clearTimeout(timer);
        let m; try { m = JSON.parse(out + (rest || '')).error; } catch { /* not JSON */ }
        reject(Error(m || e.message || '請在 Cockpit 開啟管理員存取權限後重試。'));
      });
    });
  }

  // New answer of the package. paint() fills an env_list's draft with the stored rows: rows nobody edited are dropped
  // here, or they would come back as a change of this page after another run stored new ones.
  function take(s, data) {
    const rows = list => JSON.stringify((Array.isArray(list) ? list : []).map(row => [String(row.name ?? ''), String(row.value ?? '')]));
    for (const f of fieldsOf(s)) {
      if (f.type === 'env_list' && f.key in s.draft && rows(s.draft[f.key]) === rows(s.data.values?.[f.key])) delete s.draft[f.key];
    }
    s.data = data;
  }

  /** The shared answer of app-settings-get (fetched once per opened app); resolves to the app's state. */
  function load(app, force = false) {
    if (!supports(app)) return Promise.resolve(null);
    const s = stateOf(app);
    if (s.loading) return s.loading;
    if ((s.data || s.error) && !force) return Promise.resolve(s);
    const readSeq = s.readSeq = (s.readSeq || 0) + 1;
    s.loading = run(['app-settings-get', app.scope, app.main.id], undefined, TIMEOUT.get).then(data => {
      if (readSeq !== s.readSeq) return;
      if (!data.ok) throw Error(data.message || '無法讀取設定。');
      take(s, data);
      s.error = ''; s.readFailed = false;
    }).catch(e => {
      if (readSeq !== s.readSeq) return;
      s.readFailed = true;
      if (s.data) s.notice = (s.notice.includes('結果未確認') ? s.notice.split(' 無法重新讀取設定：')[0] + ' ' : '') + '無法重新讀取設定：' + e.message; else s.error = e.message;
    }).then(() => { s.loading = null; if (running(s) && s.section?.isConnected && !s.timer) schedule(app); return s; });
    return s.loading;
  }

  // A post-operation check must start after any read that was already in flight.
  async function verifyAfterOperation(app) {
    const s = stateOf(app);
    s.verifying = true;
    try { if (s.loading) await s.loading; await load(app, true); }
    finally { s.verifying = false; }
  }

  function peek(app) { return supports(app) ? stateOf(app) : null; }

  /** A newly opened app reads its settings and documents again, unless an apply is being followed. */
  function forget(app) {
    if (!supports(app)) return;
    const s = stateOf(app);
    if (s.loading || s.applying || running(s) || s.unconfirmed || s.readFailed) return;
    Object.assign(s, { data: null, error: '', draft: {}, clear: new Set(), notice: '', invalid: '', fieldError: '', focus: '',
      refused: false, replay: false, docs: {}, advancedOpen: false });
  }

  /** The package's guide or changelog: {markdown, truncated} or {error}; cached for the opened app. */
  function doc(app, name) {
    const s = stateOf(app);
    if (!s.docs[name]) {
      s.docs[name] = run(['app-settings-doc', app.scope, app.main.id, name], undefined, TIMEOUT.doc)
        .then(data => data.ok ? { markdown: String(data.markdown ?? ''), truncated: data.truncated === true }
          : { error: data.message || '套件沒有提供這份文件。' })
        .catch(e => { delete s.docs[name]; return { error: e.message }; });
    }
    return s.docs[name];
  }

  // ---- the form -------------------------------------------------------------------------------------------------
  const fieldsOf = s => (Array.isArray(s.data?.fields) ? s.data.fields : []).filter(f => f && typeof f.key === 'string');
  const labelOf = (s, name) => line(fieldsOf(s).find(f => f.key === name)?.label || name, 80);
  const actionLabel = (s, id) => line((Array.isArray(s.data?.actions) ? s.data.actions : []).find(a => a?.id === id)?.label || id, 80);

  function shown(field, value) {
    if (field.type === 'boolean') return value === true ? '開啟' : value === false ? '關閉' : String(value ?? '');
    if (field.type === 'env_list') return `${Array.isArray(value) ? value.length : 0} 筆`;
    if (field.type === 'select') return (field.options || []).find(o => o.value === value)?.label || String(value ?? '') || '（未設定）';
    const text = value === null || value === undefined ? '' : String(value);
    return text || '（空白）';
  }

  // Protocol 2 describes this as text and does not publish its pattern. Specialize only
  // the known public Bot contract. Keep unfamiliar definitions and stored values editable as text.
  const manualTurns = Symbol('manual turns draft');  // keep across repaints, never an outgoing field
  const turnCount = /^(?:[1-9]|[1-5][0-9]|6[0-4])$/;
  function botTurns(s, f) {
    const current = s.data.values?.[f.key];
    return s.data.schema === 2 && s.app.main.id === 'woowtechbot.service' && s.data.app === 'woowtechbot' &&
      f.key === 'turns_max_running' && f.type === 'text' && f.env === 'WTB_TURNS_MAX_RUNNING' &&
      f.group === 'app' && f.required === true && f.maxlength === 4 && f.placeholder === '3 或 auto' && f.default === '3' &&
      f.apply === 'runtime' && Array.isArray(f.restart) && f.restart.length === 1 && f.restart[0] === s.app.main.id &&
      !s.data.problems?.[f.key] && typeof current === 'string' && (current === 'auto' || turnCount.test(current));
  }

  /** {set, clear, confirm} of what was changed in the form, or {error: [field, message]}. */
  function collect(s) {
    const values = s.data.values || {}, set = {}, clear = [];
    for (const f of fieldsOf(s)) {
      if (locked(s, f)) continue;
      const label = f.label || f.key;
      if (f.type === 'password') {
        if (s.clear.has(f.key)) { clear.push(f.key); continue; }
        const typed = s.draft[f.key];
        if (typed) {
          if (control(typed)) return { error: [f.key, `${label}不能包含換行或控制字元。`] };
          set[f.key] = typed;
        }
        continue;
      }
      if (!(f.key in s.draft)) continue;
      const raw = s.draft[f.key], original = values[f.key];
      if (botTurns(s, f) && raw !== 'auto' && !turnCount.test(raw)) {
        return { error: [f.key, label + '請填入 1 到 64 的整數，或勾選「自動」。'] };
      }
      let value;
      if (f.type === 'boolean') {
        value = raw === true;
        if (value === original) continue;
      } else if (f.type === 'number') {
        const text = String(raw).trim();
        if (text === '' && (original === null || original === undefined || original === '')) continue;
        value = Number(text);
        if (text === '' || !Number.isFinite(value)) return { error: [f.key, `${label}請填入數字。`] };
        if (f.integer !== false && !Number.isInteger(value)) return { error: [f.key, `${label}必須是整數。`] };
        if ((typeof f.min === 'number' && value < f.min) || (typeof f.max === 'number' && value > f.max)) {
          return { error: [f.key, `${label}必須介於 ${f.min ?? '—'} 到 ${f.max ?? '—'}。`] };
        }
        if (value === original) continue;
      } else if (f.type === 'env_list') {
        value = raw.map(row => ({ name: row.name.trim(), value: row.value.trim() })).filter(row => row.name || row.value);
        const names = new Set();
        for (const row of value) {
          if (!ENV_NAME.test(row.name)) return { error: [f.key, `環境變數名稱「${row.name}」只能使用英文字母、數字與底線，且不能以數字開頭。`] };
          if (names.has(row.name)) return { error: [f.key, `環境變數 ${row.name} 重複了。`] };
          if (control(row.value)) return { error: [f.key, `環境變數 ${row.name} 的值不能包含換行或控制字元。`] };
          names.add(row.name);
        }
        if (typeof f.max_items === 'number' && value.length > f.max_items) return { error: [f.key, `${label}最多 ${f.max_items} 筆。`] };
        if (JSON.stringify(value) === JSON.stringify(Array.isArray(original) ? original : [])) continue;
      } else {
        value = f.type === 'select' ? String(raw) : String(raw).trim();
        if (value === '' && tailscaleHostname(s, f)) {
          if (canKeepHostname(s, f)) continue;  // An unknown or invalid name still needs the required check.
        } else if (value === (original === null || original === undefined ? '' : String(original))) continue;
        if (f.required && value === '') return { error: [f.key, `${label}不能空白。`] };
        if (control(value)) return { error: [f.key, `${label}不能包含換行或控制字元。`] };
        if (f.type === 'url' && value) {
          let ok = false;
          try { const u = new URL(value); ok = (f.schemes || ['http', 'https']).includes(u.protocol.slice(0, -1)) && Boolean(u.hostname); } catch { /* invalid */ }
          if (!ok) return { error: [f.key, `${label}必須是 ${(f.schemes || ['http', 'https']).join('／')} 網址。`] };
        }
      }
      set[f.key] = value;
    }
    const confirm = fieldsOf(s).filter(f => f.confirm_change && (f.key in set || clear.includes(f.key))).map(f => f.key);
    return { set, clear, confirm };
  }

  function summary(s, request) {
    const values = s.data.values || {}, lines = [], notes = [];
    for (const f of fieldsOf(s)) {
      const label = line(f.label || f.key, 80);
      if (request.clear.includes(f.key)) lines.push(`・${label}：清除已設定的值`);
      else if (!(f.key in request.set)) continue;
      else if (f.type === 'password') lines.push(`・${label}：設定新的值`);
      else lines.push(`・${label}：${line(shown(f, values[f.key]))} → ${line(shown(f, request.set[f.key]))}`);
      if (f.confirm_change) notes.push(`・${label}：${line(f.confirm_change, 500)}`);
    }
    const changed = fieldsOf(s).filter(f => f.key in request.set || request.clear.includes(f.key));
    const restart = [...new Set(changed.filter(f => f.apply === 'runtime').flatMap(f => Array.isArray(f.restart) ? f.restart : []))]
      .map(unit => line(unit, 80));
    const install = changed.some(f => f.apply === 'install');
    let effect;
    if (s.data.installed === false) effect = '套件還沒有完成第一次安裝：這些值會先保存，安裝時使用。';
    else if (install && stopped(s.app)) effect = `${STOPPED_INSTALL}套用在背景執行，安裝程式完成前應用可能暫時無法使用。`;
    else if (install) effect = `套用會在背景重新執行安裝程式${restart.length ? `，並重新啟動 ${restart.join('、')}` : ''}；期間應用可能暫時無法使用。`;
    else if (restart.length && stopped(s.app)) effect = '應用目前已停止，套用後不會被啟動；新的值在下次啟動時生效。';
    else if (restart.length) effect = `套用會在背景重新啟動 ${restart.join('、')}；期間應用可能暫時無法使用。`;
    else effect = '套用會在背景執行。';
    return `確定要套用${who(s.app)}的設定？\n\n${lines.join('\n')}${notes.length ? `\n\n請確認以下變更的影響：\n${notes.join('\n')}` : ''}\n\n${effect}${target(s.app)}`;
  }

  // Follows a background apply or action until it ends, with the form locked; stops when the page is left and starts
  // again from render().
  function schedule(app) {
    const s = stateOf(app);
    if (!s.pollStarted) s.pollStarted = Date.now();
    s.applying = true;
    clearTimeout(s.timer);
    const elapsed = Date.now() - s.pollStarted;
    s.timer = setTimeout(async () => {
      s.timer = 0;
      if (!s.section?.isConnected) return;
      const readSeq = s.readSeq = (s.readSeq || 0) + 1;
      try { const data = await run(['app-settings-get', app.scope, app.main.id], undefined, TIMEOUT.get); if (readSeq === s.readSeq && data.ok) take(s, data); } catch { /* the app may be restarting: ask again */ }
      if (running(s)) { paint(app); schedule(app); return; }
      s.applying = false; s.pollStarted = 0;
      const replay = s.replay;
      s.replay = false;
      if (s.refused) { s.refused = false; s.notice = `${who(app)}：${OTHER_ENDED}`; }  // not this page's run: its edits stay
      else if (!replay && s.data?.apply?.state === 'succeeded') { s.draft = {}; s.clear = new Set(); }
      paint(app);
      s.ctx.refresh?.();
    }, POLL_STEPS.find(([below]) => !(elapsed >= below))[1]);
  }

  // A replay (重新套用／再執行一次, the request names a run) runs what that run recorded, not the edits made here: they
  // stay. A run of this page's own edits or actions starts the form again from the stored values.
  async function started(app, result, apply) {
    const s = stateOf(app);
    if (!s.replay) { s.draft = {}; s.clear = new Set(); }
    s.pollStarted = 0;
    if (result.started === false) {
      s.applying = false; s.replay = false;
      s.notice = `${who(app)}：已保存；套件第一次安裝時會使用這些值。`;
      await load(app, true);
      paint(app);
      return;
    }
    s.data = { ...s.data, apply };
    paint(app);
    await load(app, true);
    if (!running(s) && s.data?.apply?.state !== 'queued') {
      s.applying = false; s.replay = false;
      paint(app);
      s.ctx.refresh?.();
      return;
    }
    schedule(app);
    paint(app);
  }

  // Refused as busy: the status above the form is older than the run in the way. Read it and follow that run to its end
  // (load() starts following); the edits made here stay. An installer started by hand leaves no run to show: the
  // refusal itself says so. When the state cannot be read, the line keeps saying that nothing sent here ran, and the
  // run in the way is still treated as not this page's once 重新讀取設定 finds it.
  async function otherRun(app, message) {
    const s = stateOf(app), last = () => JSON.stringify([s.data?.apply?.id, s.data?.apply?.state, s.data?.apply?.finished_at]);
    const before = last();
    s.refused = true;
    await load(app, true);
    if (running(s)) return;
    if (s.readFailed) { s.notice = `${who(app)}：${message}${NOT_RUN}${s.notice}`; return; }
    s.refused = false;
    if (last() !== before) s.notice = `${who(app)}：${OTHER_ENDED}`;
  }

  async function submit(app, request, question, args) {
    const s = stateOf(app);
    if (s.unconfirmed || s.loading || s.readFailed || !window.confirm(question)) return;
    s.applying = true; s.refused = false; s.replay = false; s.notice = ''; s.invalid = ''; s.fieldError = ''; paint(app);
    try {
      const result = await run(args || ['app-settings-apply', app.scope, app.main.id], JSON.stringify(request), args ? TIMEOUT.action : TIMEOUT.apply);
      if (!result.ok) {
        s.applying = false;
        refuse(s, result.field, result.message || (args ? '維護動作沒有執行。' : '設定沒有套用。'));
        // partial: part of it was stored and recorded for 重新套用; confirm-required: the questions may have changed;
        // stale-run: the run shown is no longer the last one; unconfirmed: the helper stopped the call at its deadline.
        if (['unconfirmed', 'stale-run'].includes(result.code)) s.notice = `${who(app)}：${result.message}`;
        if (result.code === 'unconfirmed') s.unconfirmed = true;
        if (result.code === 'unconfirmed') await verifyAfterOperation(app);
        else if (['partial', 'confirm-required', 'stale-run'].includes(result.code)) await load(app, true);
        else if (result.code === 'busy') await otherRun(app, result.message || '');
        paint(app); return;
      }
      const action = args ? args[3] : result.action;  // {} runs the last failed apply or action again
      s.replay = !args && typeof request.id === 'string';
      await started(app, result, action ? { state: 'queued', kind: 'action', action, changes: [] }
        : { state: 'queued', kind: 'settings', changes: result.changes || [] });
    } catch (e) {
      s.applying = false; s.unconfirmed = true;
      s.notice = `${who(app)}：${UNCONFIRMED}`;
      await verifyAfterOperation(app);
      paint(app);
    }
  }

  // A refusal (the page's own check or the package's) is shown under its field next to the field's description, and
  // the field gets the focus once; the line under the form only points there. Engine messages are often short ("the
  // format is not valid"): the description says what the value must look like.
  function refuse(s, field, message) {
    const f = fieldsOf(s).find(item => item.key === field);
    s.invalid = f ? f.key : ''; s.fieldError = f ? message : ''; s.focus = s.invalid;
    s.notice = f ? `「${f.label || f.key}」需要修正：原因與說明在該欄位下方。` : message;
  }

  function save(app) {
    const s = stateOf(app);
    if (!s.data || s.applying || running(s) || s.unconfirmed || s.loading || s.readFailed) return;
    s.notice = ''; s.invalid = ''; s.fieldError = '';
    const request = collect(s);
    if (request.error) { refuse(s, ...request.error); paint(app); return; }
    if (!Object.keys(request.set).length && !request.clear.length) { s.notice = '設定沒有變更。'; paint(app); return; }
    submit(app, request, summary(s, request));
  }

  function runAction(app, action) {
    const s = stateOf(app);
    if (s.applying || running(s)) return;
    const label = line(action.label || action.id, 80);
    const question = (action.confirm ? `${who(app)}：「${label}」\n\n${line(action.confirm, 500)}` : `確定要對${who(app)}執行「${label}」？`) + target(app);
    submit(app, action.confirm ? { confirm: true } : {}, question, ['app-settings-action', app.scope, app.main.id, action.id]);
  }

  function input(s, f, busy, id) {
    const values = s.data.values || {}, value = values[f.key], disabled = busy || locked(s, f);
    const draft = f.key in s.draft ? s.draft[f.key] : undefined;
    const invalid = n => { if (s.invalid === f.key) n.setAttribute('aria-invalid', 'true'); return n; };
    if (botTurns(s, f)) {
      const row = el('div', undefined, 'bot-turns');
      const manual = invalid(el('input')), automatic = el('input');
      const current = draft ?? value;
      Object.assign(manual, { id, type: 'number', min: '1', max: '64', step: '1', inputMode: 'numeric',
        placeholder: '1–64', value: current === 'auto' ? s.draft[manualTurns] ?? '' : current,
        disabled: disabled || current === 'auto' });
      Object.assign(automatic, { type: 'checkbox', checked: current === 'auto', disabled });
      automatic.setAttribute('aria-label', (f.label || f.key) + '自動');
      if (f.description) automatic.setAttribute('aria-describedby', id + '-help');
      const label = el('label', undefined, 'check');
      label.append(automatic, el('span', '自動'));
      row.append(manual, label);
      manual.addEventListener('input', () => { s.draft[f.key] = manual.value; });
      automatic.addEventListener('change', () => {
        if (automatic.checked) s.draft[manualTurns] = manual.value;
        manual.disabled = disabled || automatic.checked;
        s.draft[f.key] = automatic.checked ? 'auto' : manual.value;
        if (!manual.disabled) manual.focus();
      });
      return row;
    }
    if (f.type === 'select') {
      const select = invalid(el('select'));
      select.id = id; select.disabled = disabled;
      const current = draft !== undefined ? draft : value === null || value === undefined ? '' : String(value);
      const options = Array.isArray(f.options) ? f.options : [];
      if (!f.required || current === '') select.append(Object.assign(el('option', '（未設定）'), { value: '' }));
      for (const o of options) select.append(Object.assign(el('option', o.label || o.value), { value: o.value }));
      if (current && !options.some(o => o.value === current)) select.append(Object.assign(el('option', `${current}（目前的值，不在選項中）`), { value: current }));
      select.value = current;
      select.addEventListener('change', () => { s.draft[f.key] = select.value; });
      return select;
    }
    if (f.type === 'boolean') {
      const row = el('label', undefined, 'check');
      const box = invalid(el('input'));
      box.type = 'checkbox'; box.id = id; box.disabled = disabled;
      box.checked = draft !== undefined ? draft === true : value === true;
      if (draft === undefined && typeof value !== 'boolean') box.indeterminate = true;
      box.addEventListener('change', () => { s.draft[f.key] = box.checked; });
      row.append(box, el('span', '開啟'));
      return row;
    }
    if (f.type === 'env_list') return envList(s, f, disabled, id);
    const field = invalid(el('input'));
    field.id = id; field.disabled = disabled; field.spellcheck = false;
    field.type = { password: 'password', url: 'url', email: 'email', number: 'number' }[f.type] || 'text';
    if (typeof f.maxlength === 'number' && f.type !== 'number') field.maxLength = f.maxlength;
    if (f.placeholder) field.placeholder = f.placeholder;
    if (f.type === 'number') {
      if (typeof f.min === 'number') field.min = String(f.min);
      if (typeof f.max === 'number') field.max = String(f.max);
      field.step = typeof f.step === 'number' ? String(f.step) : f.integer === false ? 'any' : '1';
      field.inputMode = f.integer === false ? 'decimal' : 'numeric';
    }
    if (f.type === 'password') {
      field.autocomplete = 'new-password';
      const set = value && typeof value === 'object' && value.set === true, unknown = s.data.problems?.[f.key] === 'secret-unknown';
      field.placeholder = s.clear.has(f.key) ? '將清除' : unknown ? '無法確認是否已設定；留空表示不變更' : set ? '已設定；留空表示不變更' : '尚未設定';
      field.value = draft || '';
      field.disabled = disabled || s.clear.has(f.key);
    } else {
      field.autocomplete = 'off';
      field.value = draft !== undefined ? draft : value === null || value === undefined ? '' : String(value);
    }
    field.addEventListener('input', () => { s.draft[f.key] = field.value; });
    return field;
  }

  function envList(s, f, disabled, id) {
    const values = s.data.values || {};
    if (!(f.key in s.draft)) s.draft[f.key] = (Array.isArray(values[f.key]) ? values[f.key] : []).map(row => ({ name: String(row.name ?? ''), value: String(row.value ?? '') }));
    const rows = s.draft[f.key], box = el('div', undefined, 'env-list');
    box.id = id;
    if (s.invalid === f.key) box.setAttribute('aria-invalid', 'true');
    const paintRows = () => {
      box.replaceChildren();
      rows.forEach((row, n) => {
        const line = el('div', undefined, 'env-row');
        const name = el('input'), value = el('input');
        Object.assign(name, { type: 'text', value: row.name, placeholder: '變數名稱', disabled, spellcheck: false, autocomplete: 'off' });
        Object.assign(value, { type: 'text', value: row.value, placeholder: '值', disabled, spellcheck: false, autocomplete: 'off' });
        if (typeof f.maxlength === 'number') value.maxLength = f.maxlength;
        name.setAttribute('aria-label', `${f.label || f.key}：第 ${n + 1} 筆的變數名稱`);
        value.setAttribute('aria-label', `${f.label || f.key}：第 ${n + 1} 筆的值`);
        name.addEventListener('input', () => { row.name = name.value; });
        value.addEventListener('input', () => { row.value = value.value; });
        const remove = button('移除', 'link', () => { rows.splice(n, 1); paintRows(); });
        remove.disabled = disabled;
        remove.setAttribute('aria-label', `移除第 ${n + 1} 筆`);
        line.append(name, value, remove);
        box.append(line);
      });
      if (!rows.length) box.append(el('p', '目前沒有自訂環境變數。', 'muted'));
      const add = button('新增一筆', 'action', () => { rows.push({ name: '', value: '' }); paintRows(); });
      add.disabled = disabled || (typeof f.max_items === 'number' && rows.length >= f.max_items);
      box.append(add);
    };
    paintRows();
    return box;
  }

  function fieldBlock(app, s, f, busy) {
    const id = `setting-${f.key}`, block = el('div', undefined, 'setting');
    const values = s.data.values || {}, problem = s.data.problems?.[f.key], readonly = locked(s, f);
    const stored = f.type === 'password' && values[f.key]?.set === true, clearing = s.clear.has(f.key);
    const title = el(f.type === 'env_list' ? 'span' : 'label', undefined, 'setting-title');
    if (f.type !== 'env_list') title.htmlFor = id;
    const keepName = canKeepHostname(s, f);
    title.append(document.createTextNode(keepName ? '節點名稱（選填）' : f.label || f.key), el('span', f.key, 'field-key'));
    if (f.required && !keepName) title.append(el('span', '必填', 'tag'));
    // A secret is never shown: only whether one is stored (a package placeholder counts as not set).
    // podman could not say (secret-unknown): neither set nor unset.
    const unknown = f.type === 'password' && problem === 'secret-unknown' && !clearing;
    if (f.type === 'password') title.append(el('span', clearing ? '將清除' : unknown ? '無法確認' : stored ? '已設定' : '未設定',
      unknown ? 'tag tag-unknown' : stored && !clearing ? 'tag' : 'tag tag-unset'));
    const control = input(s, f, busy, id), described = [];
    block.append(title, control);
    if (s.invalid === f.key && s.fieldError) {
      const error = el('p', s.fieldError, 'field-error');
      error.id = `${id}-error`;
      described.push(error.id);
      block.append(error);
    }
    // The description stays whole, right under the input: rules that tie fields together live there (Headscale: an
    // ngrok domain needs the server URL changed to https://<domain> in the same save).
    const description = keepName ? '留白或清空會沿用原名。' + (f.description || '') : f.description;
    if (description) {
      const help = el('p', description, 'hint description');
      help.id = `${id}-help`;
      described.push(help.id);
      block.append(help);
    }
    if (stored && !readonly && f.clearable === true) {
      const row = el('label', undefined, 'check');
      const box = el('input');
      box.type = 'checkbox'; box.checked = clearing; box.disabled = busy;
      box.addEventListener('change', () => {
        if (box.checked) { s.clear.add(f.key); delete s.draft[f.key]; } else s.clear.delete(f.key);
        paint(app);
      });
      row.append(box, el('span', '清除已設定的值'));
      block.append(row);
    } else if (stored && !readonly) {
      block.append(el('p', '已設定的值不能在這裡清除，只能輸入新的值取代。', 'hint'));
    }
    const tags = [APPLY[f.apply], readonly ? '已安裝，不能在這裡變更' : ''].filter(Boolean).join('；');
    if (tags) block.append(el('p', tags, f.apply === 'install' && !readonly ? 'hint apply-mode apply-install' : 'hint apply-mode'));
    if (f.confirm_change && !readonly) block.append(el('p', `變更前會再次確認：${f.confirm_change}`, 'hint confirm-change'));
    if (problem) block.append(el('p', PROBLEMS[problem] || `目前的值有問題（${problem}）。`, 'problem'));
    const target = focusable(control);
    if (target && described.length) target.setAttribute('aria-describedby', described.join(' '));
    return block;
  }

  // One-off maintenance actions (HA keeps them as switches); the advanced ones folded away like advanced settings.
  function actionsBlock(app, s, actions, busy) {
    const box = el('div', undefined, 'settings-actions');
    const rows = (list, parent) => {
      for (const action of list) {
        const row = el('div', undefined, 'setting-action');
        const b = button(action.label || action.id, 'action', () => runAction(app, action));
        b.disabled = busy || action.available === false;
        row.append(b);
        if (action.description) row.append(el('p', action.description, 'hint'));
        if (action.available === false) row.append(el('p', action.note || '目前的設定下無法使用。', 'hint'));
        parent.append(row);
      }
    };
    box.append(el('h4', '維護'), el('p', '一次性的維護動作，按下後會再次確認，並在背景執行。', 'hint'));
    rows(actions.filter(a => a.group !== 'advanced'), box);
    const advanced = actions.filter(a => a.group === 'advanced');
    if (advanced.length) {
      const more = el('details', undefined, 'actions-advanced');
      more.open = s.advancedActionsOpen;
      more.addEventListener('toggle', () => { s.advancedActionsOpen = more.open; });
      more.append(el('summary', '進階維護'));
      rows(advanced, more);
      box.append(more);
    }
    return box;
  }

  // The last background apply or action. A failure is shown in full (the installer enforces rules the manifest cannot
  // express, such as Nextcloud's online office that can only be turned on, so the reason is often only in its log).
  function applyStatus(app, s, busy) {
    const box = el('div', undefined, 'settings-apply');
    box.setAttribute('role', 'status');
    const a = s.data.apply || { state: 'idle' }, isAction = a.kind === 'action';
    const fields = (Array.isArray(a.changes) ? a.changes : []).map(name => labelOf(s, name)).join('、');
    const what = isAction ? `維護動作「${actionLabel(s, a.action)}」` : fields ? `「${fields}」` : '設定';
    const time = when(a.finished_at);
    const tail = (Array.isArray(a.log_tail) ? a.log_tail : []).filter(line => typeof line === 'string' && line);
    if (running(s)) {
      const since = startedAt(a);
      const seconds = Number.isFinite(since) ? Math.max(0, Math.round((Date.now() - since) / 1000)) : 0;
      box.append(el('p', `${who(app)}：正在${isAction ? '執行' : '套用'}${what}…${seconds ? `（已經過 ${duration(seconds)}）` : ''}`, 'progress'));
      if (a.install === true) box.append(el('p', '這次套用會重新執行安裝程式，可能要數分鐘到十幾分鐘。設定在完成前不能變更；可以離開這個頁面，套用會在背景繼續。', 'muted'));
      if (tail.length) box.append(el('pre', tail.slice(-12).join('\n'), 'log-tail'));
    } else if (a.state === 'succeeded') {
      box.append(el('p', `${who(app)}：` + (isAction ? `${what}已完成${time ? `（${time}）` : ''}。` : `上次套用${time ? `（${time}）` : ''}已完成${fields ? `：${fields}` : ''}。`), 'ok'));
    } else if (a.state === 'failed' || a.state === 'interrupted') {
      box.classList.add('failed');
      const why = FAILURES[a.code] || '發生錯誤';
      box.append(el('p', `${who(app)}：` + (a.state === 'interrupted'
        ? `上次${isAction ? '執行' : '套用'}${what}中斷了（例如主機重新開機），可能只完成了一部分。`
        : `上次${isAction ? '執行' : '套用'}${what}${time ? `（${time}）` : ''}失敗：${why}${typeof a.exit_code === 'number' ? `（結束碼 ${a.exit_code}）` : ''}。`), 'bad'));
      if (a.error) box.append(el('p', String(a.error), 'apply-error'));
      if (tail.length) box.append(el('p', '最後的紀錄：', 'muted'), el('pre', tail.slice(-40).join('\n'), 'log-tail'));
      // Engine 2.0.7: a failed run put the changed values back and applied them again (a password stays the new one;
      // the engine's error says which). Nothing is left to run again: the package refuses a replay.
      if (a.state === 'failed' && a.rolled_back === true) {
        const kept = (Array.isArray(a.kept) ? a.kept : []).filter(name => typeof name === 'string').map(name => labelOf(s, name)).join('、');
        box.append(el('p', `已回退：設定已改回套用前的值，服務以原本的設定執行${kept ? `（${kept}除外：密碼不會改回，維持這次的變更）` : ''}；要再試請修改後按「儲存並套用」。`, 'notice-inline'));
        return box;
      }
      // The run's questions are asked again (the package refuses a replay without them): the confirm_change of the
      // fields it changes, or the action's confirm; answered, the replay sends {"confirm": true}. The replay names
      // the run shown here (its id): if another run is the last one by then (a second tab, another admin), the
      // helper replays nothing and the page reads the state again.
      const action = isAction ? (Array.isArray(s.data.actions) ? s.data.actions : []).find(item => item?.id === a.action) : null;
      const questions = isAction ? (action?.confirm ? [line(action.confirm, 500)] : [])
        : (Array.isArray(a.changes) ? a.changes : []).map(name => fieldsOf(s).find(f => f.key === name))
          .filter(f => f?.confirm_change).map(f => `・${line(f.label || f.key, 80)}：${line(f.confirm_change, 500)}`);
      const question = (isAction ? `確定要對${who(app)}再執行一次${what}？` : `確定要重新套用${who(app)}上次沒有完成的${what}？`)
        + (questions.length ? `\n\n請再次確認：\n${questions.join('\n')}` : '') + target(app);
      const validId = typeof a.id === 'string' && a.id.length <= 64 && /^[A-Za-z0-9]/.test(a.id)
        && !/[^A-Za-z0-9._:-]/.test(a.id);
      const again = button(isAction ? '再執行一次' : '重新套用', 'action', () => {
        if (!validId) return;
        submit(app, questions.length ? { confirm: true, id: a.id } : { id: a.id }, question);
      });
      again.disabled = busy || !validId;
      box.append(again);
      if (!validId) box.append(el('p', '無法確認上次作業的識別碼，不能安全重新執行。請重新讀取設定；若仍無法確認，請檢查日誌並聯絡管理員。', 'notice-inline'));
    }
    return box;
  }

  function paint(app) {
    const s = stateOf(app), section = s.section;
    if (!section?.isConnected) return;
    section.replaceChildren(el('h3', `${app.name} 設定（${owner(app)}）`),
      el('p', '與 Home Assistant 外掛「設定」頁相同的項目，由應用套件保存與套用。按「儲存並套用」後在背景執行，需要時會重新啟動服務或重新執行安裝程式。', 'muted'),
      el('p', `這張表單的項目、說明文字與套用程式都來自${owner(app)} 安裝的應用套件，並以這個帳號的身分執行。`, 'settings-owner'));
    if (!s.data) {
      section.append(el('p', s.loading ? '正在讀取設定…' : s.error || '無法讀取設定。', s.loading ? 'muted' : 'bad'));
      if (!s.loading) section.append(button('重新讀取', 'action', () => { s.error = ''; load(app, true).then(() => paint(app)); paint(app); }));
      return;
    }
    if (s.data.schema !== 2 || !Array.isArray(s.data.fields)) {
      section.append(el('p', '這台的應用套件使用較舊的設定格式，這個頁面無法顯示；請先更新應用套件並執行一次安裝或升級。', 'bad'));
      return;
    }
    const busy = s.applying || running(s) || s.unconfirmed || Boolean(s.loading) || s.readFailed;
    const fields = fieldsOf(s), actions = (Array.isArray(s.data.actions) ? s.data.actions : []).filter(a => a && typeof a.id === 'string');
    // Progress and failures first: a failed apply explains itself above the form, next to 重新套用.
    section.append(applyStatus(app, s, busy));
    if (s.data.installed === false) section.append(el('p', '套件還沒有完成第一次安裝；這裡保存的值會在安裝時使用。', 'notice-inline'));
    else if (stopped(app) && fields.some(f => f.apply === 'install' && !locked(s, f))) {
      section.append(el('p', '應用目前已停止。標示「套用時會重新執行安裝程式並重新啟動服務」的設定，套用後通常會啟動應用（欄位說明另有寫明時以說明為準）；其他設定在應用下次啟動時生效。', 'notice-inline'));
    }
    const pending = Array.isArray(s.data.pending_restart) ? s.data.pending_restart : [];
    if (pending.length) section.append(el('p', `有服務還在等待重新啟動，先前的變更才會生效：${pending.join('、')}。可在下方「進階：服務與元件」重新啟動。`, 'notice-inline'));
    const form = el('div', undefined, 'app-settings package-form');
    for (const f of fields.filter(f => f.group !== 'advanced')) form.append(fieldBlock(app, s, f, busy));
    const advancedFields = fields.filter(f => f.group === 'advanced');
    if (advancedFields.length) {
      const more = el('details', undefined, 'settings-advanced');
      more.open = s.advancedOpen || advancedFields.some(f => f.key === s.invalid || s.data.problems?.[f.key]);
      more.addEventListener('toggle', () => { s.advancedOpen = more.open; });
      more.append(el('summary', '進階設定'));
      for (const f of advancedFields) more.append(fieldBlock(app, s, f, busy));
      form.append(more);
    }
    if (!fields.length) form.append(el('p', '這個套件沒有可在這裡調整的設定項目。', 'muted'));
    const save_ = button((s.applying || running(s)) ? '套用中…' : '儲存並套用', 'action primary', () => save(app));
    save_.disabled = busy || !fields.some(f => !locked(s, f));
    const notice = el('p', s.notice, 'notice-line');
    notice.setAttribute('role', 'alert');
    form.append(save_, notice);
    if (s.unconfirmed) {
      const ack = button('已檢查目前狀態', 'link', () => { s.unconfirmed = false; s.notice = ''; paint(app); });
      ack.disabled = s.readFailed || s.verifying || Boolean(s.loading) || s.applying || running(s);
      form.append(ack);
    }
    section.append(form);
    if (actions.length) section.append(actionsBlock(app, s, actions, busy));
    const reload = button('重新讀取設定', 'link', () => {
      s.invalid = ''; s.fieldError = ''; const pending = load(app, true); paint(app);
      pending.then(() => {
        if (!s.readFailed && !s.unconfirmed) s.notice = '';
        // A refusal as busy whose read failed: the run in the way ended before this read.
        if (!s.readFailed && s.refused && !running(s)) { s.refused = false; s.notice = `${who(app)}：${OTHER_ENDED}`; }
        paint(app);
      });
    });
    reload.disabled = Boolean(s.loading) || s.applying || running(s);
    section.append(reload);
    if (s.focus) {  // once, after a refusal: the field to fix, in view
      const target = focusable(document.getElementById(`setting-${s.focus}`));
      s.focus = '';
      if (target && !target.disabled) { target.focus({ preventScroll: true }); target.scrollIntoView({ block: 'center' }); }
    }
  }

  /** The Settings tab: true when the app's package owns this section (protocol 2, or Omnigent's own page). */
  function render(panel, app, ctx = {}) {
    if (!supports(app)) return false;
    const s = stateOf(app), holder = el('div', undefined, 'package-settings');
    s.ctx = ctx;
    panel.append(holder);
    const legacy = ctx.legacy;
    if (legacy?.supports?.(app)) {
      // Omnigent keeps its protocol 1 page (omnigent-settings.js) unless its package already answers protocol 2.
      const dispatch = () => {
        if (!holder.isConnected) return;
        holder.replaceChildren();
        if (s.data?.schema === 2) mount(holder, app, s); else legacy.render(holder, app, ctx);
      };
      if (s.data || s.error) dispatch();
      else { holder.append(el('p', '正在讀取設定…', 'muted')); load(app).then(dispatch); }
      return true;
    }
    mount(holder, app, s);
    return true;
  }

  function mount(holder, app, s) {
    s.section = el('section', undefined, 'app-settings-section');
    s.section.setAttribute('aria-label', `${app.name} 設定（${owner(app)}）`);
    holder.append(s.section);
    // Back on the tab while an apply runs: ask again soon, then calmly.
    const follow = () => { if (running(s) && !s.timer) { s.pollStarted = 0; schedule(app); } };
    if (!s.data && !s.error) load(app).then(() => { paint(app); follow(); });
    paint(app);
    follow();
  }

  return { supports, load, peek, forget, doc, render, run };
})();

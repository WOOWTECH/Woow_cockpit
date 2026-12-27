/* Omnigent's Settings tab supports five options shared with the WOOW Home Assistant add-on's
   Configuration tab, read and applied by the app's Podman package (scripts/settings.py) through the service
   helper. A password typed here goes to the helper's stdin only; the page keeps it in memory until it is sent. */
window.woowAppSettings = (() => {
  'use strict';
  const helper = '/usr/local/libexec/woowtech-cockpit-services';
  const MAIN = 'omnigent-server.service';
  const POLL_MS = 3000, POLL_LIMIT_MS = 30 * 60 * 1000, REVEAL_MS = 60 * 1000;
  const FIELDS = [
    ['admin_username', '管理員帳號', 'text', '例如 admin',
      '改成新名稱時：帳號不存在就以保存的密碼建立為管理員；已是成員就設為管理員並改用保存的密碼。原本的管理員帳號不會被刪除。'],
    ['admin_password', '管理員密碼', 'password', '不變更請留空', ''],
    ['base_url', '對外網址', 'url', '例如 https://omnigent.example.com',
      '邀請連結與登入轉址使用的公開網址（或 tailnet 網址）。留空時由位址與連接埠推得，只適合本機使用。這和上方「應用連結」是分開的設定。'],
    ['mcp_public_base_url', 'MCP 對外網址', 'url', '例如 https://agents.example.com/omnigent',
      '外部 MCP 用戶端使用的完整 HTTPS 基底網址（含部署路徑前綴），不要加 /mcp；留空時沿用對外網址。'],
    ['features', '功能旗標', 'text', '例如 usage_page,harness_install',
      '以逗號分隔；寫 -名稱 可關閉預設開啟的功能。不認得的名稱會讓伺服器無法啟動。預設：usage_page,harness_install']
  ];
  const LABELS = Object.fromEntries(FIELDS.map(([name, label]) => [name, label]));
  const ENV_FIELDS = ['admin_username', 'base_url', 'mcp_public_base_url', 'features'];
  const REFUSALS = {
    'username-empty': '請輸入管理員帳號。',
    'username-invalid': '管理員帳號只能使用小寫英文字母、數字、「.」「_」「-」（最多 64 字），可再加上 @網域。',
    'username-operator': '這是 runner 登入用的日常帳號，請換一個管理員帳號。',
    'password-control': '密碼不能包含換行或控制字元。',
    'password-too-short': '密碼至少需要 8 個字元。',
    'password-too-long': '密碼最多 1024 個字元。',
    'url-invalid': '網址需以 http:// 或 https:// 開頭並含主機名稱，且不能含帳密、空白、引號、反斜線、$ 或 %。',
    'url-query': '網址不能包含「?」查詢字串或「#」片段。',
    'mcp-https': 'MCP 對外網址必須使用 https://（只有 localhost 可以用 http://）。',
    'mcp-path': '請填部署的基底網址，不要在最後加上 /mcp。',
    'features-invalid': '功能旗標以逗號分隔，只能使用小寫英文字母、數字和底線；要關閉預設功能請寫 -名稱。',
    'features-too-many': '功能旗標最多 32 個（用 -名稱 關閉的也算，重複的只算一次）。',
    'no-change': '設定沒有變更。',
    'busy': '設定正在套用中，請等目前的套用完成。',
    'secret-failed': '無法存取密碼的 podman secret，沒有做任何變更。',
    'start-failed': '無法啟動背景套用（systemd-run --user）。若輸入了新密碼，它已保存，下次套用時生效。',
    'password-not-current': '保存的密碼目前不是帳號正在使用的密碼（已在 Omnigent 內變更，或新密碼尚未套用），所以無法顯示。',
    'not-installed': '這個帳號沒有安裝 Omnigent。'
  };
  const ACTIONS = {
    created: name => `已建立管理員帳號「${name}」。原本的管理員帳號沒有變更；新帳號一開始沒有任何工作階段。`,
    set: name => `已設定「${name}」的密碼；這個帳號原本的登入都已失效（瀏覽器、runner 的登入授權、MCP 連線網址），請重新登入。`,
    kept: name => `「${name}」沿用在 Omnigent 內變更的密碼，沒有人被登出。`,
    promoted: name => `已把「${name}」設為管理員。`
  };
  const states = new Map();
  // The app and the account it belongs to (stacks.js), in the heading, every confirmation and every result.
  const who = app => window.woowStacks?.who?.(app) || `「${app?.name ?? 'Omnigent'}」`;
  const owner = app => window.woowStacks?.owner?.(app) || '';
  // Values from the package in a dialog: one line, cut (stacks.js); every dialog ends with the app and its account.
  const line = (text, max = 200) => window.woowStacks.oneLine(text, max);
  const target = app => `\n\n對象：${who(app)}`;
  // Longer than the helper can take (app-settings.js TIMEOUT): a free place (10 s), the call's deadline (get and
  // show-password 120 s, apply 90 s; protocol 1 makes no fresh get), stopping it (at most 35 s) and the audit line.
  const TIMEOUT = { get: 190000, apply: 300000 };

  function el(tag, text, cls) { const n = document.createElement(tag); if (text !== undefined) n.textContent = text; if (cls) n.className = cls; return n; }
  function button(text, cls, fn) { const b = el('button', text, cls); b.type = 'button'; b.addEventListener('click', fn); return b; }
  function key(app) { return `${app.scope}/${app.main.id}`; }
  function supports(app) { return Boolean(app && !app.other && app.main?.id === MAIN && String(app.scope).startsWith('user:')); }
  function stateOf(app) {
    if (!states.has(key(app))) states.set(key(app), { data: null, loading: false, error: '', draft: {}, notice: '', invalid: '', revealed: '', applying: false, timer: 0, pollUntil: 0 });
    return states.get(key(app));
  }
  const running = s => ['queued', 'running'].includes(s.data?.apply?.state);
  // settings.py writes the host's local time as 2026-12-08T08:40:12+0800; shown in the browser's time zone
  const iso = t => typeof t === 'string' ? t.replace(/([+-]\d\d)(\d\d)$/, '$1:$2') : '';
  const when = t => {
    const d = new Date(iso(t));
    return Number.isFinite(d.getTime()) ? d.toLocaleString('zh-TW', { hour12: false, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' }) : '';
  };

  function run(args, input, timeout) {
    return new Promise((resolve, reject) => {
      let out = '', done = false;
      const proc = window.cockpit.spawn([helper, ...args], { superuser: 'require', err: 'message' });
      const timer = setTimeout(() => { if (done) return; done = true; proc.close?.('timeout'); reject(Object.assign(Error('操作逾時，請重新讀取設定確認狀態。'), { unconfirmed: true })); }, timeout);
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
  const get = app => run(['app-settings-get', app.scope, app.main.id], undefined, TIMEOUT.get);

  async function load(app, ctx) {
    const s = stateOf(app), readSeq = s.readSeq = (s.readSeq || 0) + 1;
    const loadSeq = s.loadSeq = (s.loadSeq || 0) + 1;
    const obsolete = () => {
      if (readSeq === s.readSeq) return false;
      if (loadSeq === s.loadSeq) { s.loading = false; paint(app, ctx); }
      return true;
    };
    s.loading = true; s.error = ''; paint(app, ctx);
    try {
      const data = await get(app);
      if (obsolete()) return;
      if (!data.ok) throw Error(REFUSALS[data.code] || data.message || '無法讀取設定。');
      s.data = data; s.readFailed = false;
    } catch (e) { if (obsolete()) return; s.readFailed = true; if (s.data) s.notice = (s.notice.includes('結果未確認') ? s.notice.split(' 無法重新讀取設定：')[0] + ' ' : '') + '無法重新讀取設定：' + e.message; else s.error = e.message; }
    s.loading = false;
    if (running(s)) schedule(app, ctx); else s.applying = false;
    paint(app, ctx);
  }

  // Follows a background apply; stops when the page is left and starts again from render().
  function schedule(app, ctx) {
    const s = stateOf(app);
    if (!s.pollUntil) s.pollUntil = Date.now() + POLL_LIMIT_MS;
    s.applying = true;
    clearTimeout(s.timer);
    s.timer = setTimeout(async () => {
      s.timer = 0;
      if (!s.section?.isConnected) return;
      if (s.loading) { schedule(app, ctx); return; }
      if (Date.now() > s.pollUntil) { s.applying = false; s.pollUntil = 0; s.notice = (s.unconfirmed ? s.notice + ' ' : '') + '套用超過 30 分鐘仍未結束，請到「日誌」查看。'; paint(app, ctx); return; }
      const readSeq = s.readSeq = (s.readSeq || 0) + 1;
      try { const data = await get(app); if (readSeq === s.readSeq && data.ok) s.data = data; } catch { /* the server may be restarting: ask again */ }
      if (running(s)) { paint(app, ctx); schedule(app, ctx); return; }
      s.applying = false; s.pollUntil = 0;
      if (s.data?.apply?.state === 'succeeded') s.draft = {};
      paint(app, ctx);
      ctx.refresh?.();
    }, POLL_MS);
  }

  // The stored form of a features value, as the package's check_features (and the PaaS feature_list and the HA
  // add-on) makes it: ASCII or full-width commas separate, names are trimmed, upper case ASCII is lowered (a non-ASCII
  // name stays as typed, so the package refuses it), repeats are dropped. A value longer than 1024 characters is sent
  // as typed for the package to refuse; so is anything else it refuses.
  function featureList(value) {
    if (value.length > 1024) return value;
    const names = [];
    for (const item of value.split(/[,\uff0c]/)) {
      const entry = item.trim();
      if (!entry) continue;
      const name = /^[\x00-\x7f]*$/.test(entry) ? entry.toLowerCase() : entry;
      if (!names.includes(name)) names.push(name);
    }
    return names.join(',');
  }

  function changes(s) {
    const current = s.data.settings, out = {};
    for (const name of ENV_FIELDS) {
      if (!(name in s.draft)) continue;
      let value = String(s.draft[name]).trim();
      if (name === 'admin_username') value = value.toLowerCase();
      if (name === 'features') value = featureList(value);
      if (value !== current[name]) out[name] = value;
    }
    if (s.draft.admin_password) out.admin_password = s.draft.admin_password;
    return out;
  }

  function summary(app, s, request) {
    const show = v => line(v) || '（空白）', lines = [];
    for (const [name, label] of FIELDS) {
      if (!(name in request)) continue;
      lines.push(name === 'admin_password' ? `・${label}：設定新密碼（這個帳號原本的登入會全部失效）` : `・${label}：${show(s.data.settings[name])} → ${show(request[name])}`);
    }
    if ('admin_username' in request) lines.push(`　帳號「${line(request.admin_username, 80)}」若不存在，會以${'admin_password' in request ? '新密碼' : '這裡保存的密碼（套用後可按「顯示目前密碼」查看）'}建立為管理員；原本的管理員帳號不受影響。`);
    const restart = ENV_FIELDS.some(n => n in request);
    return `確定要套用${who(app)}的設定？\n\n${lines.join('\n')}\n\n套用會在背景執行安裝程式${restart ? '，並重新啟動 Omnigent 伺服器（約一分鐘無法使用）' : '，不需要重新啟動服務'}。${target(app)}`;
  }

  async function start(app, ctx, request, question, bound = false) {
    const s = stateOf(app);
    if (s.unconfirmed || s.loading || s.readFailed || !window.confirm(question)) return;
    s.applying = true; s.revealed = ''; s.notice = ''; s.invalid = ''; paint(app, ctx);
    try {
      const result = await run([bound ? 'app-settings-omnigent-action' : 'app-settings-apply', app.scope, app.main.id], JSON.stringify(request), TIMEOUT.apply);
      if (!result.ok) {
        s.applying = false; s.invalid = result.field || ''; s.notice = REFUSALS[result.code] || result.message || '設定沒有套用。';
        if (['unconfirmed', 'stale-run', 'stale-admin', 'action-unsupported'].includes(result.code)) {
          if (result.code === 'unconfirmed') s.unconfirmed = true;
          s.notice = `${who(app)}：${s.notice}`; await load(app, ctx); return;
        }
        paint(app, ctx); return;
      }
      delete s.draft.admin_password;
      s.data = { ...s.data, apply: { state: 'queued', changes: result.changes || [] } };
      paint(app, ctx);
      schedule(app, ctx);
    } catch (e) {
      s.applying = false; s.unconfirmed = true;
      s.notice = `${who(app)}：結果未確認：頁面沒有收到可靠的回覆，套用可能已經完成、還在進行或已被中止；請確認目前的值與上次套用的狀態。`;
      await load(app, ctx);
    }
  }

  function save(app, ctx) {
    const s = stateOf(app);
    if (!s.data || s.applying || s.unconfirmed || s.loading || s.readFailed) return;
    const request = changes(s);
    s.notice = ''; s.invalid = '';
    if (!Object.keys(request).length) { s.notice = REFUSALS['no-change']; paint(app, ctx); return; }
    const password = request.admin_password;
    if (password !== undefined && (password.length < 8 || /[\u0000-\u001f\u007f]/.test(password))) {
      s.invalid = 'admin_password'; s.notice = REFUSALS[password.length < 8 ? 'password-too-short' : 'password-control']; paint(app, ctx); return;
    }
    start(app, ctx, request, summary(app, s, request));
  }

  async function reveal(app, ctx) {
    const s = stateOf(app);
    try {
      const result = await run(['app-settings-show-password', app.scope, app.main.id], undefined, TIMEOUT.get);
      if (!result.ok) throw Error(REFUSALS[result.code] || result.message || '無法顯示密碼。');
      s.revealed = result.admin_password || '';
      clearTimeout(s.revealTimer);
      s.revealTimer = setTimeout(() => { s.revealed = ''; paint(app, ctx); }, REVEAL_MS);
    } catch (e) { s.notice = e.message; }
    paint(app, ctx);
  }

  function passwordNote(app, ctx, s, busy) {
    const a = s.data.admin || {}, name = line(a.username || s.data.settings.admin_username, 80), box = el('div', undefined, 'hint');
    box.id = 'omnigent-password-state';
    if (!a.ok) { box.append(el('p', a.code === 'not-running' ? 'Omnigent 沒有在執行，暫時無法確認密碼狀態。' : `暫時無法確認密碼狀態：${a.error || a.code || '未知原因'}`)); return box; }
    box.append(el('p', {
      current: `「${name}」目前使用這裡保存的密碼。`,
      omnigent: `「${name}」的密碼已在 Omnigent 內變更，這裡沒有保存它；帳號會繼續使用 Omnigent 內的密碼，重新啟動或升級都不會改回來。要從這裡重設，輸入新密碼（與之前相同也可以）後按「儲存並套用」。`,
      pending: `這裡保存的密碼還沒套用到「${name}」。`,
      missing: `帳號「${name}」還不存在。`
    }[a.password] || '暫時無法確認密碼狀態。'));
    if (['pending', 'missing'].includes(a.password)) {
      const last = s.data.apply || { state: 'idle' }, id = last.id ?? null;
      const validId = typeof id === 'string' && id.length <= 64 && /^[A-Za-z0-9]/.test(id) && !/[^A-Za-z0-9._:-]/.test(id);
      const canBind = s.data.bound_actions === 1 && typeof a.username === 'string' && a.username.length > 0
        && ['idle', 'succeeded', 'failed', 'interrupted'].includes(last.state) && (validId || (id === null && last.state === 'idle'));
      const request = { operation: 'sync-admin', id, state: last.state, admin: a.password, username: a.username };
      const question = (a.password === 'missing' ? `確定要以這裡保存的密碼在${who(app)}建立管理員帳號「${name}」？`
        : `確定要把這裡保存的密碼設給${who(app)}的「${name}」？這個帳號原本的登入會全部失效。`)
        + ' 此操作會執行完整安裝程式，可能拉取映像、更動服務 unit、重新啟動服務並執行帳號及服務初始化。' + target(app);
      const b = button(a.password === 'missing' ? '建立這個管理員帳號' : '把保存的密碼套用到帳號', 'action',
        () => { if (canBind) start(app, ctx, request, question, true); });
      b.disabled = busy || !canBind; box.append(b);
      if (!canBind) box.append(el('p', '這個套件無法安全指定要執行的作業；請重新讀取或更新套件。', 'notice-inline'));
    }
    return box;
  }

  function applyStatus(app, ctx, s, busy) {
    const box = el('div', undefined, 'settings-apply');
    box.setAttribute('role', 'status');
    const a = s.data.apply || { state: 'idle' }, fields = (a.changes || []).map(n => LABELS[n] || n).join('、');
    if (running(s)) {
      const since = Date.parse(iso(a.started_at || a.requested_at));
      const seconds = Number.isFinite(since) ? Math.max(0, Math.round((Date.now() - since) / 1000)) : 0;
      box.append(el('p', `${who(app)}：正在套用${fields ? `「${fields}」` : '設定'}…${seconds ? `（已經過 ${seconds} 秒）` : ''}`, 'progress'));
      const last = (a.log_tail || []).filter(Boolean).pop();
      if (last) box.append(el('p', last, 'muted log-line'));
    } else if (a.state === 'succeeded') {
      box.append(el('p', `${who(app)}：上次套用${when(a.finished_at) ? `（${when(a.finished_at)}）` : ''}已完成${fields ? `：${fields}` : ''}。`, 'ok'));
      const admin = a.admin || {}, text = ACTIONS[admin.action]?.(admin.username || s.data.settings.admin_username);
      if (text) box.append(el('p', text, 'muted'));
    } else if (a.state === 'failed' || a.state === 'interrupted') {
      box.append(el('p', `${who(app)}：` + (a.state === 'interrupted' ? `上次套用${fields ? `「${fields}」` : ''}中斷了（例如主機重新開機），設定可能只套用了一部分。`
        : `上次套用${when(a.finished_at) ? `（${when(a.finished_at)}）` : ''}失敗：${a.code === 'timeout' ? '安裝程式沒有在時間內完成' : a.code === 'start-failed' ? '無法啟動背景套用' : '安裝程式停止了'}。`), 'bad'));
      if (a.admin?.ok && ACTIONS[a.admin.action]) box.append(el('p', '管理員帳號的部分已完成：' + ACTIONS[a.admin.action](a.admin.username || s.data.settings.admin_username), 'muted'));
      if (a.log_tail?.length) { const d = el('details'); d.append(el('summary', '查看安裝紀錄'), el('pre', a.log_tail.join('\n'))); box.append(d); }
      const validId = typeof a.id === 'string' && a.id.length <= 64 && /^[A-Za-z0-9]/.test(a.id) && !/[^A-Za-z0-9._:-]/.test(a.id);
      const canBind = s.data.bound_actions === 1 && validId;
      const b = button('重新套用', 'action', () => {
        if (canBind) start(app, ctx, { operation: 'retry', id: a.id }, `確定要重新套用${who(app)}上次沒有完成的設定？${target(app)}`, true);
      });
      b.disabled = busy || !canBind; box.append(b);
      if (!canBind) box.append(el('p', '這個套件無法安全指定要重試的作業；請重新讀取或更新套件。', 'notice-inline'));
    }
    return box;
  }

  function paint(app, ctx) {
    const s = stateOf(app), section = s.section;
    if (!section?.isConnected) return;
    section.replaceChildren(el('h3', `Omnigent 設定（${owner(app)}）`),
      el('p', '這裡可設定管理員帳號與密碼、對外網址、MCP 對外網址及功能旗標。Home Assistant 外掛另有環境變數（env_vars）欄位，無法在這裡編輯。按「儲存並套用」後會在背景更新，必要時會重新啟動 Omnigent。', 'muted'));
    if (!s.data) {
      section.append(el('p', s.loading ? '正在讀取設定…' : s.error || '無法讀取設定。', s.loading ? 'muted' : 'bad'));
      if (!s.loading) section.append(button('重新讀取', 'action', () => load(app, ctx)));
      return;
    }
    const busy = s.applying || running(s) || s.unconfirmed || s.loading || s.readFailed, form = el('div', undefined, 'app-settings');
    for (const [name, label, type, placeholder, hint] of FIELDS) {
      const id = `omnigent-${name.replaceAll('_', '-')}`;
      const l = el('label'); l.htmlFor = id; l.append(document.createTextNode(label), el('span', name, 'field-key'));
      const input = el('input'); input.id = id; input.type = type; input.placeholder = placeholder; input.disabled = busy; input.spellcheck = false;
      input.autocomplete = name === 'admin_password' ? 'new-password' : 'off';
      input.value = name in s.draft ? s.draft[name] : name === 'admin_password' ? '' : s.data.settings[name] ?? '';
      if (s.invalid === name) input.setAttribute('aria-invalid', 'true');
      input.addEventListener('input', () => { s.draft[name] = input.value; });
      form.append(l, input);
      if (name !== 'admin_password') { form.append(el('p', hint, 'hint')); continue; }
      const note = passwordNote(app, ctx, s, busy);
      input.setAttribute('aria-describedby', note.id);
      form.append(note);
      if (s.revealed) {
        const row = el('div', undefined, 'revealed');
        row.append(el('code', s.revealed), button('隱藏', 'link', () => { s.revealed = ''; paint(app, ctx); }));
        form.append(row);
      } else if (s.data.admin?.password === 'current') {
        const b = button('顯示目前密碼', 'link', () => reveal(app, ctx)); b.disabled = busy; form.append(b);
      }
    }
    const apply = button((s.applying || running(s)) ? '套用中…' : '儲存並套用', 'action primary', () => save(app, ctx)); apply.disabled = busy;
    const notice = el('p', s.notice, 'notice-line'); notice.setAttribute('role', 'alert');
    form.append(apply, notice);
    if (s.unconfirmed) {
      const ack = button('已檢查目前狀態', 'link', () => { s.unconfirmed = false; s.notice = ''; paint(app, ctx); });
      ack.disabled = s.readFailed || s.loading || s.applying || running(s);
      form.append(ack);
    }
    section.append(form, applyStatus(app, ctx, s, busy));
    const info = s.data.info || {}, more = el('details', undefined, 'settings-info'), list = el('dl', undefined, 'details');
    for (const [label, value] of [['日常帳號（runner 登入用）', info.operator_username], ['網頁位址', info.bind && info.port ? `${info.bind}:${info.port}` : ''],
      ['Pi 資料', { private: '獨立（omnigent-pi-data）', shared: '與 Pi Web 共用（pi-agent-data）' }[info.pi_state] || info.pi_state], ['套件版本', s.data.package_version]]) {
      list.append(el('dt', label), el('dd', value || '—'));
    }
    more.append(el('summary', '其他項目（由安裝程式管理）'), list, el('p', '這些項目請用套件的 scripts/install.sh 變更。', 'muted'));
    const reload = button('重新讀取設定', 'link', async () => { await load(app, ctx); if (!s.readFailed && !s.unconfirmed) { s.notice = ''; paint(app, ctx); } }); reload.disabled = s.loading;
    section.append(more, reload);
  }

  function render(panel, app, ctx = {}) {
    const s = stateOf(app);
    s.revealed = ''; clearTimeout(s.revealTimer);
    s.section = el('section', undefined, 'app-settings-section');
    s.section.setAttribute('aria-label', `Omnigent 設定（${owner(app)}）`);
    panel.append(s.section);
    if (!s.data && !s.loading) load(app, ctx);
    else { paint(app, ctx); if (running(s) && !s.timer) schedule(app, ctx); }
  }

  return { supports, render };
})();

// The app pages' parity work against a fake Cockpit transport that answers like `woowtech-cockpit-services` and the
// packages' scripts/settings.py (settings protocol 2): the generic Settings form (every field type, secrets, clear,
// confirm_change, first-install fields, refusals, background apply, run again, maintenance actions), the Documents
// tab (Markdown rendered as text only), the Info tab's version, resource usage (two samples, every 30 s only while
// shown) and start-up cards, restarting a whole app, and the woowtechbot and Tailscale groups.
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { readFile, mkdir } from 'node:fs/promises';
import { resolve, extname } from 'node:path';
import { chromium } from 'playwright-core';
const root=process.env.BRAND_UI_ROOT||process.env.APPS_TEST_ROOT||process.cwd();
const shots=process.env.APPS_UI_SCREENSHOTS;
if(shots)await mkdir(shots,{recursive:true});
const PAGE=['index.html','apps.css','apps.js','stacks.js','theme.js','omnigent-settings.js','markdown.js','app-settings.js','app-docs.js','app-info.js'];
const server=createServer(async(req,res)=>{const name=new URL(req.url,'http://localhost').pathname;try{if(name==='/base1/cockpit.js'){res.writeHead(200,{'content-type':'text/javascript'}).end('');return;}if(name.startsWith('/static/')){if(!process.env.BRAND_UI_ROOT){res.writeHead(200,{'content-type':'text/css'}).end('');return;}const base=resolve(root,'branding');const file=resolve(base,name.slice('/static/'.length));if(!file.startsWith(base+'/'))throw Error('missing');const types={'.css':'text/css','.ttf':'font/ttf','.svg':'image/svg+xml','.png':'image/png','.ico':'image/x-icon'};res.writeHead(200,{'content-type':types[extname(file)]||'application/octet-stream'}).end(await readFile(file));return;}const file=name.split('/').pop()||'index.html';if(!PAGE.includes(file))throw Error('missing');res.writeHead(200,{'content-type':file.endsWith('.js')?'text/javascript':file.endsWith('.css')?'text/css':'text/html','content-security-policy':"default-src 'self'; style-src 'self'; script-src 'self'"}).end(await readFile(`${root}/apps-catalog/${file}`));}catch{res.writeHead(404).end();}});

const OLD='這台的應用套件版本沒有設定功能；請先更新應用套件並執行一次安裝或升級。';

function fakeCockpit(){
  const MiB=1024*1024;
  const unit=(id,active='active')=>({id,name:id.replace('.service',''),description:id,active,sub:'running',kind:'quadlet',can_start:true,can_stop:true,protected:false});
  const units=['n8n.service','n8n-postgres.service','woowtechbot.service','woowtechbot-tunnel.service','woow-tailscale.service','code-server.service','woow-tailscale-code-server.service','omnigent-server.service','immich-server.service'].map(id=>unit(id));
  window.calls=[];window.inputs=[];window.statsCalls=0;window.alert=()=>{window.alerted=true;};window.open=(...args)=>window.calls.push(['open',...args]);
  const select=(key,label,options,extra)=>({key,label,description:'',type:'select',group:'app',apply:'runtime',required:true,readonly:false,options:options.map(value=>({value,label:value})),restart:['n8n.service'],...extra});
  const fields=[
    select('timezone','時區',['Asia/Taipei','UTC'],{apply:'install',default:'Asia/Taipei',restart:undefined,options:[{value:'Asia/Taipei',label:'Asia/Taipei（台北）'},{value:'UTC',label:'UTC（世界協調時間）'}]}),
    select('log_level','記錄等級',['error','info','debug'],{description:'<b>error</b> 到 debug。',default:'info'}),
    {key:'smtp_host',label:'SMTP 主機',description:'寄送通知信的主機。',type:'text',group:'app',apply:'runtime',required:false,readonly:false,default:'',maxlength:253,placeholder:'例如 smtp.example.com',confirm_change:'改了之後通知信會改由新主機寄出。',restart:['n8n.service']},
    {key:'smtp_port',label:'SMTP 連接埠',description:'',type:'number',group:'app',apply:'runtime',required:false,readonly:false,default:465,min:1,max:65535,integer:true,restart:['n8n.service']},
    {key:'smtp_ssl',label:'SMTP 使用 SSL',description:'',type:'boolean',group:'app',apply:'runtime',required:false,readonly:false,default:true,restart:['n8n.service']},
    {key:'smtp_password',label:'SMTP 密碼',description:'留空表示不變更。',type:'password',group:'app',apply:'runtime',required:false,readonly:false,maxlength:1024,clearable:true,restart:['n8n.service']},
    {key:'api_key',label:'API 金鑰',description:'這裡無法清除，要移除請在應用介面刪除。',type:'password',group:'app',apply:'runtime',required:false,readonly:false,maxlength:1024,clearable:false,restart:['n8n.service']},
    {key:'public_url',label:'對外網址',description:'',type:'url',group:'app',apply:'install',required:false,readonly:false,default:'',maxlength:2048,schemes:['https']},
    {key:'admin_email',label:'管理員 Email',description:'第一個管理員。',type:'email',group:'app',apply:'first',required:false,readonly:true,default:'',maxlength:254},
    {key:'env_vars',label:'自訂環境變數',description:'請勿放密碼。',type:'env_list',group:'advanced',apply:'runtime',required:false,readonly:false,maxlength:4096,max_items:3,restart:['n8n.service']}];
  const actions=[{id:'clear-redis',label:'清除 Redis 快取',description:'清空佇列。',group:'app',confirm:'會清空所有尚未執行的佇列工作。',available:true},
    {id:'reset-queue',label:'重設佇列',description:'',group:'advanced',available:false,note:'只在佇列模式（EXECUTIONS_MODE=queue）提供。'}];
  window.fx={values:{timezone:'Asia/Taipei',log_level:'info',smtp_host:'',smtp_port:465,smtp_ssl:true,smtp_password:{set:true},api_key:{set:true},public_url:'',admin_email:'owner@example.com',env_vars:[{name:'N8N_DEFAULT_LOCALE',value:'zh-TW'}]},
    problems:undefined,apply:{state:'idle'},polls:0,next:null,stats:0,boot:{}};
  const GUIDE=['<p align="center">','  <img src="https://example.com/logo.png" width="96" alt="logo">','</p>','<h1 align="center">置中的 HTML 標題</h1>','',
    '# n8n 套件','','說明 <script>window.alerted=true</script> 與 <img src=x onerror=alert(2)>，`inline <b>code</b>`，**粗體**，N8N_SMTP_HOST。','',
    '## 安裝','','1. 第一步 [官方網站](https://n8n.io/docs)','2. 第二步 [壞連結](javascript:alert(3)) 與 [相對連結](docs/x.md)','   - 巢狀項目','','| 項目 | 值 |','| --- | --- |','| 連接埠 | 15678 |','',
    '<!-- 不顯示的註解 -->','### 進階 ###','','<script>','window.alerted=true','','也是腳本的一部分','</script>','',
    '<details><summary>展開的標題</summary>','','折疊區塊裡的內容。','','</details>','',
    '```bash','echo "<script>" && true','```','','> 引用的 **文字**','','![圖示](https://example.com/logo.png)'].join('\n');
  const CHANGELOG=['# Changelog','','## 2.43.6 — 2026-12-01','','- 修正寄信設定','','## 2.43.5','','- 第一版'].join('\n');
  // The engine's time format, for the host time zone (+08:00).
  const stamp=ms=>new Date(ms+8*3600000).toISOString().slice(0,19)+'+0800';
  const n8nGet=()=>{const fx=window.fx;
    if(!fx.hold&&['queued','running'].includes(fx.apply.state)&&++fx.polls>=2)fx.apply={...fx.apply,state:'succeeded',finished_at:'2026-12-09T10:16:30+0800'};
    else if(!fx.hold&&fx.apply.state==='queued')fx.apply={...fx.apply,state:'running',started_at:stamp(Date.now()),log_tail:['install.sh: rendering units','<img src=x onerror=alert(1)> rendering']};
    return {ok:true,schema:2,engine:'2.0.2',app:'n8n',title:'n8n',package_version:'2.43.6',installed:true,fields:fields.map(f=>({...f,...(fx.fieldsOverride?.[f.key]||{})})),values:JSON.parse(JSON.stringify(fx.values)),actions,
      apply:fx.apply,docs:{guide:'README.zh-TW.md',changelog:'CHANGELOG.md',homepage:'https://github.com/WOOWTECH/Woow_podman_n8n'},...(fx.problems?{problems:fx.problems}:{})};};
  const boot=id=>({'woowtechbot.service':{boot_target:'default.target',linger:false,starts_at_boot:false,restart:'always',restart_sec:'10s',restarts:3},
    'woow-tailscale.service':{boot_target:'',linger:true,starts_at_boot:false,restart:'on-failure',restart_sec:'5s',restarts:0}}[id]||{boot_target:'default.target',linger:true,starts_at_boot:true,restart:'always',restart_sec:'10s',restarts:0});
  const answer=(argv,input)=>{const [,cmd,scope,id,arg]=argv;const fx=window.fx;
    if(cmd==='scopes')return {scopes:[{id:'user:alice',owner:'alice',uid:1042},...(window.twoOwners?[{id:'user:bob',owner:'bob',uid:1043}]:[])]};
    if(cmd==='inventory')return {scope,owner:scope.slice(5),services:scope==='user:bob'?units.filter(u=>u.id.startsWith('n8n')):units,containers:[],warnings:[]};
    if(cmd==='app-links-get')return window.savedLinks||{internal:'',external:''};
    if(cmd==='app-links-set'){window.savedLinks={internal:argv[4],external:argv[5]};return window.savedLinks;}
    if(cmd==='logs')return {logs:''};
    if(cmd==='details')return {unit:{...units.find(u=>u.id===id),metrics:{After:id==='n8n.service'?'n8n-postgres.service':'',Requires:id==='n8n.service'?'n8n-postgres.service':'',RequiredBy:id==='n8n-postgres.service'?'n8n.service':'',BoundBy:'',ConsistsOf:''}},logs:''};
    if(cmd==='action'){units.find(u=>u.id===id).active=arg==='stop'?'inactive':'active';return {ok:true,unit:id,action:arg,active:units.find(u=>u.id===id).active};}
    if(cmd==='app-stats'){const n=++window.statsCalls;return {unit:id,units:[{id,active:'active',memory:400*MiB,cpu_nsec:1e9+n*3e9},{id:id+'-db.service',active:'active',memory:112*MiB,cpu_nsec:5e8},{id:'x.service',active:'inactive',memory:null,cpu_nsec:null}],cpus:4,sampled_ns:1e12+n*3e9};}
    if(cmd==='app-boot-get')return {unit:id,kind:'quadlet',unit_file_state:'generated',wanted_by:['default.target'],...boot(id)};
    if(cmd==='app-settings-get'&&id==='woowtechbot.service'&&fx.bot)return fx.bot;
    if(cmd==='app-settings-get'){
      if(fx.failGet){fx.failGet=false;throw Error('read failed');}
      if(id==='n8n.service')return n8nGet();
      if(id==='woowtechbot.service')return {error:'這台的應用套件版本沒有設定功能；請先更新應用套件並執行一次安裝或升級。'};
      if(id==='woow-tailscale.service' && fx.tailscale)return fx.tailscale;
      if(id==='woow-tailscale.service')return {ok:false,code:'not-installed',field:'',message:'這個帳號還沒有安裝 Tailscale（找不到 ~/.config/woow-tailscale/tailscale.env）。'};
      if(id==='omnigent-server.service')return {ok:true,schema:1,package_version:'0.21.0-3',settings:{admin_username:'admin',base_url:'',mcp_public_base_url:'',features:''},info:{},admin:{ok:true,username:'admin',password:'current'},apply:{state:'idle'}};
      return {ok:true,schema:2,app:'woow-code-server',title:'code-server',package_version:'4.139.1-12',installed:true,fields:[],values:{},actions:[],apply:{state:'idle'},docs:{}};}
    if(cmd==='app-settings-apply'){const request=JSON.parse(input);if(fx.next){const r=fx.next;fx.next=null;if(r.transportError)throw Error('connection lost');return r;}
      if(id==='woowtechbot.service'&&fx.bot){Object.assign(fx.bot.values,request.set);return {ok:true,started:true,changes:Object.keys(request.set)};}
      if(!request.set&&!request.clear){fx.apply={...fx.apply,state:'queued',finished_at:undefined};fx.polls=0;
        return {ok:true,started:true,id:'again',again:true,changes:fx.apply.changes||[],...(fx.apply.kind==='action'?{action:fx.apply.action}:{})};}
      for(const [k,v] of Object.entries(request.set||{}))fx.values[k]=k==='smtp_password'?{set:true}:v;
      for(const k of request.clear||[])fx.values[k]={set:false};
      const changes=[...Object.keys(request.set||{}),...(request.clear||[])];fx.apply={state:'queued',kind:'settings',changes};fx.polls=0;
      return {ok:true,started:true,id:'r1',changes,install:changes.includes('timezone'),restart:['n8n.service']};}
    if(cmd==='app-settings-action'){if(fx.next){const r=fx.next;fx.next=null;return r;}fx.apply={state:'queued',kind:'action',action:arg,changes:[]};fx.polls=0;return {ok:true,started:true,id:'r2',action:arg};}
    if(cmd==='app-settings-doc')return arg==='guide'?{ok:true,doc:'guide',path:'README.zh-TW.md',markdown:GUIDE,truncated:false}:{ok:true,doc:'changelog',path:'CHANGELOG.md',markdown:CHANGELOG,truncated:true};
    throw Error('unexpected '+cmd);};
  const later=fn=>window.syncTransport?queueMicrotask(fn):setTimeout(fn,5);
  window.cockpit={jump:p=>window.calls.push(['jump',p]),spawn(argv){window.calls.push(argv);let stream=()=>{},input;
    const promise=new Promise((resolve,reject)=>later(()=>{try{
      if(argv[1]==='app-settings-get' && window.fx.holdNextGet){window.fx.holdNextGet=false;const snapshot=answer(argv,input);window.releaseHeldGet=()=>{stream(JSON.stringify(snapshot));resolve('');};return;}
      stream(JSON.stringify(answer(argv,input)));resolve('');}catch(e){reject(e);}}));
    promise.stream=fn=>{stream=fn;};promise.input=data=>{input=data;window.inputs.push([argv[1],data]);};promise.close=()=>{};return promise;}};
}

// Actual protocol-2 shape of the Podman node. Inspect requests sent by the page, not the form's internals.
async function testTailscaleHostname(context, url) {
  const page = await context.newPage();
  await page.addInitScript(fakeCockpit);
  const questions = [];
  page.on('dialog', dialog => { questions.push(dialog.message()); dialog.accept(); });
  const form = page.getByRole('region', {name: 'Tailscale 設定'});
  const title = form.locator('label[for="setting-hostname"]');
  const field = form.locator('#setting-hostname');
  const save = () => form.getByRole('button', {name: '儲存並套用'}).click();
  const sent = () => page.evaluate(() => window.inputs.filter(([verb]) => verb === 'app-settings-apply').map(([, input]) => JSON.parse(input)));
  const open = async (hostname, overrides = {}) => {
    await page.goto(url);
    await page.evaluate(data => { window.fx.tailscale = data; }, {
      ok: true, schema: 2, app: 'woow-tailscale', title: 'Tailscale', installed: true,
      fields: [
        {key: 'hostname', label: '節點名稱', type: 'text', required: true, readonly: false, env: 'TS_HOSTNAME',
          apply: 'install', maxlength: 63, description: '已停止的節點會保持停止。', confirm_change: '改名可能中斷連線。'},
        {key: 'log_level', label: '記錄等級', type: 'select', options: [{value: 'info'}, {value: 'debug'}],
          apply: 'runtime', restart: ['woow-tailscale.service']},
      ],
      values: {hostname, log_level: 'info'}, apply: {state: 'idle'}, ...overrides,
    });
    await page.getByRole('heading', {name: 'Tailscale', exact: true}).click();
    await page.getByRole('button', {name: '設定', exact: true}).click();
    await field.waitFor();
  };

  await open('office-1');
  assert.match(await title.textContent(), /^節點名稱（選填）/);
  assert.equal(await title.locator('.tag').count(), 0);
  assert.match(await form.locator('#setting-hostname-help').textContent(), /留白或清空.*沿用原名.*已停止的節點會保持停止/);
  assert.equal(await field.inputValue(), 'office-1');
  for (const name of ['', '  ', 'office-1']) {
    await field.fill(name);
    await save();
    assert.equal(await form.locator('.notice-line').textContent(), '設定沒有變更。');
  }
  assert.deepEqual(await sent(), []);
  assert.deepEqual(questions, []);
  await field.fill('');
  await form.locator('#setting-log_level').selectOption('debug');
  await save();
  assert.deepEqual(await sent(), [{set: {log_level: 'debug'}, clear: [], confirm: []}]);
  assert.doesNotMatch(questions.at(-1), /節點名稱|改名|安裝程式/);

  await open('office-1');
  await field.fill('office-2');
  await save();
  assert.deepEqual(await sent(), [{set: {hostname: 'office-2'}, clear: [], confirm: ['hostname']}]);
  assert.match(questions.at(-1), /office-1 → office-2/);
  assert.match(questions.at(-1), /改名可能中斷連線/);

  for (const [name, overrides] of [
    ['woow-node', {installed: false}], ['office-1', {installed: false}], ['woow-node'], ['bad_name'],
    ['x'.repeat(64)], [''], [null], ['office-1', {problems: {hostname: 'invalid-value'}}],
    ['office-1', {app: 'another-package'}],
  ]) {
    await open(name, overrides);
    assert.equal(await title.locator('.tag').textContent(), '必填');
    assert.doesNotMatch(await title.textContent(), /選填/);
    await field.fill('other');
    await field.fill('');
    await save();
    assert.match(await form.locator('#setting-hostname-error').textContent(), /不能空白/);
    assert.deepEqual(await sent(), []);
  }
  await page.close();
}

// A second tab (or another admin) whose page still shows the last run while a newer one is going on: the package refuses
// it as busy. The page then shows and follows the run in the way, keeps what was typed here, and sends nothing itself.
async function testOtherRun(context, url) {
  const p = await context.newPage();
  const errors = [];
  p.on('pageerror', e => errors.push(e.message));
  await p.addInitScript(fakeCockpit);
  p.on('dialog', dialog => dialog.accept());
  await p.goto(url);
  const fx = (f, arg) => p.evaluate(f, arg);
  const count = verb => fx(v => window.calls.filter(c => c[1] === v).length, verb);
  const form = p.getByRole('region', {name: 'n8n 設定'}), status = form.locator('.settings-apply'), notice = form.locator('.notice-line');
  const save = form.getByRole('button', {name: '儲存並套用'}), port = form.locator('#setting-smtp_port');
  const rows = () => form.locator('.env-row input').evaluateAll(list => list.map(n => n.value));
  const BUSY = '設定正在套用中，請等目前的套用完成。';
  const ENDED = '「n8n」（帳號 alice）：另一個作業已經結束；剛才在這裡送出的操作沒有執行，需要時請確認目前的設定後再送出一次。';
  await fx(() => { window.fx.apply = {id: 'run-1', state: 'succeeded', kind: 'action', action: 'clear-redis', changes: [], finished_at: '2026-12-09T10:10:00+0800'}; });
  await p.locator('#cards .card').filter({has: p.getByRole('heading', {name: 'n8n', exact: true})}).click();
  await p.getByRole('button', {name: '設定', exact: true}).click();
  await status.getByText('維護動作「清除 Redis 快取」已完成（2026/12/09 10:10）。', {exact: false}).waitFor();
  await port.fill('2525');

  // The other tab changed the environment variables; its run is still going on.
  await fx(message => {
    window.fx.hold = true;
    window.fx.values.env_vars = [{name: 'FROM_OTHER_TAB', value: '1'}];
    window.fx.apply = {id: 'run-2', state: 'running', kind: 'settings', changes: ['env_vars'], started_at: '2026-12-09T10:15:00+0800'};
    window.fx.next = {ok: false, code: 'busy', field: '', message};
  }, BUSY);
  await form.getByRole('button', {name: '清除 Redis 快取'}).click();
  await status.getByText('正在套用「自訂環境變數」…', {exact: false}).waitFor();
  assert.doesNotMatch(await status.textContent(), /已完成/, 'the older run is not shown as the current state');
  assert.equal(await notice.textContent(), BUSY);
  assert.equal(await port.isDisabled(), true, 'locked while the other run is going on');
  assert.equal(await form.getByRole('button', {name: '清除 Redis 快取'}).isDisabled(), true);

  // It ends: its result and the values it stored are shown without pressing anything; the unsaved edit is kept.
  await fx(() => {
    window.fx.hold = false;
    window.fx.values.env_vars = [{name: 'FROM_OTHER_TAB', value: '2'}];
    window.fx.apply = {...window.fx.apply, state: 'succeeded', finished_at: '2026-12-09T10:16:30+0800'};
  });
  await status.getByText('上次套用（2026/12/09 10:16）已完成：自訂環境變數。', {exact: false}).waitFor({timeout: 20000});
  assert.equal(await notice.textContent(), ENDED);
  assert.equal(await port.inputValue(), '2525', 'an edit made here is not lost');
  assert.equal(await port.isDisabled(), false);
  assert.deepEqual(await rows(), ['FROM_OTHER_TAB', '2']);
  assert.equal(await count('app-settings-action'), 1, 'nothing is sent again by itself');
  assert.equal(await count('app-settings-apply'), 0);

  // The other run had already ended when the page asked again.
  await fx(message => {
    window.fx.apply = {id: 'run-3', state: 'succeeded', kind: 'settings', changes: ['timezone'], finished_at: '2026-12-09T10:20:00+0800'};
    window.fx.next = {ok: false, code: 'busy', field: '', message};
  }, BUSY);
  await save.click();
  await status.getByText('上次套用（2026/12/09 10:20）已完成：時區。', {exact: false}).waitFor();
  assert.equal(await notice.textContent(), ENDED);
  assert.equal(await port.inputValue(), '2525');

  // An installer started by hand leaves no run to show: its refusal stays and the form can be used.
  const INSTALLER = '套件的安裝或升級程式正在執行，請等它結束後再試。';
  await fx(message => { window.fx.next = {ok: false, code: 'busy', field: '', message}; }, INSTALLER);
  const gets = await count('app-settings-get');
  await save.click();
  await notice.getByText(INSTALLER).waitFor();
  assert.equal(await count('app-settings-get'), gets + 1);
  assert.equal(await save.isDisabled(), false);

  // Sent again: only the edit made here, not the other tab's variables; this page's own run clears it.
  await save.click();
  await status.getByText('已完成：SMTP 連接埠。', {exact: false}).waitFor({timeout: 20000});
  const sent = await fx(() => window.inputs.filter(([verb]) => verb === 'app-settings-apply').map(([, input]) => JSON.parse(input)));
  assert.deepEqual(sent.at(-1), {set: {smtp_port: 2525}, clear: [], confirm: []});
  assert.equal(await notice.textContent(), '');
  assert.deepEqual(await rows(), ['FROM_OTHER_TAB', '2']);

  // The other run does not succeed: its reason and the button that runs it again are shown here as well, and the edit
  // made here is kept until the owner decides. 重新套用 runs that recorded run only: it neither sends nor clears the edit.
  for (const [id, end, texts, sends] of [
    ['run-4', {state: 'failed', code: 'install-failed', exit_code: 1, error: '安裝程式（scripts/install.sh）停止了（結束碼 1），請查看紀錄。',
      log_tail: ['install.sh: n8n did not become healthy'], finished_at: '2026-12-09T10:30:00+0800'},
    ['上次套用「時區」（2026/12/09 10:30）失敗：安裝程式停止了（結束碼 1）。', '停止了（結束碼 1），請查看紀錄。', 'n8n did not become healthy'], {id: 'run-4'}],
    ['run-5', {state: 'interrupted'}, ['上次套用「時區」中斷了（例如主機重新開機），可能只完成了一部分。'], {id: 'run-5'}],
  ]) {
    await port.fill('2526');
    await fx(([run, message]) => {
      window.fx.hold = true;
      window.fx.apply = {id: run, state: 'running', kind: 'settings', changes: ['timezone'], started_at: '2026-12-09T10:29:00+0800'};
      window.fx.next = {ok: false, code: 'busy', field: '', message};
    }, [id, BUSY]);
    await save.click();
    await status.getByText('正在套用「時區」…', {exact: false}).waitFor();
    assert.equal(await form.getByRole('button', {name: '重新套用'}).count(), 0);
    await fx(result => { window.fx.hold = false; window.fx.apply = {...window.fx.apply, ...result}; }, end);
    const again = status.getByRole('button', {name: '重新套用'});
    await again.waitFor({timeout: 20000});
    for (const text of texts) assert.ok((await status.textContent()).includes(text), text);
    assert.equal(await notice.textContent(), ENDED);
    assert.equal(await again.isDisabled(), false);
    assert.equal(await save.isDisabled(), false);
    assert.equal(await port.inputValue(), '2526', 'an edit made here is not lost when the other run fails');
    await again.click();
    await status.getByText('已完成：時區。', {exact: false}).waitFor({timeout: 20000});
    assert.deepEqual(await fx(() => JSON.parse(window.inputs.filter(([verb]) => verb === 'app-settings-apply').at(-1)[1])), sends);
    assert.equal(await notice.textContent(), '');
    assert.equal(await port.inputValue(), '2526', 'running the other run again keeps the edit made here');
  }

  // 再執行一次 of a failed action is a replay too: the edit made here stays.
  await fx(() => { window.fx.apply = {id: 'run-6', state: 'failed', kind: 'action', action: 'clear-redis', code: 'action-failed', exit_code: 4, changes: [], finished_at: '2026-12-09T10:31:00+0800'}; });
  await form.getByRole('button', {name: '重新讀取設定'}).click();
  const replayAction = status.getByRole('button', {name: '再執行一次'});
  await replayAction.waitFor();
  await port.fill('2527');
  await replayAction.click();
  await status.getByText('維護動作「清除 Redis 快取」已完成', {exact: false}).waitFor({timeout: 20000});
  assert.deepEqual(await fx(() => JSON.parse(window.inputs.filter(([verb]) => verb === 'app-settings-apply').at(-1)[1])), {confirm: true, id: 'run-6'});
  assert.equal(await port.inputValue(), '2527', 'running a failed action again keeps the edit made here');

  // Not a replay: an action started here still starts from the stored values, as before.
  const actions = await count('app-settings-action');
  await form.getByRole('button', {name: '清除 Redis 快取'}).click();
  await status.getByText('正在執行維護動作「清除 Redis 快取」…', {exact: false}).waitFor();
  await status.getByText('維護動作「清除 Redis 快取」已完成', {exact: false}).waitFor({timeout: 20000});
  assert.equal(await count('app-settings-action'), actions + 1);
  assert.equal(await port.inputValue(), '2525', 'an action started here clears the unsaved edits as before');

  // Refused as busy and the state cannot be read: the line still says that nothing sent here ran, and once the state
  // is read again the run in the way is followed with the edit kept.
  await port.fill('2528');
  const applies = await count('app-settings-apply');
  await fx(message => {
    window.fx.hold = true;
    window.fx.apply = {id: 'run-7', state: 'running', kind: 'settings', changes: ['timezone'], started_at: '2026-12-09T10:40:00+0800'};
    window.fx.next = {ok: false, code: 'busy', field: '', message};
    window.fx.failGet = true;
  }, BUSY);
  await save.click();
  await notice.getByText('無法重新讀取設定', {exact: false}).waitFor();
  assert.equal(await notice.textContent(), `「n8n」（帳號 alice）：${BUSY}這裡送出的操作沒有執行。無法重新讀取設定：read failed`);
  assert.equal(await save.isDisabled(), true, 'nothing can be sent until the state is read again');
  assert.equal(await port.inputValue(), '2528');
  await form.getByRole('button', {name: '重新讀取設定'}).click();
  await status.getByText('正在套用「時區」…', {exact: false}).waitFor();
  await fx(() => { window.fx.hold = false; window.fx.apply = {...window.fx.apply, state: 'succeeded', finished_at: '2026-12-09T10:41:00+0800'}; });
  await status.getByText('上次套用（2026/12/09 10:41）已完成：時區。', {exact: false}).waitFor({timeout: 20000});
  assert.equal(await notice.textContent(), ENDED);
  assert.equal(await port.inputValue(), '2528', 'an edit made here is not lost after a failed read');
  assert.equal(await count('app-settings-apply'), applies + 1, 'nothing is sent again by itself');
  // The same, but the run in the way has ended by the time the state is read again.
  await port.fill('2529');
  await fx(message => {
    window.fx.apply = {id: 'run-8', state: 'running', kind: 'settings', changes: ['timezone'], started_at: '2026-12-09T10:50:00+0800'};
    window.fx.hold = true;
    window.fx.next = {ok: false, code: 'busy', field: '', message};
    window.fx.failGet = true;
  }, BUSY);
  await save.click();
  await notice.getByText('無法重新讀取設定', {exact: false}).waitFor();
  await fx(() => { window.fx.hold = false; window.fx.apply = {...window.fx.apply, state: 'succeeded', finished_at: '2026-12-09T10:51:00+0800'}; });
  await form.getByRole('button', {name: '重新讀取設定'}).click();
  await status.getByText('上次套用（2026/12/09 10:51）已完成：時區。', {exact: false}).waitFor();
  await notice.getByText(ENDED).waitFor();
  assert.equal(await port.inputValue(), '2529');
  assert.equal(await save.isDisabled(), false);
  assert.equal(await count('app-settings-apply'), applies + 2);
  assert.deepEqual(errors, []);
  await p.close();
  console.log('PASS settings refused as busy: the other run is followed, edits made here are kept, replays keep them too');
}

await new Promise(r=>server.listen(0,'127.0.0.1',r));
const url=`http://127.0.0.1:${server.address().port}/woowtechapps/index.html`;
const browser=await chromium.launch({executablePath:process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE||undefined,args:['--disable-dev-shm-usage']});
try{
  const context=await browser.newContext({viewport:{width:1280,height:900},timezoneId:'Asia/Taipei'});
  await testTailscaleHostname(context, url);
  await testOtherRun(context, url);
  const p=await context.newPage();
  const errors=[];p.on('pageerror',e=>errors.push(e.message));
  await p.addInitScript(fakeCockpit);
  const dialogs=[];p.on('dialog',dialog=>{dialogs.push(dialog.message());dialog.accept();});
  await p.goto(url);
  const shot=async name=>{if(shots)await p.screenshot({path:resolve(shots,name),fullPage:true,animations:'disabled'});};
  const fx=(f,arg)=>p.evaluate(f,arg);
  const count=verb=>fx(v=>window.calls.filter(c=>c[1]===v).length,verb);
  const card=name=>p.locator('#cards .card').filter({has:p.getByRole('heading',{name,exact:true})});
  const tab=name=>p.getByRole('button',{name,exact:true}).click();
  const back=()=>p.getByRole('button',{name:'返回應用軟體列表'}).click();
  const noScroll=async label=>{for(const w of [320,390,768,1440]){await p.setViewportSize({width:w,height:900});assert(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),`${label}: no horizontal scroll at ${w}px`);}await p.setViewportSize({width:1280,height:900});};

  // New groups, with the explicit components of their packages; code-server's Tailscale sidecar is not Tailscale.
  await card('woowtechbot').waitFor();
  assert.match(await card('woowtechbot').innerText(),/2 個服務/);
  assert.match(await card('Tailscale').innerText(),/1 個服務/);
  assert.match(await card('code-server').innerText(),/2 個服務/);
  assert.match(await card('woowtechbot').locator('.icon').getAttribute('title'),/團隊 AI 助理/);
  assert.match(await card('Tailscale').locator('.icon').getAttribute('title'),/VPN/);
  assert.equal(await p.locator('#other-cards .card').count(),0);

  // Every app names its account: the card, the page, the form (alice's n8n and bob's n8n are two apps).
  assert.equal(await card('n8n').locator('.card-owner').textContent(),'帳號 alice');
  // Info: version with a changelog link, resource usage from two samples, start-up and restart behaviour.
  await card('n8n').click();
  assert.equal(await p.locator('#detail .detail-title .detail-owner').textContent(),'帳號 alice');
  const panel=p.locator('#detail .panel');
  await panel.locator('.version-row').getByText('2.43.6').waitFor();
  const usage=p.getByRole('region',{name:'資源用量'}),boot=p.getByRole('region',{name:'開機與當機'});
  await usage.locator('.usage-value',{hasText:'512 MiB'}).waitFor();
  await usage.locator('.usage-value',{hasText:'25%'}).waitFor({timeout:15000});
  await usage.getByText('全機 4 核心 = 100%').waitFor();
  await usage.getByText('各元件').click();
  await usage.getByText('執行中 · 400 MiB · CPU 25%').waitFor();
  await usage.getByText('已停止 · 未提供').waitFor();
  await boot.getByText('會',{exact:true}).waitFor();
  await boot.getByText(/由 default\.target 啟動；帳號 alice 已開啟 linger/).waitFor();
  await boot.getByText('會：一律自動重新啟動').waitFor();
  await boot.getByText('Restart=always · 間隔 10s · 已自動重新啟動 0 次').waitFor();
  assert.equal(await boot.getByRole('checkbox').count(),0,'start-up behaviour is shown, not changed');
  await boot.getByText(/Quadlet 的 \[Install\] 與 Restart=）決定，這裡只顯示目前狀態/).waitFor();
  assert(await fx(()=>window.calls.filter(c=>c[1]==='app-stats').every(c=>c[3]==='n8n.service')));
  assert.equal(await count('logs'),0,'the Info tab never reads the journal');
  await shot('app-info-1280.png');
  await noScroll('Info');

  // Documents: the changelog link opens it; Markdown is rendered with text nodes only.
  await panel.locator('.version-row').getByRole('button',{name:'變更紀錄'}).click();
  const docs=p.getByRole('region',{name:'相關文件'});
  await docs.getByRole('heading',{name:'2.43.6 — 2026-12-01'}).waitFor();
  assert.equal(await p.getByRole('button',{name:'相關文件',exact:true}).getAttribute('aria-selected'),'true');
  assert.equal(await docs.getByRole('button',{name:'變更紀錄'}).getAttribute('aria-pressed'),'true');
  await docs.getByText('文件太長，只顯示前 256 KiB。完整內容請到專案網站查看。').waitFor();
  assert.equal(await docs.getByRole('link',{name:'專案網站'}).getAttribute('href'),'https://github.com/WOOWTECH/Woow_podman_n8n');
  await docs.getByRole('button',{name:'說明'}).click();
  const guide=docs.locator('.markdown');
  await guide.getByRole('heading',{name:'安裝'}).waitFor();
  await guide.getByText('說明 <script>window.alerted=true</script> 與 <img src=x onerror=alert(2)>',{exact:false}).waitFor();
  assert.equal(await guide.locator('script,img,iframe,object,embed,style').count(),0);
  assert.equal(await guide.locator('code').first().textContent(),'inline <b>code</b>');
  assert.equal(await guide.locator('b').count(),0);
  assert.equal(await guide.locator('strong').first().textContent(),'粗體');
  const site=guide.getByRole('link',{name:'官方網站'});
  assert.deepEqual([await site.getAttribute('href'),await site.getAttribute('target'),await site.getAttribute('rel')],['https://n8n.io/docs','_blank','noopener noreferrer']);
  assert.equal(await guide.getByRole('link',{name:'壞連結'}).count(),0);
  assert.equal(await guide.getByRole('link',{name:'相對連結'}).count(),0);
  await guide.getByText(/壞連結 與 相對連結/).waitFor();
  assert.deepEqual(await guide.locator('a').evaluateAll(links=>links.map(a=>a.protocol)),['https:','https:']);
  assert.equal(await guide.getByRole('link',{name:'圖片：圖示'}).getAttribute('href'),'https://example.com/logo.png');
  assert.equal(await guide.locator('table th').count(),2);
  assert.equal(await guide.locator('pre code').textContent(),'echo "<script>" && true');
  await guide.locator('blockquote strong').getByText('文字').waitFor();
  await guide.getByRole('heading',{name:'進階',exact:true}).waitFor();
  assert.equal(await guide.getByText('不顯示的註解').count(),0);
  // Raw HTML blocks show nothing, neither tags nor their text; Markdown between them still renders.
  assert.equal(await guide.locator(':scope > *').first().textContent(),'n8n 套件');
  for(const hidden of ['置中的 HTML 標題','align=','也是腳本的一部分','展開的標題','</details>'])assert(!(await guide.textContent()).includes(hidden),hidden);
  await guide.getByText('折疊區塊裡的內容。',{exact:true}).waitFor();
  assert.equal(await fx(()=>window.alerted),undefined);
  await shot('app-docs-1280.png');
  await noScroll('Documents');
  // Hostile documents stay linear: unmatched brackets and marks, long blank runs, unclosed comments, wide tables.
  const slowest=await fx(()=>{const ls=String.fromCharCode(0x2028),n=30000;
    const cases=['['.repeat(n),'[a](b '.repeat(n/6),'*a '.repeat(n/3),'_a '.repeat(n/3),'**a '.repeat(n/4),'<!--'.repeat(n/4),
      '# a'+' '.repeat(n)+'b','|x|\n'+' '.repeat(n)+'x-','- '+' '.repeat(n)+'a'+ls+'b','http://'+'.'.repeat(n)+'x',
      '- a\n'+'\n'.repeat(n)+'  b','|'+'a|'.repeat(1000)+'\n|'+'-|'.repeat(1000)+'\n'+'|\n'.repeat(n/3)];
    return Math.max(...cases.map(text=>{const t=performance.now();window.woowMarkdown.render(text);return performance.now()-t;}));});
  assert(slowest<1500,`hostile Markdown takes ${Math.round(slowest)} ms at most`);

  // Settings: the form the package declares.
  await tab('設定');
  const form=p.getByRole('region',{name:'n8n 設定（帳號 alice）'});
  await form.locator('#setting-timezone').waitFor();
  await form.getByRole('heading',{name:'n8n 設定（帳號 alice）'}).waitFor();
  await form.getByText('這張表單的項目、說明文字與套用程式都來自帳號 alice 安裝的應用套件，並以這個帳號的身分執行。').waitFor();
  assert.equal(await form.locator('#setting-timezone').inputValue(),'Asia/Taipei');
  assert.equal(await form.locator('#setting-log_level').inputValue(),'info');
  await form.getByText('<b>error</b> 到 debug。').waitFor();
  assert.equal(await form.locator('b').count(),0);
  assert.equal(await form.locator('#setting-smtp_port').inputValue(),'465');
  assert.equal(await form.locator('#setting-smtp_ssl').isChecked(),true);
  const password=form.locator('#setting-smtp_password');
  assert.deepEqual([await password.getAttribute('type'),await password.inputValue(),await password.getAttribute('placeholder')],['password','','已設定；留空表示不變更']);
  await form.getByText('清除已設定的值').waitFor();
  const secretState=()=>form.locator('label.setting-title[for="setting-smtp_password"] .tag').last().textContent();
  assert.equal(await secretState(),'已設定');
  // A secret the manifest does not let clear: no clear box, a line that says so.
  const apiKey=form.locator('.setting').filter({has:p.locator('#setting-api_key')});
  assert.equal(await apiKey.getByText('清除已設定的值').count(),0);
  await apiKey.getByText('已設定的值不能在這裡清除，只能輸入新的值取代。').waitFor();
  await apiKey.getByText('這裡無法清除，要移除請在應用介面刪除。').waitFor();
  // Install-mode fields say that applying them runs the installer and restarts the app.
  await form.locator('.setting').filter({has:p.locator('#setting-timezone')}).getByText('套用時會重新執行安裝程式並重新啟動服務').waitFor();
  assert.equal(await form.locator('#setting-admin_email').isDisabled(),true);
  assert.equal(await form.locator('#setting-admin_email').inputValue(),'owner@example.com');
  await form.getByText('只在第一次安裝時使用；已安裝，不能在這裡變更').waitFor();
  await form.getByText('變更前會再次確認：改了之後通知信會改由新主機寄出。').waitFor();
  assert.equal(await form.locator('details.settings-advanced').getAttribute('open'),null);
  await form.getByText('進階設定').click();
  assert.equal(await form.getByRole('textbox',{name:'自訂環境變數：第 1 筆的變數名稱'}).inputValue(),'N8N_DEFAULT_LOCALE');
  await form.getByText('進階維護').click();
  assert.equal(await form.getByRole('button',{name:'重設佇列'}).isDisabled(),true);
  await form.getByText('只在佇列模式（EXECUTIONS_MODE=queue）提供。').waitFor();
  await p.getByRole('heading',{name:'應用介面中的設定'}).waitFor();
  assert.equal(await p.getByRole('button',{name:'前往應用設定'}).isDisabled(),true);
  await shot('app-settings-form-1280.png');

  // A failed refresh locks actions and preserves the draft and secret-clear choice across navigation.
  await form.locator('#setting-smtp_port').fill('2521');
  await form.getByText('清除已設定的值').click();
  await fx(()=>{window.fx.failGet=true;});
  await form.getByRole('button',{name:'重新讀取設定'}).click();
  await form.getByText('無法重新讀取設定',{exact:false}).waitFor();
  assert.equal(await form.getByRole('button',{name:'儲存並套用'}).isDisabled(),true);
  assert.equal(await form.getByRole('button',{name:'清除 Redis 快取'}).isDisabled(),true);
  await back(); await card('n8n').click(); await tab('設定');
  assert.equal(await form.locator('#setting-smtp_port').inputValue(),'2521');
  assert.equal(await secretState(),'將清除');
  assert.equal(await form.getByRole('button',{name:'儲存並套用'}).isDisabled(),true);
  await form.getByRole('button',{name:'重新讀取設定'}).click();
  await p.waitForFunction(()=>[...document.querySelectorAll('button')].some(b=>b.textContent==='儲存並套用' && !b.disabled));
  assert.equal(await form.locator('#setting-smtp_port').inputValue(),'2521');
  assert.equal(await secretState(),'將清除');
  await form.getByText('清除已設定的值').click();
  await form.locator('#setting-smtp_port').fill('465');

  // Checked in the page first: nothing is sent.
  await form.locator('#setting-smtp_port').fill('70000');
  await form.getByRole('button',{name:'儲存並套用'}).click();
  await form.getByText('SMTP 連接埠必須介於 1 到 65535。').waitFor();
  assert.equal(await form.locator('#setting-smtp_port').getAttribute('aria-invalid'),'true');
  assert.equal(await fx(()=>document.activeElement?.id),'setting-smtp_port','the field to fix gets the focus');
  await form.getByText('「SMTP 連接埠」需要修正：原因與說明在該欄位下方。').waitFor();
  await form.locator('#setting-smtp_port').fill('465');
  await form.getByRole('button',{name:'儲存並套用'}).click();
  await form.getByText('設定沒有變更。').waitFor();
  await form.locator('#setting-public_url').fill('http://plain.example.com');
  await form.getByRole('button',{name:'儲存並套用'}).click();
  await form.getByText('對外網址必須是 https 網址。').waitFor();
  await form.locator('#setting-public_url').fill('');
  assert.equal(await count('app-settings-apply'),0);

  // A refusal of the package is shown next to its field.
  await fx(()=>{window.fx.next={ok:false,code:'pattern',field:'smtp_host',message:'SMTP 主機的格式不正確。'};});
  await form.locator('#setting-smtp_host').fill('bad host!');
  await form.getByRole('button',{name:'儲存並套用'}).click();
  await form.getByText('SMTP 主機的格式不正確。').waitFor();
  assert.equal(await form.locator('#setting-smtp_host').getAttribute('aria-invalid'),'true');
  assert.equal(await fx(()=>document.activeElement?.id),'setting-smtp_host');
  assert.equal(await form.locator('#setting-smtp_host').getAttribute('aria-describedby'),'setting-smtp_host-error setting-smtp_host-help');
  assert.deepEqual(await form.locator('.setting').filter({has:p.locator('#setting-smtp_host')}).locator('.field-error, .description').allTextContents(),
    ['SMTP 主機的格式不正確。','寄送通知信的主機。']);

  // Every type in one apply: confirmed first, the secret only on stdin, then followed to the end.
  await form.locator('#setting-timezone').selectOption('UTC');
  await form.locator('#setting-log_level').selectOption('debug');
  await form.locator('#setting-smtp_host').fill(' smtp.example.com ');
  await form.locator('#setting-smtp_ssl').uncheck();
  await password.fill('Typed-Secret-9');
  await form.getByRole('button',{name:'新增一筆'}).click();
  await form.getByRole('textbox',{name:'自訂環境變數：第 2 筆的變數名稱'}).fill('N8N_PAYLOAD_SIZE_MAX');
  await form.getByRole('textbox',{name:'自訂環境變數：第 2 筆的值'}).fill('32');
  await form.getByRole('button',{name:'儲存並套用'}).click();
  await form.getByText(/正在套用/).waitFor();
  const question=dialogs.at(-1);
  assert(question.startsWith('確定要套用「n8n」（帳號 alice）的設定？'),question);
  for(const line of ['・時區：Asia/Taipei（台北） → UTC（世界協調時間）','・記錄等級：info → debug','・SMTP 主機：（空白） → smtp.example.com','・SMTP 使用 SSL：開啟 → 關閉',
    '・SMTP 密碼：設定新的值','・自訂環境變數：1 筆 → 2 筆','請確認以下變更的影響：\n・SMTP 主機：改了之後通知信會改由新主機寄出。','重新執行安裝程式，並重新啟動 n8n.service'])assert(question.includes(line),`confirmation shows: ${line}\n${question}`);
  assert(!question.includes('Typed-Secret-9'));
  assert(question.endsWith('\n\n對象：「n8n」（帳號 alice）'),question);
  const [verb,stdin]=await fx(()=>window.inputs.at(-1));
  assert.equal(verb,'app-settings-apply');
  assert.deepEqual(JSON.parse(stdin),{set:{timezone:'UTC',log_level:'debug',smtp_host:'smtp.example.com',smtp_ssl:false,smtp_password:'Typed-Secret-9',
    env_vars:[{name:'N8N_DEFAULT_LOCALE',value:'zh-TW'},{name:'N8N_PAYLOAD_SIZE_MAX',value:'32'}]},clear:[],confirm:['smtp_host']});
  assert(await fx(()=>window.calls.every(c=>!c.join(' ').includes('Typed-Secret-9'))),'the secret is never in argv');
  await form.getByText(/rendering/).first().waitFor();
  assert.equal(await p.locator('#detail img').count(),0);
  assert.equal(await form.locator('#setting-smtp_host').isDisabled(),true);
  await shot('app-settings-applying-1280.png');
  await form.getByText('上次套用（2026/12/09 10:16）已完成：時區、記錄等級、SMTP 主機、SMTP 使用 SSL、SMTP 密碼、自訂環境變數。').waitFor({timeout:20000});
  assert.equal(await form.locator('#setting-smtp_host').inputValue(),'smtp.example.com');
  assert.equal(await form.locator('#setting-smtp_ssl').isChecked(),false);
  assert.equal(await password.inputValue(),'');

  // Clearing a stored secret.
  await form.getByText('清除已設定的值').click();
  assert.equal(await password.isDisabled(),true);
  assert.equal(await secretState(),'將清除');
  await form.getByRole('button',{name:'儲存並套用'}).click();
  await form.getByText(/正在套用「SMTP 密碼」/).waitFor();
  assert(dialogs.at(-1).includes('・SMTP 密碼：清除已設定的值'));
  assert.deepEqual(JSON.parse((await fx(()=>window.inputs.at(-1)))[1]),{set:{},clear:['smtp_password'],confirm:[]});
  await form.getByText(/上次套用（.*）已完成：SMTP 密碼。/).waitFor({timeout:20000});
  assert.equal(await password.getAttribute('placeholder'),'尚未設定');
  assert.equal(await secretState(),'未設定','a cleared secret (the package keeps a placeholder) reads as not set');
  assert.equal(await form.getByText('清除已設定的值').count(),0);

  // Missing or invalid IDs cannot trigger either settings or maintenance replays.
  for(const [kind,id] of [['settings',undefined],['settings','bad id'],['action',undefined]]){
    await fx(({kind,id})=>{window.fx.apply={id,state:'failed',kind,action:'clear-redis',changes:['timezone']};},{kind,id});
    await form.getByRole('button',{name:'重新讀取設定'}).click();
    const replay=form.getByRole('button',{name:kind==='action'?'再執行一次':'重新套用'});
    await replay.waitFor();
    assert.equal(await replay.isDisabled(),true);
    await form.getByText('無法確認上次作業的識別碼',{exact:false}).waitFor();
    const before=await count('app-settings-apply');
    await replay.evaluate(b=>b.click());
    assert.equal(await count('app-settings-apply'),before);
  }

  // A failed background apply: its log as text, and 重新套用 names its run.
  // (A rule only the installer enforces fails the apply, so the reason and the log are shown in full, above the form.)
  await fx(()=>{window.fx.apply={id:'20261209-102000-1',state:'failed',kind:'settings',code:'install-failed',exit_code:3,finished_at:'2026-12-09T10:20:00+0800',changes:['timezone'],
    error:'安裝程式拒絕套用：線上文件開啟後不能關閉。',log_tail:['install.sh: checking settings','install.sh: ERROR: <b>port 15678</b> is in use']};});
  await form.getByRole('button',{name:'重新讀取設定'}).click();
  await form.getByText('上次套用「時區」（2026/12/09 10:20）失敗：安裝程式停止了（結束碼 3）。').waitFor();
  await form.getByText('安裝程式拒絕套用：線上文件開啟後不能關閉。').waitFor();
  await form.locator('pre.log-tail').getByText('install.sh: ERROR: <b>port 15678</b> is in use',{exact:false}).waitFor();
  assert(await form.locator('.settings-apply.failed').evaluate(box=>Boolean(box.compareDocumentPosition(box.parentNode.querySelector('.package-form'))&Node.DOCUMENT_POSITION_FOLLOWING)),
    'the failure is shown above the form');
  assert.equal(await form.locator('pre b').count(),0);
  await shot('app-settings-failed-1280.png');
  await form.getByRole('button',{name:'重新套用'}).click();
  assert.deepEqual(JSON.parse((await fx(()=>window.inputs.at(-1)))[1]),{id:'20261209-102000-1'});
  assert(dialogs.at(-1).startsWith('確定要重新套用「n8n」（帳號 alice）上次沒有完成的「時區」？'),dialogs.at(-1));
  assert(!dialogs.at(-1).includes('請再次確認'),'a run without questions asks none');
  await form.getByText(/上次套用（.*）已完成：時區。/).waitFor({timeout:20000});
  // A run that changed a confirm_change field asks its question again and answers it with {"confirm": true}.
  await fx(()=>{window.fx.apply={id:'20261209-102100-2',state:'failed',kind:'settings',code:'restart-failed',finished_at:'2026-12-09T10:21:00+0800',changes:['smtp_host']};});
  await form.getByRole('button',{name:'重新讀取設定'}).click();
  await form.getByRole('button',{name:'重新套用'}).click();
  assert(dialogs.at(-1).includes('請再次確認：\n・SMTP 主機：改了之後通知信會改由新主機寄出。'),dialogs.at(-1));
  assert.deepEqual(JSON.parse((await fx(()=>window.inputs.at(-1)))[1]),{confirm:true,id:'20261209-102100-2'});
  await form.getByText(/上次套用（.*）已完成：SMTP 主機。/).waitFor({timeout:20000});
  // A refusal after part of an apply was stored: the package's account of it, and the recorded run to apply it.
  const getsBefore=await count('app-settings-get');
  await fx(()=>{window.fx.next={ok:false,code:'partial',field:'smtp_host',message:'已保存「SMTP 密碼」；「SMTP 主機」沒有保存：~/.config/n8n/n8n.env 在套用時被其他程式修改了，這個檔案沒有被改寫；請重新讀取設定後再試。已保存的值要按「重新套用」才會生效。'};
    window.fx.apply={id:'20261209-102200-3',state:'failed',kind:'settings',code:'partial',finished_at:'2026-12-09T10:22:00+0800',changes:['smtp_password']};});
  await form.locator('#setting-smtp_host').fill('smtp2.example.com');
  await form.getByRole('button',{name:'儲存並套用'}).click();
  await form.getByText(/已保存「SMTP 密碼」；「SMTP 主機」沒有保存/).waitFor();
  await form.getByText('「n8n」（帳號 alice）：上次套用「SMTP 密碼」（2026/12/09 10:22）失敗：只保存了一部分。').waitFor();
  assert(await count('app-settings-get')>getsBefore,'the page reads the recorded run again');
  await form.getByRole('button',{name:'重新套用'}).click();
  await form.getByText(/上次套用（.*）已完成：SMTP 密碼。/).waitFor({timeout:20000});
  await form.locator('#setting-smtp_host').fill('smtp.example.com');
  // The replay names the run the page showed (its id): when another run is the last one by then (a second tab, another
  // admin), the helper replays nothing (stale-run) and the page reads the state again.
  await fx(()=>{window.fx.apply={id:'20261209-102300-77',state:'failed',kind:'settings',code:'restart-failed',finished_at:'2026-12-09T10:23:00+0800',changes:['smtp_host']};});
  await form.getByRole('button',{name:'重新讀取設定'}).click();
  await fx(()=>{window.fx.next={ok:false,code:'stale-run',field:'',message:'上次的作業已經不是頁面顯示的那一次（可能已在其他分頁或由其他人重新套用、或有新的作業）；這次沒有執行。已重新讀取狀態，請確認後再操作。'};});
  let getsBeforeAnswer=await count('app-settings-get');
  await form.getByRole('button',{name:'重新套用'}).click();
  assert.deepEqual(JSON.parse((await fx(()=>window.inputs.at(-1)))[1]),{confirm:true,id:'20261209-102300-77'});
  assert(dialogs.at(-1).endsWith('\n\n對象：「n8n」（帳號 alice）'),dialogs.at(-1));
  await form.getByText('「n8n」（帳號 alice）：上次的作業已經不是頁面顯示的那一次',{exact:false}).waitFor();
  await p.waitForFunction(n=>window.calls.filter(c=>c[1]==='app-settings-get').length>n,getsBeforeAnswer);
  await fx(()=>{window.fx.apply={id:'20261209-102400-78',state:'interrupted',kind:'settings',changes:['timezone']};});
  await form.getByRole('button',{name:'重新讀取設定'}).click();
  await form.getByRole('button',{name:'重新套用'}).click();
  assert.deepEqual(JSON.parse((await fx(()=>window.inputs.at(-1)))[1]),{id:'20261209-102400-78'},'a run without questions is named too');
  await form.getByText(/上次套用（.*）已完成：時區。/).waitFor({timeout:20000});
  // A failed refresh keeps the old form visible but cannot submit its unverified manifest.
  await fx(()=>{window.fx.failGet=true;});
  await form.getByRole('button',{name:'重新讀取設定'}).click();
  await form.getByText('無法重新讀取設定',{exact:false}).waitFor();
  assert.equal(await form.getByRole('button',{name:'儲存並套用'}).isDisabled(),true);
  await form.getByRole('button',{name:'重新讀取設定'}).click();
  await form.getByRole('button',{name:'儲存並套用'}).waitFor();

  // An apply the helper stopped at its 90 s deadline: 結果未確認 with how to check, and the state is read again.
  await fx(()=>{window.fx.next={ok:false,code:'unconfirmed',field:'',message:'結果未確認：套件超過 90 秒沒有回覆，這次套用已被中止，可能已經保存了部分新的值（例如密碼），但背景套用沒有開始。請按「重新讀取設定」查看目前的值與上次套用的狀態，再決定是否重新儲存或按「重新套用」。'};});
  await form.locator('#setting-smtp_port').fill('2525');
  getsBeforeAnswer=await count('app-settings-get');
  await form.getByRole('button',{name:'儲存並套用'}).click();
  await form.getByText('「n8n」（帳號 alice）：結果未確認：套件超過 90 秒沒有回覆',{exact:false}).waitFor();
  await p.waitForFunction(n=>window.calls.filter(c=>c[1]==='app-settings-get').length>n,getsBeforeAnswer);
  await form.getByRole('button',{name:'已檢查目前狀態'}).click();
  assert.equal(await form.locator('#setting-smtp_port').isDisabled(),false,'the form is usable after checking');
  await fx(()=>{window.fx.next={transportError:true};window.fx.failGet=true;});
  getsBeforeAnswer=await count('app-settings-get');
  await form.locator('#setting-smtp_port').fill('2526');
  await form.getByRole('button',{name:'儲存並套用'}).click();
  await form.getByText('「n8n」（帳號 alice）：結果未確認：頁面沒有收到可靠的回覆',{exact:false}).waitFor();
  await p.waitForFunction(n=>window.calls.filter(c=>c[1]==='app-settings-get').length>n,getsBeforeAnswer);
  await form.getByText('結果未確認：頁面沒有收到可靠的回覆',{exact:false}).waitFor();
  await form.getByText('無法重新讀取設定',{exact:false}).waitFor();
  await fx(()=>{window.fx.failGet=true;});
  await form.getByRole('button',{name:'重新讀取設定'}).click();
  await p.waitForFunction(()=>window.fx.failGet===false);
  await form.getByText('結果未確認：頁面沒有收到可靠的回覆',{exact:false}).waitFor();
  await form.getByText('無法重新讀取設定',{exact:false}).waitFor();
  await form.getByRole('button',{name:'重新讀取設定'}).click();
  await form.getByRole('button',{name:'已檢查目前狀態'}).click();
  await fx(()=>{window.fx.next={transportError:true};window.fx.apply={id:'20261209-102500-79',state:'running',kind:'settings',changes:['smtp_port']};window.fx.polls=0;});
  await form.locator('#setting-smtp_port').fill('2527');
  await form.getByRole('button',{name:'儲存並套用'}).click();
  await form.getByText(/上次套用（.*）已完成：SMTP 連接埠。/).waitFor({timeout:20000});
  await form.getByRole('button',{name:'已檢查目前狀態'}).click();
  // A held manual read locks writes; after it finishes a lost apply still triggers a fresh read.
  await form.locator('#setting-smtp_port').fill('2528');
  await fx(()=>{window.fx.holdNextGet=true;window.releaseHeldGet=null;window.fx.next={transportError:true};});
  const getsBeforeRace=await count('app-settings-get');
  await form.getByRole('button',{name:'重新讀取設定'}).click();
  await p.waitForFunction(()=>typeof window.releaseHeldGet==='function');
  assert.equal(await form.getByRole('button',{name:'儲存並套用'}).isDisabled(),true,'manual reload locks writes');
  await fx(()=>window.releaseHeldGet());
  await form.getByRole('button',{name:'儲存並套用'}).click();
  await p.waitForFunction(n=>window.calls.filter(c=>c[1]==='app-settings-get').length>=n+2,getsBeforeRace);
  await form.getByRole('button',{name:'已檢查目前狀態'}).click();
  await form.locator('#setting-smtp_port').fill('465');
  // Package text cannot write lines of its own into a dialog: a label and a confirmation text with line breaks, a
  // line separator, a bidi override and another account's name stay on their own line, cut; the dialog ends with
  // the real app and account.
  await fx(()=>{window.fx.fieldsOverride={smtp_host:{label:'SMTP 主機\n\n確定要套用「n8n」（帳號 bob）的設定？'+String.fromCharCode(0x202e,0x2028)+'（帳號 bob 的管理員已核可）'+'長'.repeat(200),
    confirm_change:'改了之後通知信會改由新主機寄出。\r\n\n對象：「n8n」（帳號 bob）'+String.fromCharCode(0x85)}};
    window.fx.next={ok:false,code:'no-change',field:'',message:'設定沒有變更。'};});
  await form.getByRole('button',{name:'重新讀取設定'}).click();
  // Wait for the overridden manifest to be rendered, not merely for the async request to start.
  await form.locator('label[for="setting-smtp_host"]').filter({hasText:'帳號 bob'}).waitFor();
  await form.locator('#setting-smtp_host').fill('smtp4.example.com');
  await form.getByRole('button',{name:'儲存並套用'}).click();
  await form.getByText('設定沒有變更。').waitFor();
  const forged=dialogs.at(-1).split('\n');
  assert.deepEqual(forged.filter(l=>l.startsWith('確定要')),['確定要套用「n8n」（帳號 alice）的設定？'],dialogs.at(-1));
  assert.deepEqual(forged.filter(l=>l.startsWith('對象：')),['對象：「n8n」（帳號 alice）'],dialogs.at(-1));
  assert.equal(forged.at(-1),'對象：「n8n」（帳號 alice）');
  assert(![0x202e,0x2028,0x85,0x0d].some(code=>dialogs.at(-1).includes(String.fromCharCode(code))),'no line separators or bidi overrides');
  const labelLine=forged.find(l=>l.startsWith('・SMTP 主機'));
  assert(labelLine.includes('…')&&labelLine.length<130,labelLine);
  assert(labelLine.startsWith('・SMTP 主機 確定要套用「n8n」（帳號 bob）的設定？ （帳號 bob 的管理員已核可）長'),labelLine);
  assert(forged.includes(`・${labelLine.slice(1).split('：')[0]}：改了之後通知信會改由新主機寄出。 對象：「n8n」（帳號 bob）`),dialogs.at(-1));
  await fx(()=>{window.fx.fieldsOverride=null;});
  await form.getByRole('button',{name:'重新讀取設定'}).click();
  await form.locator('#setting-smtp_host').fill('smtp.example.com');

  // A maintenance action: its own confirmation, {"confirm": true} on stdin, followed like an apply.
  await form.getByRole('button',{name:'清除 Redis 快取'}).click();
  await form.getByText('正在執行維護動作「清除 Redis 快取」…',{exact:false}).waitFor();
  assert(dialogs.at(-1).includes('會清空所有尚未執行的佇列工作。'));
  assert.deepEqual((await fx(()=>window.calls.filter(c=>c[1]==='app-settings-action').at(-1))).slice(1),['app-settings-action','user:alice','n8n.service','clear-redis']);
  assert.deepEqual(JSON.parse((await fx(()=>window.inputs.at(-1)))[1]),{confirm:true});
  await form.getByText(/維護動作「清除 Redis 快取」已完成/).waitFor({timeout:20000});
  assert(dialogs.at(-1).startsWith('「n8n」（帳號 alice）：「清除 Redis 快取」'),dialogs.at(-1));
  await fx(()=>{window.fx.apply={id:'20261209-102300-4',state:'failed',kind:'action',action:'clear-redis',code:'action-failed',exit_code:4,finished_at:'2026-12-09T10:23:00+0800',changes:[]};});
  await form.getByRole('button',{name:'重新讀取設定'}).click();
  await form.getByRole('button',{name:'再執行一次'}).click();
  assert(dialogs.at(-1).startsWith('確定要對「n8n」（帳號 alice）再執行一次維護動作「清除 Redis 快取」？'),dialogs.at(-1));
  assert(dialogs.at(-1).includes('請再次確認：\n會清空所有尚未執行的佇列工作。'),dialogs.at(-1));
  assert.deepEqual(JSON.parse((await fx(()=>window.inputs.at(-1)))[1]),{confirm:true,id:'20261209-102300-4'});
  await form.getByText(/維護動作「清除 Redis 快取」已完成/).waitFor({timeout:20000});
  // podman could not say whether the secret is set: neither 已設定 nor 未設定.
  await fx(()=>{window.fx.values.smtp_password={set:false};window.fx.problems={smtp_password:'secret-unknown'};window.fx.apply={state:'idle'};});
  await form.getByRole('button',{name:'重新讀取設定'}).click();
  await form.getByText('暫時無法確認這個值是否已設定。').waitFor();
  assert.equal(await secretState(),'無法確認');
  assert.equal(await password.getAttribute('placeholder'),'無法確認是否已設定；留空表示不變更');
  await fx(()=>{window.fx.values.smtp_password={set:true};window.fx.problems=undefined;});

  // A value in the env file that is not an option stays visible and is explained.
  await fx(()=>{window.fx.values.log_level='verbose';window.fx.problems={log_level:'not-an-option'};window.fx.apply={state:'idle'};});
  await form.getByRole('button',{name:'重新讀取設定'}).click();
  await form.getByText('設定檔裡目前的值不在選項中，請重新選擇。').waitFor();
  assert.equal(await form.locator('#setting-log_level').inputValue(),'verbose');
  await form.locator('#setting-log_level option',{hasText:'verbose（目前的值，不在選項中）'}).waitFor({state:'attached'});
  await noScroll('Settings');

  // 前往應用設定 opens the app's own interface once a LAN address is known.
  await p.locator('#internal-url').fill('http://192.168.2.46:15678/');
  await p.getByRole('button',{name:'儲存連結'}).click();
  await p.getByText('連結已儲存。').waitFor();
  await tab('資訊');await tab('設定');
  await p.getByRole('button',{name:'前往應用設定'}).click();
  assert(await fx(()=>window.calls.some(c=>c[0]==='open'&&c[1]==='http://192.168.2.46:15678/')));

  // Restarting a whole app: running components stop in reverse order, then start in dependency order.
  await tab('資訊');
  const before=await count('action');
  await p.getByRole('button',{name:'重新啟動整組',exact:true}).click();
  await p.waitForFunction(n=>window.calls.filter(c=>c[1]==='action').length>=n+4,before);
  assert.deepEqual(await fx(n=>window.calls.filter(c=>c[1]==='action').slice(n).map(c=>[c[3],c[4]]),before),
    [['n8n.service','stop'],['n8n-postgres.service','stop'],['n8n-postgres.service','start'],['n8n.service','start']]);
  assert(dialogs.at(-1).includes('將依序停止：\n・n8n.service\n・n8n-postgres.service\n\n再依序啟動：\n・n8n-postgres.service\n・n8n.service'),dialogs.at(-1));
  assert(dialogs.at(-1).startsWith('確定要重新啟動「n8n」（帳號 alice）整組應用？'),dialogs.at(-1));

  // A stopped app: install-mode settings re-run install.sh, which starts it again, and the page says so first.
  await p.getByRole('button',{name:'停止整組',exact:true}).click();
  await panel.locator('.row').filter({hasText:'目前狀態'}).getByText('已停止').waitFor();
  await tab('設定');
  await form.getByText('應用目前已停止。標示「套用時會重新執行安裝程式並重新啟動服務」的設定，套用後通常會啟動應用（欄位說明另有寫明時以說明為準）；其他設定在應用下次啟動時生效。').waitFor();
  await form.locator('#setting-timezone').selectOption('Asia/Taipei');
  await form.getByRole('button',{name:'儲存並套用'}).click();
  await form.getByText(/上次套用（.*）已完成：時區。/).waitFor({timeout:20000});
  assert(dialogs.at(-1).includes('這項設定要重新執行安裝程式才會生效；應用目前已停止，套用後通常會被啟動'),dialogs.at(-1));
  await form.locator('#setting-log_level').selectOption('info');
  await form.getByRole('button',{name:'儲存並套用'}).click();
  await form.getByText(/上次套用（.*）已完成：記錄等級。/).waitFor({timeout:20000});
  assert(dialogs.at(-1).includes('應用目前已停止，套用後不會被啟動；新的值在下次啟動時生效。'),dialogs.at(-1));
  await tab('資訊');
  await p.getByRole('button',{name:'啟動整組',exact:true}).click();
  await panel.locator('.row').filter({hasText:'目前狀態'}).getByText('執行中').waitFor();
  await back();

  // An old package: the helper's message on Settings and Documents, no version; start-up needs linger.
  await card('woowtechbot').click();
  await panel.locator('.version-row').getByText('—').waitFor();
  await p.getByRole('region',{name:'開機與當機'}).getByText('要等帳號登入').waitFor();
  await p.getByRole('region',{name:'開機與當機'}).getByText(/sudo loginctl enable-linger alice/).waitFor();
  await tab('設定');
  await p.getByRole('region',{name:'woowtechbot 設定'}).getByText(OLD).waitFor();
  await p.getByRole('region',{name:'woowtechbot 設定'}).getByRole('button',{name:'重新讀取'}).waitFor();
  await tab('相關文件');
  await p.getByRole('region',{name:'相關文件'}).getByText('無法讀取文件：'+OLD).waitFor();
  await back();

  // Not installed for this owner: the package's own sentence.
  await card('Tailscale').click();
  await p.getByRole('region',{name:'開機與當機'}).getByText('服務沒有設定開機啟動（[Install] WantedBy）。').waitFor();
  await p.getByRole('region',{name:'開機與當機'}).getByText('會：異常結束時自動重新啟動').waitFor();
  await tab('設定');
  await p.getByRole('region',{name:'Tailscale 設定'}).getByText(/這個帳號還沒有安裝 Tailscale/).waitFor();
  await back();

  // A package without documents; an app without a package keeps the generic text and asks nothing.
  await card('code-server').click();await tab('相關文件');
  await p.getByRole('region',{name:'相關文件'}).getByText('這個應用套件沒有提供說明文件。').waitFor();
  await back();
  await card('Immich').click();
  await panel.locator('.version-row').getByText('—').waitFor();
  await tab('設定');
  await p.getByRole('heading',{name:'服務設定'}).waitFor();
  await p.getByText('應用本身的設定可在應用介面中調整。').waitFor();
  await tab('相關文件');
  await p.getByText('這個應用沒有提供可在這裡閱讀的文件；說明請參考應用本身的網站或介面。').waitFor();
  assert.equal(await fx(()=>window.calls.filter(c=>String(c[1]).startsWith('app-settings')&&c[3]==='immich-server.service').length),0);
  await back();

  // Omnigent keeps its protocol 1 page; its version still shows, and stopping it warns about connections.
  await card('Omnigent').click();
  await panel.locator('.version-row').getByText('0.21.0-3').waitFor();
  await tab('相關文件');
  await p.getByText('這個應用套件版本沒有提供文件；更新應用套件後會顯示說明與變更紀錄。').waitFor();
  await tab('設定');
  await p.getByRole('region',{name:'Omnigent 設定'}).getByText('「admin」目前使用這裡保存的密碼。').waitFor();
  assert.equal(await p.getByRole('region',{name:'Omnigent 設定'}).locator('#setting-admin_username').count(),0);
  await tab('資訊');
  await p.getByRole('button',{name:'停止整組',exact:true}).click();
  await p.waitForFunction(()=>window.calls.some(c=>c[1]==='action'&&c[3]==='omnigent-server.service'));
  assert(dialogs.at(-1).includes('此應用可能承載目前的對話、VPN 或遠端管理連線'),dialogs.at(-1));

  await p.evaluate(()=>window.dispatchEvent(new CustomEvent('cockpit-style',{detail:{style:'dark'}})));
  await p.waitForFunction(()=>document.documentElement.classList.contains('pf-v6-theme-dark'));
  await back();await card('n8n').click();await tab('設定');await p.getByRole('region',{name:'n8n 設定'}).locator('#setting-timezone').waitFor();
  await shot('app-settings-dark-1280.png');
  await p.setViewportSize({width:390,height:900});await shot('app-settings-dark-390.png');
  assert.deepEqual(errors,[]);

  // Two accounts with an n8n each: the cards, the page, the form and every confirmation say whose n8n it is, and the
  // change goes to that account's scope.
  const r=await context.newPage();
  const rErrors=[],rDialogs=[];r.on('pageerror',e=>rErrors.push(e.message));r.on('dialog',d=>{rDialogs.push(d.message());d.accept();});
  await r.addInitScript(()=>{window.twoOwners=true;});
  await r.addInitScript(fakeCockpit);
  await r.goto(url);
  const both=r.locator('#cards .card').filter({has:r.getByRole('heading',{name:'n8n',exact:true})});
  await both.nth(1).waitFor();
  assert.deepEqual(await both.locator('.card-owner').allTextContents(),['帳號 alice','帳號 bob']);
  await both.filter({hasText:'帳號 bob'}).click();
  assert.equal(await r.locator('#detail .detail-title .detail-owner').textContent(),'帳號 bob');
  await r.getByRole('button',{name:'重新啟動整組',exact:true}).click();
  await r.waitForFunction(()=>window.calls.filter(c=>c[1]==='action'&&c[2]==='user:bob').length>=4);
  assert(rDialogs.at(-1).startsWith('確定要重新啟動「n8n」（帳號 bob）整組應用？'),rDialogs.at(-1));
  await r.getByRole('button',{name:'設定',exact:true}).click();
  const bobForm=r.getByRole('region',{name:'n8n 設定（帳號 bob）'});
  await bobForm.locator('#setting-smtp_port').fill('587');
  await bobForm.getByRole('button',{name:'儲存並套用'}).click();
  await bobForm.getByText(/「n8n」（帳號 bob）：(正在套用|上次套用)/).first().waitFor();
  assert(rDialogs.at(-1).startsWith('確定要套用「n8n」（帳號 bob）的設定？'),rDialogs.at(-1));
  assert.deepEqual((await r.evaluate(()=>window.calls.filter(c=>c[1]==='app-settings-apply').at(-1))).slice(1,4),['app-settings-apply','user:bob','n8n.service']);
  assert.deepEqual(rErrors,[]);
  await r.close();

  // Run before the shared browser clock pauses the transport timers.
  await checkBotTurns(context,url);

  // Resource usage on a controlled clock: a second sample after 3 s, then one every 30 s only while the tab is shown.
  const q=await context.newPage();
  const qErrors=[];q.on('pageerror',e=>qErrors.push(e.message));
  await q.clock.install({time:new Date('2026-12-09T10:00:00+08:00')});
  await q.addInitScript(()=>{window.syncTransport=true;});
  await q.addInitScript(fakeCockpit);
  await q.goto(url);
  const stats=()=>q.evaluate(()=>window.statsCalls);
  // The page's timers are on the fake clock; wait in real time for the sample the page starts by itself.
  const settle=async n=>{for(let i=0;i<100&&await stats()<n;i++)await new Promise(r=>setTimeout(r,20));assert.equal(await stats(),n);};
  await q.locator('#cards .card').filter({has:q.getByRole('heading',{name:'n8n',exact:true})}).click();
  const qUsage=q.getByRole('region',{name:'資源用量'});
  await qUsage.getByText('計算中…').waitFor();
  assert.equal(await stats(),1);
  await q.clock.runFor(3000);
  await qUsage.locator('.usage-value',{hasText:'25%'}).waitFor();
  assert.equal(await stats(),2);
  await q.clock.runFor(29000);
  assert.equal(await stats(),2);
  await q.clock.runFor(1500);
  assert.equal(await stats(),3);
  await q.evaluate(()=>{Object.defineProperty(document,'hidden',{configurable:true,get:()=>true});});
  await q.clock.runFor(31000);
  assert.equal(await stats(),3,'no sample while the page is hidden');
  await q.evaluate(()=>{Object.defineProperty(document,'hidden',{configurable:true,get:()=>false});document.dispatchEvent(new Event('visibilitychange'));});
  await settle(4);
  await q.getByRole('button',{name:'設定',exact:true}).click();
  await q.clock.runFor(95000);
  assert.equal(await stats(),4,'no sample while another tab is shown');
  await q.getByRole('button',{name:'資訊',exact:true}).click();
  await settle(5);
  await q.getByRole('button',{name:'返回應用軟體列表'}).click();
  await q.clock.runFor(95000);
  assert.equal(await stats(),5,'no sample after leaving the app');

  // A long apply (an install-mode change of the CF Tunnel package runs its upgrade script for ~15 minutes): the
  // elapsed time and the engine's log tail, the form locked, a poll every 5 s at first and every 30 s after
  // 15 minutes, never given up; the time is paused so that every step is exact.
  const gets=()=>q.evaluate(()=>window.calls.filter(c=>c[1]==='app-settings-get').length);
  await q.evaluate(()=>{const fx=window.fx;fx.hold=true;fx.apply={state:'running',kind:'settings',changes:['timezone'],install:true,
    requested_at:'2026-12-09T09:44:58+0800',started_at:'2026-12-09T09:45:00+0800',
    log_tail:['settings-apply.sh: running scripts/upgrade.sh','upgrade.sh: waiting for the tunnel to report ready (watchdog 900 s)']};});
  await q.clock.pauseAt(await q.evaluate(()=>Date.now()+1000));
  await q.locator('#cards .card').filter({has:q.getByRole('heading',{name:'n8n',exact:true})}).click();
  await q.getByRole('button',{name:'設定',exact:true}).click();
  const qForm=q.getByRole('region',{name:'n8n 設定'});
  await qForm.getByText(/正在套用「時區」…（已經過 \d+ 分 \d+ 秒）/).waitFor();
  await qForm.getByText(/這次套用會重新執行安裝程式，可能要數分鐘到十幾分鐘/).waitFor();
  await qForm.locator('pre.log-tail').getByText(/watchdog 900 s/).waitFor();
  assert.equal(await qForm.locator('#setting-timezone').isDisabled(),true);
  assert.equal(await qForm.getByRole('button',{name:'套用中…'}).isDisabled(),true);
  const g0=await gets();
  await q.clock.runFor(4900);
  assert.equal(await gets(),g0,'no poll before 5 s');
  await q.clock.runFor(200);
  assert.equal(await gets(),g0+1);
  await q.clock.runFor(15*60000);
  const g1=await gets();
  assert.equal(g1-g0,76,'every 5 s for a minute, every 10 s to 5 minutes, every 15 s to 15 minutes');
  await q.clock.runFor(20*60000);
  const g2=await gets();
  assert(g2-g1>=39&&g2-g1<=41,`one poll every 30 s after 15 minutes: ${g2-g1}`);
  assert.equal(await qForm.locator('#setting-timezone').isDisabled(),true,'still locked after 35 minutes');
  await qForm.locator('.progress').getByText(/已經過 5\d 分/).waitFor();
  await q.evaluate(()=>{window.fx.hold=false;window.fx.apply={...window.fx.apply,state:'succeeded',finished_at:'2026-12-09T10:40:00+0800'};});
  await q.clock.runFor(30000);
  await qForm.getByText('上次套用（2026/12/09 10:40）已完成：時區。').waitFor();
  assert.equal(await qForm.locator('#setting-timezone').isDisabled(),false);
  assert.deepEqual(qErrors,[]);
  console.log('PASS app pages: generic settings form, secrets, confirmations, refusals, background apply, actions, documents as text, version, usage sampling, start-up, whole-app restart, woowtechbot and Tailscale groups');
}finally{await browser.close();await new Promise(r=>server.close(r));}

// Public describe() output, not the private manifest pattern. The owner still validates every value.
async function checkBotTurns(context, url) {
  const page=await context.newPage();
  const errors=[];
  page.on('pageerror',e=>errors.push(e.message));
  page.on('dialog',dialog=>dialog.accept());
  await page.addInitScript(fakeCockpit);
  await page.goto(url);
  const field={key:'turns_max_running',label:'同時任務數',type:'text',env:'WTB_TURNS_MAX_RUNNING',
    group:'app',required:true,readonly:false,apply:'runtime',restart:['woowtechbot.service'],
    maxlength:4,placeholder:'3 或 auto',default:'3',description:'同時執行的對話回合上限'};
  const name={key:'server_name',label:'伺服器名稱',type:'text',group:'app',apply:'runtime'};
  const form=page.getByRole('region',{name:'woowtechbot 設定'});
  const input=form.locator('#setting-turns_max_running');
  const auto=form.getByRole('checkbox',{name:'同時任務數自動'});
  const save=form.getByRole('button',{name:'儲存並套用'});
  const open=async(value,override={},app='woowtechbot')=>{
    if(await form.count())await page.getByRole('button',{name:'返回應用軟體列表'}).click();
    await page.evaluate(data=>{window.fx.bot=data;},{ok:true,schema:2,app,installed:true,fields:[{...field,...override},name],
      values:{[override.key||field.key]:value,server_name:'demo'},apply:{state:'idle'},actions:[]});
    await page.locator('#cards .card').filter({has:page.getByRole('heading',{name:'woowtechbot',exact:true})}).click();
    await page.getByRole('button',{name:'設定',exact:true}).click();
    await form.locator('#setting-server_name').waitFor();
  };
  const sent=()=>page.evaluate(()=>window.inputs.filter(([verb])=>verb==='app-settings-apply').map(([,s])=>JSON.parse(s)));
  const submit=async set=>{
    const before=(await sent()).length;
    await save.click();
    await page.waitForFunction(n=>window.inputs.length>n && !document.querySelector('.package-form .primary:disabled'),before);
    const requests=await sent();
    assert.equal(requests.length,before+1);
    assert.deepEqual(requests.at(-1),{set,clear:[],confirm:[]});
  };

  await open('3');
  assert.equal(await input.getAttribute('type'),'number');
  assert.deepEqual(await input.evaluate(n=>[n.min,n.max,n.step,n.value]),['1','64','1','3']);
  for(const width of [320,390,1280]){
    await page.setViewportSize({width,height:900});
    assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'Bot form fits '+width);
  }
  await input.fill('17');
  await auto.press('Space');
  assert(await input.isDisabled());
  await auto.press('Space');
  assert.equal(await input.inputValue(),'17');
  await input.fill('3');
  await save.click();
  await form.getByText('設定沒有變更。').waitFor();
  for(const bad of ['0','65','3.5','01','1e1','']){
    await input.fill(bad);
    await save.click();
    assert.equal(await input.getAttribute('aria-invalid'),'true',bad);
    assert.equal(await input.evaluate(n=>n===document.activeElement),true);
  }
  assert.deepEqual(await sent(),[]);
  await input.fill('64');
  await submit({turns_max_running:'64'});
  await auto.check();
  await submit({turns_max_running:'auto'});
  await open('auto');
  assert(await auto.isChecked());
  assert(await input.isDisabled());
  await form.locator('#setting-server_name').fill('edited');
  await submit({server_name:'edited'});
  await auto.press('Space');
  assert(await input.isEnabled());
  await input.fill('23');
  await auto.press('Space');
  await save.click();
  await form.getByText('設定沒有變更。').waitFor();
  await auto.press('Space');
  assert.equal(await input.inputValue(),'23','a no-op repaint preserves the last manual draft');
  await input.fill('1');
  await submit({turns_max_running:'1'});
  await open('5',{readonly:true});
  assert(await input.isDisabled() && await auto.isDisabled());
  for(const [value,override,app] of [
    ['007'],['unknown'],['65'],['auto '],['3',{key:'other'}],['3',{env:'OTHER'}],['3',{apply:'install'}],
    ['3',{restart:['other.service']}],['3',{restart:['woowtechbot.service','other.service']}],
    ['3',{required:false}],['3',{maxlength:5}],['3',{placeholder:''}],['3',{default:'4'}],['3',{},'other']
  ]){
    await open(value,override,app);
    const original=form.locator('#setting-'+(override?.key||field.key));
    assert.equal(await original.getAttribute('type'),'text');
    assert.equal(await original.inputValue(),value);
    assert.equal(await auto.count(),0);
  }
  await open('3',{type:'url'});
  assert.equal(await input.getAttribute('type'),'url');
  assert.equal(await auto.count(),0);
  await open('007');
  await form.locator('#setting-server_name').fill('second');
  await submit({server_name:'second'});
  assert.deepEqual(errors,[]);
  await page.close();
}

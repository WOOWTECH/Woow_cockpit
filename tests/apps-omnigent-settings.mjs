// Omnigent's Settings tab (apps-catalog/omnigent-settings.js) against a fake Cockpit transport that answers
// like `woowtech-cockpit-services app-settings-*` and the package's scripts/settings.py.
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

function fakeCockpit(){
  const unit=(id,active='active')=>({id,name:id.replace('.service',''),description:id,active,sub:'running',kind:'quadlet',can_start:true,can_stop:true,protected:false});
  const units=[unit('omnigent-server.service'),unit('omnigent-runner.service'),unit('n8n.service')];
  window.calls=[];window.inputs=[];
  // What scripts/settings.py would report; the test changes it between steps.
  window.fx={settings:{admin_username:'admin',base_url:'',mcp_public_base_url:'',features:'usage_page,harness_install'},
    info:{operator_username:'operator',bind:'127.0.0.1',port:'8000',pi_state:'private'},package_version:'0.21.0-3',
    admin:{ok:true,username:'admin',exists:true,is_admin:true,password:'current'},apply:{state:'idle'},polls:0,next:null};
  const answer=(argv,input)=>{const [,cmd,scope,id]=argv;const fx=window.fx;
    if(cmd==='scopes')return {scopes:[{id:'user:alice',owner:'alice',uid:1042}]};
    if(cmd==='inventory')return {scope,owner:'alice',services:units,containers:[],warnings:[]};
    if(cmd==='app-links-get')return {internal:'',external:''};
    if(cmd==='logs')return {logs:''};
    if(cmd==='app-stats')return {unit:id,units:[{id,active:'active',memory:268435456,cpu_nsec:5e9}],cpus:4,sampled_ns:Date.now()*1e6};
    if(cmd==='app-boot-get')return {unit:id,kind:'quadlet',unit_file_state:'generated',wanted_by:['default.target'],boot_target:'default.target',linger:true,starts_at_boot:true,restart:'always',restart_sec:'10s',restarts:0};
    // Every other app's package is too old for the settings contract here (the helper's exit 3 message).
    if(cmd==='app-settings-get'&&id!=='omnigent-server.service')return {error:'這台的應用套件版本沒有設定功能；請先更新應用套件並執行一次安裝或升級。'};
    if(cmd==='app-settings-get'){if(fx.failGet){fx.failGet=false;throw Error('read failed');}if(['queued','running'].includes(fx.apply.state)&&++fx.polls>=2){fx.apply={...fx.apply,state:'succeeded',finished_at:'2026-12-08T09:01:30+0800',admin:fx.result};Object.assign(fx.settings,fx.pending||{});fx.admin={...fx.admin,password:'current'};}
      else if(fx.apply.state==='queued')fx.apply={...fx.apply,state:'running',started_at:'2026-12-08T09:01:00+0800',log_tail:['install.sh: rendering units','<img src=x onerror=alert(1)> rendering']};
      return {ok:true,schema:1,...(fx.bound?{bound_actions:1}:{}),package_version:fx.package_version,settings:{...fx.settings},info:fx.info,admin:fx.admin,apply:fx.apply};}
    if(cmd==='app-settings-show-password')return fx.admin.password==='current'?{ok:true,username:'admin',admin_password:'Shown-Secret-1'}:{ok:false,code:'password-not-current',field:'',message:'not current'};
    if(cmd==='app-settings-omnigent-action'){const request=JSON.parse(input);fx.polls=0;fx.apply={id:'new-run',state:'queued',changes:request.operation==='retry'?fx.apply.changes:[]};return {ok:true,started:true,id:'new-run',changes:fx.apply.changes};}
    if(cmd==='app-settings-apply'){const request=JSON.parse(input);if(fx.next){const r=fx.next;fx.next=null;if(r.transportError)throw Error('connection lost');return r;}
      const changes=Object.keys(request);fx.pending=Object.fromEntries(Object.entries(request).filter(([k])=>k!=='admin_password'));fx.polls=0;
      fx.apply={state:'queued',changes:changes.length?['admin_username','base_url','mcp_public_base_url','features','admin_password'].filter(k=>changes.includes(k)):(fx.apply.changes||[])};return {ok:true,started:true,id:'t',changes:fx.apply.changes};}
    throw Error('unexpected '+cmd);};
  window.cockpit={jump:p=>window.calls.push(['jump',p]),spawn(argv){window.calls.push(argv);let stream=()=>{},input;
    const promise=new Promise((resolve,reject)=>setTimeout(()=>{try{
      if(argv[1]==='app-settings-get' && window.fx.holdNextGet){window.fx.holdNextGet=false;const snapshot=answer(argv,input);window.releaseHeldGet=()=>{stream(JSON.stringify(snapshot));resolve('');};return;}
      stream(JSON.stringify(answer(argv,input)));resolve('');}catch(e){reject(e);}},5));
    promise.stream=fn=>{stream=fn;};promise.input=data=>{input=data;window.inputs.push([argv[1],data]);};promise.close=()=>{};return promise;}};
}

await new Promise(r=>server.listen(0,'127.0.0.1',r));
const browser=await chromium.launch({executablePath:process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE||undefined,args:['--disable-dev-shm-usage']});
try{
  const p=await (await browser.newContext({viewport:{width:1280,height:900},timezoneId:'Asia/Taipei'})).newPage();
  const errors=[];p.on('pageerror',e=>errors.push(e.message));
  await p.addInitScript(fakeCockpit);
  const dialogs=[];p.on('dialog',dialog=>{dialogs.push(dialog.message());dialog.accept();});
  await p.goto(`http://127.0.0.1:${server.address().port}/woowtechapps/index.html`);
  const shot=async name=>{if(shots)await p.screenshot({path:resolve(shots,name),fullPage:true,animations:'disabled'});};
  const fx=(f,arg)=>p.evaluate(f,arg);
  const settingsCalls=verb=>fx(v=>window.calls.filter(c=>c[1]===v).length,verb);

  // Another app goes through its own package (settings protocol 2, apps-settings-v2.mjs); here it is too old.
  await p.getByRole('button',{name:/n8n/}).click();await p.getByRole('button',{name:'設定',exact:true}).click();
  await p.getByRole('region',{name:'n8n 設定'}).getByText('這台的應用套件版本沒有設定功能；請先更新應用套件並執行一次安裝或升級。').waitFor();
  assert.equal(await p.getByRole('region',{name:'Omnigent 設定'}).count(),0);
  await p.getByRole('button',{name:'返回應用軟體'}).click();

  await p.getByRole('button',{name:/Omnigent/}).click();await p.getByRole('button',{name:'設定',exact:true}).click();
  const section=p.getByRole('region',{name:'Omnigent 設定'});
  await section.getByText('「admin」目前使用這裡保存的密碼。').waitFor();
  // The Podman package shares five fields with the HA add-on. env_vars is HA-only.
  assert.deepEqual(await section.locator('label .field-key').allTextContents(),
    ['admin_username','admin_password','base_url','mcp_public_base_url','features']);
  assert.match(await section.locator('p.muted').first().innerText(),/Home Assistant 外掛另有環境變數（env_vars）/);
  assert.equal(await p.locator('#omnigent-admin-username').inputValue(),'admin');
  assert.equal(await p.locator('#omnigent-features').inputValue(),'usage_page,harness_install');
  assert.equal(await p.locator('#omnigent-admin-password').inputValue(),'');
  assert.equal(await p.locator('#omnigent-admin-password').getAttribute('type'),'password');
  assert.deepEqual(await fx(()=>window.calls.find(c=>c[1]==='app-settings-get'&&c[3]==='omnigent-server.service')),['/usr/local/libexec/woowtech-cockpit-services','app-settings-get','user:alice','omnigent-server.service']);
  await shot('omnigent-settings-current-1280.png');

  // The stored password is shown only on request and hidden again.
  await section.getByRole('button',{name:'顯示目前密碼'}).click();
  await section.locator('.revealed code').getByText('Shown-Secret-1',{exact:true}).waitFor();
  await section.getByRole('button',{name:'隱藏'}).click();
  assert.equal(await section.getByText('Shown-Secret-1').count(),0);

  // A short password is refused before anything is sent.
  await p.locator('#omnigent-admin-password').fill('short');
  await section.getByRole('button',{name:'儲存並套用'}).click();
  await section.getByText('密碼至少需要 8 個字元。').waitFor();
  assert.equal(await p.locator('#omnigent-admin-password').getAttribute('aria-invalid'),'true');
  assert.equal(await settingsCalls('app-settings-apply'),0);

  // Nothing changed: nothing is sent.
  await p.locator('#omnigent-admin-password').fill('');
  await section.getByRole('button',{name:'儲存並套用'}).click();
  await section.getByText('設定沒有變更。').waitFor();
  assert.equal(await settingsCalls('app-settings-apply'),0);

  // A refusal of the package is explained next to its field.
  await fx(()=>{window.fx.next={ok:false,code:'mcp-path',field:'mcp_public_base_url',message:'give the deployment base without /mcp'};});
  await p.locator('#omnigent-mcp-public-base-url').fill('https://agents.example.com/omnigent/mcp');
  await section.getByRole('button',{name:'儲存並套用'}).click();
  await section.getByText('請填部署的基底網址，不要在最後加上 /mcp。').waitFor();
  assert.equal(await p.locator('#omnigent-mcp-public-base-url').getAttribute('aria-invalid'),'true');
  await p.locator('#omnigent-mcp-public-base-url').fill('');
  // More than 32 feature names (settings.py features-too-many) is explained in Chinese, not the package's English.
  await fx(()=>{window.fx.next={ok:false,code:'features-too-many',field:'features',message:'at most 32 feature names'};});
  await p.locator('#omnigent-features').fill(Array.from({length:33},(_,i)=>`f${i}`).join(','));
  await section.getByRole('button',{name:'儲存並套用'}).click();
  await section.getByText('功能旗標最多 32 個（用 -名稱 關閉的也算，重複的只算一次）。').waitFor();
  assert.equal(await p.locator('#omnigent-features').getAttribute('aria-invalid'),'true');
  assert.equal(await section.getByText('at most 32 feature names').count(),0);
  // Features are sent in the form the package stores (check_features, as the PaaS feature_list and the HA add-on):
  // ASCII or full-width commas separate, names are trimmed, upper case ASCII is lowered, repeats count once.
  const appliesBefore=await settingsCalls('app-settings-apply');
  await p.locator('#omnigent-features').fill(' Usage_Page，harness_install，，USAGE_PAGE, ');
  await section.getByRole('button',{name:'儲存並套用'}).click();
  await section.getByText('設定沒有變更。').waitFor();
  assert.equal(await settingsCalls('app-settings-apply'),appliesBefore,'the stored names in another spelling are no change');
  const thirtyTwo=Array.from({length:32},(_,i)=>`f${i}`);
  for(const [typed,sent] of [['Usage_Page，-Automations, usage_page,','usage_page,-automations'],
    ['usage_page，canvas','usage_page,canvas'],['，,，',''],
    [thirtyTwo.join('，')+',F0，f31',thirtyTwo.join(',')],['Kelvin','Kelvin'],
    ['a,'.repeat(513),'a,'.repeat(513)]]){
    await fx(()=>{window.fx.next={ok:false,code:'features-invalid',field:'features',message:'refused'};});
    await p.locator('#omnigent-features').fill(typed);
    const sentBefore=await fx(()=>window.inputs.length);
    await section.getByRole('button',{name:'儲存並套用'}).click();
    await p.waitForFunction(n=>window.inputs.length>n,sentBefore);
    await section.getByText(/功能旗標以逗號分隔/).waitFor();
    const [sentVerb,sentInput]=await fx(()=>window.inputs.at(-1));
    assert.equal(sentVerb,'app-settings-apply');
    assert.deepEqual(JSON.parse(sentInput),{features:sent},typed);
  }
  await p.locator('#omnigent-features').fill('usage_page,harness_install');

  // Password and URL: sent on stdin only, applied in the background, then reported.
  await p.locator('#omnigent-admin-password').fill('Typed-Password-9');
  await p.locator('#omnigent-base-url').fill(' https://omni.example.com ');
  await section.getByRole('button',{name:'儲存並套用'}).click();
  await section.getByText(/正在套用/).waitFor();
  const confirmText=dialogs.at(-1);
  assert.match(confirmText,/對外網址：（空白） → https:\/\/omni\.example\.com/);
  assert.match(confirmText,/管理員密碼：設定新密碼/);
  assert.match(confirmText,/重新啟動 Omnigent 伺服器/);
  assert.doesNotMatch(confirmText,/Typed-Password-9/);
  assert.match(confirmText,/\n\n對象：「Omnigent」（帳號 [a-z]+）$/,'the dialog ends with the app and its account');
  const [verb,stdin]=await fx(()=>window.inputs.at(-1));
  assert.equal(verb,'app-settings-apply');
  assert.deepEqual(JSON.parse(stdin),{base_url:'https://omni.example.com',admin_password:'Typed-Password-9'});
  assert(await fx(()=>window.calls.every(c=>!c.join(' ').includes('Typed-Password-9'))),'the password must never be in argv');
  assert.equal(await p.locator('#omnigent-base-url').isDisabled(),true);
  await fx(()=>{window.fx.result={ok:true,username:'admin',action:'set',password:'current'};});
  await section.getByText(/rendering/).first().waitFor();
  assert.equal(await p.locator('img').count(),0);
  await shot('omnigent-settings-applying-1280.png');
  await section.getByText('上次套用（2026/12/08 09:01）已完成：對外網址、管理員密碼。').waitFor({timeout:20000});
  await section.getByText(/已設定「admin」的密碼；這個帳號原本的登入都已失效/).waitFor();
  assert.equal(await p.locator('#omnigent-base-url').inputValue(),'https://omni.example.com');
  assert.equal(await p.locator('#omnigent-admin-password').inputValue(),'');
  assert.equal(await p.locator('#omnigent-base-url').isDisabled(),false);
  await shot('omnigent-settings-applied-1280.png');

  // Changed inside Omnigent: the page says so and cannot show it.
  await fx(()=>{window.fx.admin={...window.fx.admin,password:'omnigent'};window.fx.apply={state:'idle'};});
  await section.getByRole('button',{name:'重新讀取設定'}).click();
  await section.getByText(/密碼已在 Omnigent 內變更，這裡沒有保存它/).waitFor();
  assert.equal(await section.getByRole('button',{name:'顯示目前密碼'}).count(),0);
  await shot('omnigent-settings-changed-in-omnigent-1280.png');

  // A failed apply can be run again: {} on stdin.
  await fx(()=>{window.fx.apply={state:'failed',code:'install-failed',finished_at:'2026-12-08T09:10:00+0800',changes:['features'],log_tail:['install.sh: ERROR: <b>port 8000</b> is already in use']};});
  await section.getByRole('button',{name:'重新讀取設定'}).click();
  await section.getByText('上次套用（2026/12/08 09:10）失敗：安裝程式停止了。').waitFor();
  await section.getByText('查看安裝紀錄').click();
  await section.locator('pre').getByText('install.sh: ERROR: <b>port 8000</b> is already in use',{exact:true}).waitFor();
  assert.equal(await section.locator('pre b').count(),0);
  await shot('omnigent-settings-failed-1280.png');
  await fx(()=>{window.fx.result={ok:true,username:'admin',action:'none',password:'current'};});
  const oldReplay=section.getByRole('button',{name:'重新套用'});
  assert.equal(await oldReplay.isDisabled(),true);
  await section.getByText('這個套件無法安全指定要重試的作業',{exact:false}).waitFor();
  const beforeReplay=await fx(()=>window.calls.filter(c=>c[1]==='app-settings-apply').length);
  await oldReplay.evaluate(b=>b.click());
  assert.equal(await fx(()=>window.calls.filter(c=>c[1]==='app-settings-apply').length),beforeReplay);

  // A replaced secret that is not applied yet, and a missing account: apply the saved settings.
  for(const [state,label,text] of [['pending','把保存的密碼套用到帳號','這裡保存的密碼還沒套用到「admin」。'],['missing','建立這個管理員帳號','帳號「admin」還不存在。']]){
    await fx(s=>{window.fx.admin={...window.fx.admin,password:s};window.fx.apply={state:'idle'};},state);
    await section.getByRole('button',{name:'重新讀取設定'}).click();
    await section.getByText(text).waitFor();
    const before=await settingsCalls('app-settings-apply');
    const accountAction=section.getByRole('button',{name:label});
    assert.equal(await accountAction.isDisabled(),true);
    await section.getByText('這個套件無法安全指定要執行的作業',{exact:false}).waitFor();
    await accountAction.evaluate(b=>b.click());
    assert.equal(await settingsCalls('app-settings-apply'),before);
  }

  // A new package advertises the explicit protocol; failed settings retry carries the displayed id.
  await fx(()=>{window.fx.bound=true;window.fx.apply={id:'20261209-120000-44',state:'failed',changes:['features']};});
  await section.getByRole('button',{name:'重新讀取設定'}).click();
  const boundReplay=section.getByRole('button',{name:'重新套用'});
  await boundReplay.waitFor(); assert.equal(await boundReplay.isEnabled(),true);
  await boundReplay.click();
  assert.deepEqual(JSON.parse((await fx(()=>window.inputs.at(-1)))[1]),{operation:'retry',id:'20261209-120000-44'});
  await section.getByText(/已完成/).waitFor({timeout:20000});
  for(const [state,label] of [['pending','把保存的密碼套用到帳號'],['missing','建立這個管理員帳號']]){
    await fx(s=>{window.fx.admin={...window.fx.admin,password:s};window.fx.apply={state:'idle'};},state);
    await section.getByRole('button',{name:'重新讀取設定'}).click();
    const action=section.getByRole('button',{name:label}); await action.waitFor();
    assert.equal(await action.isEnabled(),true); await action.click();
    assert.match(dialogs.at(-1),/完整安裝程式.*拉取映像.*更動服務 unit.*重新啟動服務.*帳號及服務初始化/);
    assert.deepEqual(JSON.parse((await fx(()=>window.inputs.at(-1)))[1]),{operation:'sync-admin',id:null,state:'idle',admin:state,username:'admin'});
    await section.getByText(/已完成/).waitFor({timeout:20000});
  }

  // Not running: the password state is unknown, the settings stay editable.
  await fx(()=>{window.fx.admin={ok:false,code:'not-running',error:'omnigent-server is not running'};window.fx.apply={state:'idle'};});
  await section.getByRole('button',{name:'重新讀取設定'}).click();
  await section.getByText('Omnigent 沒有在執行，暫時無法確認密碼狀態。').waitFor();
  assert.equal(await p.locator('#omnigent-admin-username').isDisabled(),false);

  // A failed refresh locks writes while preserving a draft until a successful read.
  const originalBase = await p.locator('#omnigent-base-url').inputValue();
  await p.locator('#omnigent-base-url').fill('https://draft.example.com');
  await fx(()=>{window.fx.failGet=true;});
  await section.getByRole('button',{name:'重新讀取設定'}).click();
  await section.getByText('無法重新讀取設定',{exact:false}).waitFor();
  assert.equal(await section.getByRole('button',{name:'儲存並套用'}).isDisabled(),true);
  assert.equal(await p.locator('#omnigent-base-url').inputValue(),'https://draft.example.com');
  await section.getByRole('button',{name:'重新讀取設定'}).click();
  await p.locator('#omnigent-base-url').fill(originalBase);

  // A lost apply response followed by a failed read must retain the unknown-result warning.
  await fx(()=>{window.fx.next={transportError:true};window.fx.failGet=true;});
  await p.locator('#omnigent-base-url').fill('https://new.example.com');
  await section.getByRole('button',{name:'儲存並套用'}).click();
  await section.getByText('結果未確認：頁面沒有收到可靠的回覆',{exact:false}).waitFor();
  await section.getByText('無法重新讀取設定',{exact:false}).waitFor();
  await fx(()=>{window.fx.failGet=true;});
  await section.getByRole('button',{name:'重新讀取設定'}).click();
  await p.waitForFunction(()=>window.fx.failGet===false);
  await section.getByText('結果未確認：頁面沒有收到可靠的回覆',{exact:false}).waitFor();
  await section.getByText('無法重新讀取設定',{exact:false}).waitFor();
  await section.getByRole('button',{name:'重新讀取設定'}).click();
  await section.getByRole('button',{name:'已檢查目前狀態'}).click();
  // A held manual read prevents writes; an unknown result is then checked with a new read.
  await p.locator('#omnigent-base-url').fill('https://requested.example.com');
  await fx(()=>{window.fx.holdNextGet=true;window.releaseHeldGet=null;window.fx.next={transportError:true};});
  await section.getByRole('button',{name:'重新讀取設定'}).click();
  await p.waitForFunction(()=>typeof window.releaseHeldGet==='function');
  assert.equal(await section.getByRole('button',{name:'儲存並套用'}).isDisabled(),true,'manual reload locks writes');
  await fx(()=>{window.fx.settings.base_url='https://new-read.example.com';window.fx.info={...window.fx.info,operator_username:'new-operator'};window.releaseHeldGet();});
  await section.getByRole('button',{name:'儲存並套用'}).click();
  await section.getByRole('button',{name:'已檢查目前狀態'}).click();
  await section.getByText('new-operator',{exact:true}).waitFor({state:'attached'});
  // A delayed background poll cannot replace a newer manual read either.
  await fx(()=>{window.fx.apply={state:'queued',changes:['features']};window.fx.polls=0;window.releaseHeldGet=null;});
  await section.getByRole('button',{name:'重新讀取設定'}).click();
  await p.waitForFunction(()=>window.fx.apply.state==='running');
  await fx(()=>{window.fx.holdNextGet=true;});
  await p.waitForFunction(()=>typeof window.releaseHeldGet==='function',null,{timeout:20000});
  await fx(()=>{window.fx.apply={state:'idle'};window.fx.info={...window.fx.info,operator_username:'latest-operator'};});
  await section.getByRole('button',{name:'重新讀取設定'}).click();
  await section.getByText('latest-operator',{exact:true}).waitFor({state:'attached'});
  await fx(()=>window.releaseHeldGet());
  await p.waitForTimeout(100);
  assert.equal(await section.getByText('latest-operator',{exact:true}).count(),1,'late poll cannot replace the latest read');

  // While a manual read is held, a scheduled poll must not supersede it or strand loading.
  await fx(()=>{window.fx.apply={state:'queued',changes:['features']};window.fx.polls=0;window.releaseHeldGet=null;});
  await section.getByRole('button',{name:'重新讀取設定'}).click();
  await p.waitForFunction(()=>window.fx.apply.state==='running');
  await fx(()=>{window.fx.holdNextGet=true;});
  await section.getByRole('button',{name:'重新讀取設定'}).click();
  await p.waitForFunction(()=>typeof window.releaseHeldGet==='function');
  const heldReads=await settingsCalls('app-settings-get');
  await p.waitForTimeout(3500);
  assert.equal(await settingsCalls('app-settings-get'),heldReads,'poll waits while manual read is in flight');
  await fx(()=>window.releaseHeldGet());
  await p.waitForFunction(()=>[...document.querySelectorAll('button')].some(b=>b.textContent==='重新讀取設定' && !b.disabled));
  assert.equal(await section.getByRole('button',{name:'重新讀取設定'}).isEnabled(),true,'manual loading clears');

  // A long-running unknown operation keeps its unknown warning when the polling deadline is reached.
  await fx(()=>{window.fx.next={transportError:true};window.fx.apply={state:'running',changes:['features']};window.fx.polls=0;});
  await p.locator('#omnigent-base-url').fill('https://timeout.example.com');
  await section.getByRole('button',{name:'儲存並套用'}).click();
  await section.getByText('結果未確認：頁面沒有收到可靠的回覆',{exact:false}).waitFor();
  await fx(()=>{window.savedDateNow=Date.now;Date.now=()=>window.savedDateNow()+31*60*1000;});
  await section.getByText('套用超過 30 分鐘仍未結束',{exact:false}).waitFor({timeout:10000});
  await section.getByText('結果未確認：頁面沒有收到可靠的回覆',{exact:false}).waitFor();
  assert.equal(await section.getByRole('button',{name:'套用中…'}).isDisabled(),true);
  assert.equal(await section.getByRole('button',{name:'已檢查目前狀態'}).isDisabled(),true);
  await fx(()=>{Date.now=window.savedDateNow;window.fx.apply={state:'idle'};});
  await section.getByRole('button',{name:'重新讀取設定'}).click();
  await section.getByRole('button',{name:'已檢查目前狀態'}).click();

  // The helper fails (here: a package without settings.py): with settings read before they stay and the
  // failure is said; on a fresh page the message replaces the form, with a way to ask again.
  const OLD='這台的應用套件版本沒有設定功能；請先更新應用套件並執行一次安裝或升級。';
  const failGet=()=>p.evaluate(message=>{const spawn=window.cockpit.spawn;window.cockpit.spawn=argv=>{if(argv[1]!=='app-settings-get')return spawn(argv);window.calls.push(argv);let stream=()=>{};const pr=new Promise((_,reject)=>setTimeout(()=>{stream(JSON.stringify({error:message}));reject(Error('exit 1'));},5));pr.stream=fn=>{stream=fn;};pr.input=()=>{};pr.close=()=>{};return pr;};},OLD);
  await failGet();
  await section.getByRole('button',{name:'重新讀取設定'}).click();
  await section.getByText('無法重新讀取設定：'+OLD).waitFor();
  assert.equal(await p.locator('#omnigent-admin-username').inputValue(),'admin');
  await p.reload();await p.getByRole('button',{name:/Omnigent/}).waitFor();await failGet();
  await p.getByRole('button',{name:/Omnigent/}).click();await p.getByRole('button',{name:'設定',exact:true}).click();
  await section.getByText(OLD).waitFor();
  assert.equal(await p.locator('#omnigent-admin-username').count(),0);
  await section.getByRole('button',{name:'重新讀取',exact:true}).waitFor();
  await shot('omnigent-settings-old-package-1280.png');
  await p.reload();await p.getByRole('button',{name:/Omnigent/}).click();await p.getByRole('button',{name:'設定',exact:true}).click();
  await section.getByText('「admin」目前使用這裡保存的密碼。').waitFor();

  for(const w of [320,390,768,1440]){await p.setViewportSize({width:w,height:900});assert(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),`no horizontal scroll at ${w}px`);if(w===390)await shot('omnigent-settings-390.png');}
  await p.evaluate(()=>window.dispatchEvent(new CustomEvent('cockpit-style',{detail:{style:'dark'}})));
  await p.waitForFunction(()=>document.documentElement.classList.contains('pf-v6-theme-dark'));
  await p.setViewportSize({width:1280,height:900});await shot('omnigent-settings-dark-1280.png');
  assert.deepEqual(errors,[]);
  console.log('PASS Omnigent settings tab: read, reveal, refusals, stdin-only apply with progress, later-change-wins states, run again, other apps unchanged, responsive');
}finally{await browser.close();await new Promise(r=>server.close(r));}

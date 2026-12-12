import assert from 'node:assert/strict';
import { chromium } from 'playwright-core';

const browser = await chromium.launch({executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE});
try {
  const page = await (await browser.newContext()).newPage();
  await page.addInitScript(() => {
    window.cockpit = {jump() {}, spawn(argv) {
      let input, stream = () => {};
      const result = new Promise((resolve, reject) => setTimeout(async () => {
        const command = argv[1];
        let data;
        if (command === 'scopes') data = {scopes: [{id: 'user:alice', owner: 'alice', uid: 1042}]};
        else if (command === 'inventory') data = {scope: 'user:alice', owner: 'alice', services: [{id:'omnigent-server.service',name:'omnigent-server',description:'Omnigent',active:'active',sub:'running',kind:'quadlet',can_start:true,can_stop:true,protected:false}], containers: [], warnings: []};
        else if (command === 'app-links-get') data = {internal:'', external:''};
        else if (command === 'app-settings-get') data = {ok:true,schema:1,settings:{admin_username:'admin',base_url:'',mcp_public_base_url:'',features:'usage_page,harness_install'},info:{},admin:{ok:true,username:'admin',password:'pending'},apply:{state:'failed',id:'old-id',changes:['features']}};
        else if (command === 'app-settings-apply') data = await (await fetch('/legacy-apply',{method:'POST',body:input})).json();
        else if (command === 'app-stats') data = {unit:argv[3],units:[],cpus:4,sampled_ns:Date.now()*1e6};
        else if (command === 'app-boot-get') data = {unit:argv[3],kind:'quadlet',unit_file_state:'generated'};
        else { reject(Error('unexpected '+command)); return; }
        stream(JSON.stringify(data)); resolve('');
      },5));
      result.stream = fn => {stream=fn}; result.input = value => {input=value}; result.close = () => {}; return result;
    }};
  });
  page.on('dialog', dialog => dialog.accept());
  await page.goto(process.env.LEGACY_TEST_URL);
  await page.getByRole('button',{name:/Omnigent/}).click();
  await page.getByRole('button',{name:'設定',exact:true}).click();
  const section=page.getByRole('region',{name:'Omnigent 設定'});
  await section.getByRole('button',{name:'重新套用'}).click();
  await section.getByText('此操作需要新版 Cockpit：請更新 Cockpit 和 Omnigent 套件，重新讀取設定後選擇重試或管理員動作。').waitFor();
  assert.equal(await section.getByText('設定沒有變更。',{exact:true}).count(),0);
  console.log('PASS legacy browser UI -> legacy helper -> new package refusal');
} finally { await browser.close(); }

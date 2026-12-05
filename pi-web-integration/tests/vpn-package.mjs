import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

const code = fs.readFileSync('pi-web-integration/vpn-package/app.js', 'utf8');
const tick = () => new Promise(resolve => setImmediate(resolve));
function fixture(fetch, cockpitOrigin='https://cockpit.example.test') {
  const elements = Object.fromEntries(['gate','pi','status','retry','reconnect','tailnet-label','vpn-link'].map(id => [id, {hidden:id==='pi'||id==='reconnect', handlers:{}, addEventListener(type, handler) { this.handlers[type] = handler; }}]));
  const listeners = {};
  const calls = [];
  const window = {WOOW_PI_VPN_CONFIG:{vpn_origin:'https://host.tail123.ts.net', cockpit_origin:'https://cockpit.example.test', tailnet_label:'Team A'}, location:{origin:cockpitOrigin}, addEventListener:(type, handler) => {listeners[type]=handler;}};
  vm.runInNewContext(code, {window, document:{getElementById:id=>elements[id]}, AbortController, setTimeout, clearTimeout, fetch:(...args)=>{calls.push(args);return fetch(...args);}});
  return {elements, calls, listeners};
}

test('VPN iframe uses private HTTPS and reachability sends no credentials', async () => {
  const {elements:e,calls} = fixture(async()=>({type:'opaque'}));
  await tick();
  assert.equal(e.pi.src,'https://host.tail123.ts.net/');
  assert.equal(e.pi.hidden,false);
  assert.equal(e.gate.hidden,true);
  assert.equal(e['vpn-link'].href,'https://host.tail123.ts.net/');
  assert.equal(e['tailnet-label'].textContent,'Team A');
  assert.equal(calls[0][1].credentials,'omit');
  assert.equal(calls[0][1].mode,'no-cors');
  assert.equal(calls[0][1].cache,'no-store');
});

test('failed VPN connection shows retry and successful retry restores iframe', async () => {
  let reachable=false;
  const {elements:e} = fixture(async()=>{if(!reachable)throw Error('VPN unavailable');return {type:'opaque'};});
  await tick();
  assert.equal(e.pi.hidden,true);
  assert.equal(e.gate.hidden,false);
  assert.equal(e.retry.disabled,false);
  assert.match(e.status.textContent,/Tailscale/);
  reachable=true;
  await e.retry.handlers.click();
  assert.equal(e.pi.hidden,false);
  assert.equal(e.gate.hidden,true);
  e.reconnect.handlers.click();
  assert.equal(e.gate.hidden,false);
  assert.equal(e.pi.hidden,true);
});

test('unconfigured Cockpit origin does not fetch private service', async () => {
  const {elements:e,calls} = fixture(async()=>({}), 'https://wrong.example.test');
  await tick();
  assert.equal(calls.length,0);
  assert.equal(e.retry.disabled,true);
  assert.equal(e.pi.hidden,true);
  assert.match(e.status.textContent,/指定的 Cockpit HTTPS/);
});

test('pagehide aborts in-flight reachability without mounting a stale iframe', async () => {
  const {elements:e,listeners} = fixture((_url,options)=>new Promise((_resolve,reject)=>options.signal.addEventListener('abort',()=>reject(Error('aborted')))));
  listeners.pagehide();
  await tick();
  assert.equal(e.pi.src,undefined);
  assert.equal(e.pi.hidden,true);
});

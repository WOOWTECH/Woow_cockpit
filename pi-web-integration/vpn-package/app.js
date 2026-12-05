(() => {
  'use strict';
  const config = window.WOOW_PI_VPN_CONFIG;
  const origin = config.vpn_origin;
  const gate = document.getElementById('gate');
  const frame = document.getElementById('pi');
  const status = document.getElementById('status');
  const retry = document.getElementById('retry');
  const reconnect = document.getElementById('reconnect');
  document.getElementById('tailnet-label').textContent = config.tailnet_label;
  document.getElementById('vpn-link').href = `${origin}/`;
  if (window.location.origin !== config.cockpit_origin) {
    status.textContent = '請從部署指定的 Cockpit HTTPS 網址開啟 Pi Agent。';
    retry.disabled = true;
    return;
  }
  let pending = null;
  async function connect() {
    pending?.abort();
    const controller = new AbortController();
    pending = controller;
    const timer = setTimeout(() => controller.abort(), 15000);
    status.textContent = '正在連接 VPN 中的 Pi Agent…';
    retry.disabled = true;
    try {
      // An opaque GET checks client-to-VPN reachability without exposing Pi
      // response data or passing the public Cockpit session to the private app.
      await fetch(`${origin}/?cockpit-vpn-check=1`, {
        mode: 'no-cors', credentials: 'omit', cache: 'no-store',
        signal: controller.signal,
      });
      if (pending !== controller) return;
      frame.src = `${origin}/`;
      frame.hidden = false;
      gate.hidden = true;
      reconnect.hidden = false;
    } catch {
      if (pending !== controller) return;
      status.textContent = '尚未連到 Pi Agent。請確認 Tailscale 已連線，並允許瀏覽器的本機網路存取，再按「重新連線」。';
      gate.hidden = false;
      frame.hidden = true;
      reconnect.hidden = true;
    } finally {
      clearTimeout(timer);
      if (pending === controller) retry.disabled = false;
    }
  }
  retry.addEventListener('click', connect);
  reconnect.addEventListener('click', () => {
    gate.hidden = false;
    frame.hidden = true;
    reconnect.hidden = true;
    status.textContent = 'Pi Agent 透過 Tailscale VPN 連線。確認 VPN 正常後，可重新連線。';
  });
  window.addEventListener('pagehide', () => { const previous = pending; pending = null; previous?.abort(); });
  connect();
})();

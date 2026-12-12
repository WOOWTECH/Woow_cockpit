/* Explicit app ownership: never infer an entire stack from a name prefix. */
window.woowStacks = (() => {
  const stacks = {
    'Pi Agent':['pi-web.service'],
    'Home Assistant':['homeassistant.service','homeassistant-matter.service','homeassistant-mcp.service'],
    'EMQX':['emqx.service','emqx-entrance.service','emqx-ngrok.service','emqx-mcp-admin.service'],
    'n8n':['n8n.service','n8n-postgres.service','n8n-valkey.service','n8n-runners.service','n8n-webhook.service','n8n-worker.service','n8n-worker-runners.service','n8n-mcp-admin.service'],
    'Nextcloud':['nextcloud-app.service','nextcloud-db.service','nextcloud-redis.service','nextcloud-office.service','nextcloud-gateway.service','nextcloud-mcp-admin.service'],
    'Odoo':['odoo.service','odoo-db.service','odoo-gateway.service','odoo-mcp-admin.service'],
    'LiteLLM':['litellm.service','litellm-postgres.service','litellm-mcp-admin.service'],
    'Hermes':['hermes-agent.service','hermes-postgres.service','hermes-redis.service','hermes-mcp-admin.service','hermes-provision.service'],
    'Omnigent':['omnigent-server.service','omnigent-postgres.service','omnigent-runner.service'],
    'OpenDesign':['open-design.service','open-design-mcp.service','open-design-nginx.service','open-design-terminal.service','opendesign-mcp-admin.service'],
    'code-server':['code-server.service','woow-tailscale-code-server.service'],
    'Headscale':['headscale.service','headplane.service','headscale-entrance.service','headscale-ngrok.service','headscale-mcp-admin.service'],
    'Cloudflare Tunnel':['woow-cf-tunnel.service','woow-cf-tunnel-auth.service'],
    'Immich':['immich-server.service','immich-machine-learning.service','immich-postgres.service','immich-redis.service'],
    'woowtechbot':['woowtechbot.service','woowtechbot-tunnel.service','woowtechbot-apps-tunnel.service'],
    'Tailscale':['woow-tailscale.service']
  };
  function members(app, inventory) {
    const allowed = stacks[app.name];
    if (!allowed) return app.other && !app.unmanaged ? [app.main] : [];
    return inventory.filter(u => allowed.includes(u.id));
  }
  function plan(units, direction, inactiveExternal = []) {
    const byId = new Map(units.map(u => [u.id,u]));
    for (const u of units) {
      if (!u.metrics || ['After','Requires','RequiredBy','BoundBy','ConsistsOf'].some(k=>typeof u.metrics[k] !== 'string')) throw Error('無法確認服務依賴，操作已取消。');
      if (direction==='stop') {
        for (const name of `${u.metrics.RequiredBy} ${u.metrics.BoundBy} ${u.metrics.ConsistsOf}`.split(/\s+/)) {
          if (name.endsWith('.service') && !byId.has(name) && !inactiveExternal.includes(name)) throw Error(`服務 ${u.id} 影響組外服務 ${name}，請透過服務管理檢查。`);
        }
      }
    }
    const ordered=[], visiting=new Set(), visited=new Set();
    function visit(u){if(visited.has(u.id))return;if(visiting.has(u.id))throw Error('服務依賴順序有循環，請透過服務管理處理。');visiting.add(u.id);for(const dep of `${u.metrics.Requires} ${u.metrics.After}`.split(/\s+/)){if(byId.has(dep))visit(byId.get(dep));}visiting.delete(u.id);visited.add(u.id);ordered.push(u);}
    units.forEach(visit);
    return direction==='stop'?ordered.reverse():ordered;
  }
  // The Linux account an app belongs to. Two accounts can run the same app (alice's n8n and bob's n8n): every place
  // that names an app (its card, its page, each confirmation and each result) names its account too.
  function account(app) {
    const scope = String(app?.scope || '');
    return scope.startsWith('user:') ? String(app.owner || scope.slice(5)) : '';
  }
  function owner(app) { const name = account(app); return name ? `帳號 ${name}` : '本機系統'; }
  function who(app) { return `「${app?.name ?? ''}」（${owner(app)}）`; }
  // Text that comes from a package or a unit (labels, values, confirmation texts, unit descriptions), for a dialog or
  // any one-line place: line breaks and other control characters become spaces and format characters (bidi
  // overrides, zero-width) are dropped, so it cannot start a line or a section of its own or reorder what follows;
  // long text is cut. The app and its account (who()) are always written by the page itself, around such text.
  function oneLine(value, max = 200) {
    const text = String(value ?? '').replace(/[\p{Cc}\p{Zl}\p{Zp}]/gu, ' ').replace(/[\p{Cf}\p{Cs}]/gu, '')
      .replace(/\s+/g, ' ').trim();
    const chars = Array.from(text);
    return chars.length > max ? chars.slice(0, max - 1).join('') + '…' : text;
  }
  return { members, plan, account, owner, who, oneLine };
})();

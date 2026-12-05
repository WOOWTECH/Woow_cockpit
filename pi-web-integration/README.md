# Cockpit 裡的 Pi Agent：部署時必須二選一

後續使用本倉庫部署 Pi 整合，**每次都必須明確選 `cloudflare` 或 `vpn`，沒有預設值**。安裝器拒絕省略、重複或混用模式；舊版的 LAN／VPN IP 位置參數不再接受。一般的 `scripts/manage.py install` 仍只管理品牌／服務／備份頁，不會暗中替你選擇 Pi 的連線方式。

| 模式 | 外層 Cockpit | Pi 的網址／路徑 | 誰負責限制使用 |
| --- | --- | --- | --- |
| `cloudflare` | 公開 HTTPS | 同網域 `/pi-web/` | 閘道驗證 Cockpit，再由 Pi 自己的登入驗證 |
| `vpn` | 可用公開 HTTPS | 另一個私有 HTTPS，例如 Tailscale `*.ts.net` | Tailnet／ACL 控制可達性；Pi 應用登入依部署另設 |

兩種方式都在 Cockpit 的 `woowpiweb` 套件內開啟現有 Pi；不複製 Pi、不同步不同主機的對話、不建立 AI 模型帳號，也不提供每位 Cockpit 使用者獨立的 Pi 資料空間。一次部署只選一個前端模式；不再由瀏覽器自動在公開與 VPN 入口間切換。

## 共同前置條件

- 已有 Ubuntu、Cockpit 362+，以及在主機 `127.0.0.1:30141` 提供服務的 Pi。Pi 可以是原生服務或 Podman 容器；本安裝器不安裝／重啟 Pi。
- Cockpit 的 loopback HTTP backend 為 `127.0.0.1:9090`，Origins、ProtocolHeader、可信 HTTPS 與帳號已按環境設定。
- Pi 安裝器使用 Python 3 標準庫；公開驗證閘道另需 `/usr/bin/node` 20+。
- PWA 與私有代理使用既有 rootless Podman 服務擁有者。以下 `/home/operator`、網域與容器名稱都是範例，需改成部署設備的實際值。
- 安裝器保留已安裝的 WOOW／Apporo 品牌，不允許透過這次整合偷換品牌。
- PWA 部署也必須指定同一個模式。Pi `--apply` 會核對 PWA 成功重啟後的安裝紀錄與設定檔 SHA-256；僅 render 的離線檔案不算已部署。

只看配置、不寫檔：

```bash
bash pi-web-integration/install.sh --mode cloudflare \
  --cockpit-origin https://console.example.com --plan

bash pi-web-integration/install.sh --mode vpn \
  --cockpit-origin https://console.example.com \
  --vpn-origin https://device.tail123.ts.net \
  --tailnet-label '公司的 Tailscale 網路' --plan
```

省略 `--apply` 時只列計畫。`--output /一個空資料夾` 可輸出離線檔案包，不接觸主機的服務／網路。兩個 HTTPS origin 都必須是完整小寫 DNS origin，不接受路徑、帳密、萬用字元或自訂埠；VPN origin 必須不同於 Cockpit origin。URL 格式驗證不會證明該服務只在 VPN 可達，仍須完成下方 Tailnet／Funnel／公開入口驗證。

## A．Cloudflare 同網域代理

```text
瀏覽器 → Cloudflare Tunnel → PWA Nginx :29091
                                  ├─ Cockpit :9090
                                  └─ Pi 驗證閘道 :19095 → Pi :30141
```

### 1. 先啟用 Pi 自己的登入

公開閘道每次請求都檢查 Cockpit 工作階段，以及 Pi `/api/web-auth` 的登入功能是否已啟用；兩者驗證失敗不放行。安裝前也會檢查本機 Pi 的登入功能。登入 Cockpit 不等於登入 Pi：Pi 仍使用自己的 `pi_web_session`。

### 2. 以 rootless Podman 的實際擁有者安裝 PWA

```bash
bash pwa-gateway/install.sh --pi-web-mode cloudflare
```

Cloudflare／CF Web GUI 的公開網域來源接 `http://localhost:29091`。這裡的 localhost 必須是 cloudflared 實際能到達的主機網路；隔離容器不能假設 localhost 指到宿主機。

### 3. 安裝公開 Pi 整合

```bash
sudo bash pi-web-integration/install.sh --mode cloudflare \
  --cockpit-origin https://console.example.com \
  --pwa-config /home/operator/.local/share/woowtech-cockpit-pwa/nginx.conf \
  --apply
```

只啟動 `woowtech-piweb-gateway-public.service`，綁定 `127.0.0.1:19095`。不再順帶建立 LAN HTTP／VPN HTTP gateway。套件只在精確的 Cockpit HTTPS origin 載入 `/pi-web/`，CSP 只允許同源 iframe。

PWA 保留 Pi 的 `/_next/`、`/api/`、`/icons/`、`/paseo-web/`、登入／Omnigent／Paseo 頁面、iframe 與 RSC 路由；`/cockpit/` 和 `/woow-pwa/` 優先。SSE 關閉緩衝，WebSocket 支援 Upgrade。Pi 升級後需核對新增路徑。

### 4. 驗收公開入口

```bash
curl -s -o /dev/null -w '%{http_code}\n' https://console.example.com/pi-web/
curl -s -o /dev/null -w '%{http_code}\n' https://console.example.com/api/sessions
# 未帶登入 Cookie：兩者都應為 401
```

接著登入 Cockpit → 工具 → Pi Web → 登入 Pi，測試頁面、API、串流與登出。Cloudflare Tunnel 本身不是 Cloudflare Access；本方案的驗證來自 Cockpit 閘道與 Pi。閘道不把 Cockpit Cookie 轉交 Pi，限制 Origin／Host，並阻擋共用來源的 Pi `/sw.js`。長連線會週期檢查工作階段；登出 Cockpit 不代表刪除 Pi 的獨立 Cookie。

`/cockpit/login` 是閘道使用的 Cockpit 行為，不是官方承諾穩定的外部 API；Cockpit 升級前後要重新測試。

## B．VPN 私有 HTTPS 內嵌（GCP 做法）

```text
同一台手機／電腦
 ├─ 公開 HTTPS → Cloudflare → PWA（vpn 模式）→ Cockpit
 └─ 裝置的 Tailscale → 私有 HTTPS Serve → loopback Nginx :19095 → Pi :30141
```

**連 VPN 的是使用者裝置，不是 Cockpit 替瀏覽器連線。** 這個模式的公開 PWA 沒有 Pi upstream，也不依 iframe／RSC 標頭把請求送入 Pi；公開 `/pi-web` 與 `/pi-web/…` 回 404。

### 1. 準備官方 Tailscale

讓主機與使用者裝置加入指定 Tailnet，設定 ACL／grants，只允許所需成員連到服務。主機需已有 HTTPS 憑證能力；本安裝器不建立／重設 VPN 身分、不啟用 Funnel、不更改 ACL 或防火牆。

### 2. 部署只代理 Cockpit 的公開 PWA

以 rootless Podman 擁有者執行：

```bash
bash pwa-gateway/install.sh --pi-web-mode vpn
```

如使用 Cloudflare 管理 Cockpit，公開路由仍接 `:29091`；**不要把 Cloudflare 路由指到下方私有 Pi 代理 `:19095`**。

### 3. 安裝 VPN Pi 套件與私有代理設定

```bash
sudo bash pi-web-integration/install.sh --mode vpn \
  --cockpit-origin https://console.example.com \
  --vpn-origin https://device.tail123.ts.net \
  --tailnet-label '公司的 Tailscale 網路' \
  --pwa-config /home/operator/.local/share/woowtech-cockpit-pwa/nginx.conf \
  --apply
```

這一步安裝「Pi Agent」選單、連線失敗／重試介面、主題檔、CSP，以及下列待啟動的私有代理檔案；**成功輸出代表套件與設定已寫入，尚不代表 VPN 網路可用**：

- `/etc/woowtech-cockpit/pi-web/vpn-nginx.conf`
- `/usr/local/share/woowtech-cockpit/pi-web/woow-pi-vpn-proxy.container`

套件沒有硬編碼實機帳號、網域或密碼。連線探測是 `no-cors`、`credentials: omit` 的 GET，只證明請求能到達，不讀回應內容、不能判斷 HTTP 成功或 Pi 已登入；之後由 iframe 顯示實際服務頁面／登入頁。

### 4. 啟動私有 Nginx（新部署範例）

先確認 `127.0.0.1:19095` 沒有既有服務。GCP 現有部署已有此埠的代理，應核對／調整原代理，不能再啟動第二個搶同一埠的容器。

以實際服務擁有者執行：

```bash
install -d -m 0755 "$HOME/.config/containers/systemd"
install -m 0644 \
  /usr/local/share/woowtech-cockpit/pi-web/woow-pi-vpn-proxy.container \
  "$HOME/.config/containers/systemd/woow-pi-vpn-proxy.container"
systemctl --user daemon-reload
systemctl --user start woow-pi-vpn-proxy.service
systemctl --user is-active woow-pi-vpn-proxy.service
```

代理使用與本倉庫 PWA 相同的 Nginx 映像系列，host network 但只監聽 loopback。它保留串流／WebSocket，限制瀏覽器 Origin，加入：

```http
Content-Security-Policy: frame-ancestors 'self' https://console.example.com
```

Pi 上游原有 CSP 仍保留，若其中也設定 frame-ancestors，兩份政策都要允許 Cockpit；不能靠新標頭放寬原有政策。範本移除 X-Frame-Options，改由精確的 frame-ancestors 控制內嵌。

### 5. 啟用私有 Tailscale Serve

GCP 採既有 userspace Podman 容器；以該容器的擁有者執行：

```bash
podman exec woow-tailscale tailscale serve \
  --bg --https=443 http://127.0.0.1:19095
podman exec woow-tailscale tailscale serve status
podman exec woow-tailscale tailscale funnel status
```

原生主機 Tailscale 則使用：

```bash
tailscale serve --bg --https=443 http://127.0.0.1:19095
tailscale serve status
tailscale funnel status
```

兩組指令擇一，依現有 Tailscale 執行環境選用。容器必須能存取代理的 loopback；不可把隔離容器的 localhost 當成主機。不要為套用指令建立第二個 Tailscale 身分，也不要用 `serve reset` 清掉別人的轉送。確認目前 443 沒有其他服務，Funnel 沒有把這個入口公開。

### 6. 手機／瀏覽器驗收

1. 手機連 Tailscale，直接開 `https://device.tail123.ts.net/`，先確認私有入口正常。
2. 登入 `https://console.example.com`，工具 → Pi Agent。需要時允許該 Cockpit 網站存取本地網路。
3. Pi 載入後測試 API 與串流；HTTPS 頁面不應內嵌舊的 HTTP 位址。
4. 斷開裝置 VPN，重新載入 Pi 套件，應顯示連線說明；按「重新連線」可重試。
5. 未連 VPN 的外部網路不可直接到達私有 Pi；公開 `/pi-web/` 應是 404。再核對公開 Tunnel 的所有 hostname/path 規則，沒有其他路由指向 Pi。
6. 用不被 ACL 允許的裝置測試拒絕連線。確認 `funnel status`、對外防火牆與舊 HTTP 入口符合設定。

**權限差異不能省略：** GCP 參考部署的 Pi 未另設登入，因此允許的 VPN 裝置可直接開 Pi，不必先登入 Cockpit。Cockpit Cookie 只保護外層。若要 VPN 成員也再登入 Pi，應另外啟用 Pi 自己的登入，並驗證跨來源 Cookie 與 iframe；這不是本套件自動提供的 SSO。

## 模式一致性與舊設備遷移

已安裝的選擇寫在 `/etc/woowtech-cockpit/pi-web-mode.json`。之後仍要明確傳 `--mode`；不能靠省略參數沿用或偷偷切換。與既有模式不同時拒絕。PWA 也檢查這份狀態；公開雙品牌的 `parallel-ingress/manage.py plan/install` 必須指定 `--pi-web-mode cloudflare`，VPN 主機不能追加該公開 Pi 入口。

舊設備不會因這次 Git push 自動改動。首次導入新流程時：

1. 記錄原服務、所有 Tunnel／VPN 轉送、Cockpit 套件與設定，建立自己的回復副本；安排維護時段。
2. 先撤除舊模式的對外路由與轉送，再停止／停用不需要的舊 Pi gateway 或代理。這些動作由管理者針對自己的資源執行；安裝器不會自動刪除它們。
3. 確認沒有仍在運行的 `woowtech-piweb-gateway.service`／`…-vpn.service`；VPN 目標也不能保留 public gateway 或未審查的 parallel ingress。
4. 需要切換已記錄的模式時，在確認舊路徑已撤除並備份後，由管理者將 `pi-web-mode.json` 移到自己的遷移備份，保留回復資料；不要在活躍入口未處理時僅刪掉狀態檔來繞過檢查。
5. 依所選流程先部署匹配的 PWA，再部署 Pi，完成兩組存取驗證後才算完成遷移。

安裝器只知道本倉庫的標準服務與指定 PWA 設定，不能掃描整個 Cloudflare 帳號、所有自訂代理或證明 Tailnet 全域政策。它強制部署選擇並拒絕已知衝突，不能代替外部入口驗收。

## 備份與回復

`--apply` 先在 `/var/backups/woowtech-pi-web/<UTC timestamp>/` 保存本次覆寫的檔案內容與 `manifest.json`，標示哪些原本不存在。公開服務部署失敗時會回復本次檔案與該服務的啟用／執行狀態；VPN 套件安裝不自動啟動代理或 Serve。

PWA、VPN Quadlet 啟停、Tailscale Serve 和 Cloudflare 路由是不同部署步驟，不包含在 Pi 檔案備份的自動回復範圍。回復時使用同一次遷移的 PWA／Pi／路由紀錄，不要只恢復 UI 卻保留另一模式的公開入口。Pi 對話與應用資料不在這份介面備份內，也不會被本安裝器刪除。

## 驗證

```bash
python3 -m unittest tests.test_pi_deployment tests.test_pwa_brand tests.test_runtime_brand -v
node --test pi-web-integration/tests/*.mjs
bash -n pi-web-integration/install.sh pwa-gateway/install.sh
python3 scripts/check_source.py
```

單元／fixture 測試涵蓋模式必選、互斥、來源格式、VPN 模板、公開代理路由移除、狀態與雜湊不符、舊 gateway 衝突、寫檔回復、VPN 重試及公開登入閘道。離線測試不能取代真實 Tailnet、Cloudflare、Cockpit 登入與模型對話驗收。舊 [VALIDATION.md](VALIDATION.md) 是歷史實測紀錄，舊位置參數不是現行安裝方式。

本次來源與瀏覽器 fixture 驗證範圍：[VALIDATION-VPN.md](VALIDATION-VPN.md)。

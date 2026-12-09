# 應用軟體

Cockpit「工具 → 應用軟體」提供使用者導向的服務卡片與詳情。沿用服務管理 helper 及 Cockpit 既有管理員授權；沒有新增 Web API 或授權方式。清單按已設定的管理範圍取得 systemd 服務和容器，將已識別應用的元件分組，其餘可管理的本機／Quadlet 服務以獨立卡片顯示。沒有 systemd 對應服務的容器列於「其他服務」，可前往容器管理操作。屬未設定擁有者的服務及一般未註冊程式不會被自動發現；狀態為主要服務的 systemd 狀態，不代表全部功能健康。

應用分組使用 `stacks.js` 的明確元件清單（不依名稱前綴推測）：Pi Agent、Home Assistant、EMQX、n8n、Nextcloud、Odoo、LiteLLM、Hermes、Omnigent、OpenDesign、code-server、Headscale、Cloudflare Tunnel、Immich、woowtechbot（`woowtechbot`、`woowtechbot-tunnel`、`woowtechbot-apps-tunnel`）與 Tailscale（只有 `woow-tailscale`）。套件的選用元件也算在各自的應用裡：EMQX 的 `emqx-ngrok`、code-server 的 `woow-tailscale-code-server`（不屬於 Tailscale 應用）、Cloudflare Tunnel 的 `woow-cf-tunnel-auth`。

應用卡片中出現的服務名稱及分組規則不帶主機密碼；服務日誌可能包含機密，僅限具 Cockpit 管理員權限的使用者讀取。測試與部署見專案根目錄的管理工具。VPN 與非預設位址的應用入口需要另外驗證，不要直接推斷服務可以跨網路使用。

介面使用 Material Design Icons 路徑資料，授權文字見同目錄 MDI-LICENSE.txt。

應用頁使用本機字型與 Material Design Icons，提供淺色及深色配色；會跟隨 Cockpit 的「風格」選擇，選擇「預設值」時跟隨裝置的系統主題。畫面遵循 woowtech 的藍色、圓角與簡潔留白，不依賴外部字型或圖片 CDN。Gira Sans 和文鼎授權字型目前分別以 Poppins 和 Noto Sans TC 替代。

## 分頁

應用詳情的分頁與 Home Assistant 外掛頁同名：資訊／相關文件／設定／日誌。

- **資訊**：目前狀態；版本（應用套件 `scripts/settings.py get` 回報的 `package_version`，取不到時顯示「—」）與「變更紀錄」連結（開啟「相關文件」的變更紀錄）；開啟區網／對外連結；啟動整組、停止整組、重新啟動整組；資源用量；開機與當機。
- **相關文件**：套件提供的說明（`docs.guide`）與變更紀錄（`docs.changelog`），以及套件的專案網站連結。
- **設定**：應用連結、應用的設定表單（下方「應用設定」）、維護動作、「前往應用設定」，以及「進階：服務與元件」。
- **日誌**：可選擇個別服務，顯示最近 100 筆紀錄。

整組操作依明確元件清單及 systemd 依賴順序處理，操作前會列出元件並要求確認；組外依賴仍在使用時會拒絕停止，部分失敗時停止後續操作並顯示已完成的步驟。「重新啟動整組」先依反向順序停止目前執行中的元件，再依依賴順序啟動同一批元件；已停止的元件維持停止，主要服務沒有在執行時請改用「啟動整組」。Pi Agent、Cloudflare Tunnel、Headscale、Omnigent 與 Tailscale 可能承載目前的對話、VPN 或遠端管理連線，整組操作前會另外提醒。此頁不提供安裝、升版或備份。

## 應用設定（Podman 設定協定 v2）

使用者帳號安裝的 Podman 套件若帶有設定合約（`scripts/settings.py`，引擎與格式見 [app-settings/README.md](../app-settings/README.md)），「設定」頁會依套件回傳的欄位清單產生表單，項目與 Home Assistant 外掛的「設定」頁、PaaS 的服務設定對齊。適用的應用以主要服務識別：`pi-web`（套件 pi-agent）、`emqx`、`n8n`、`nextcloud-app`（nextcloud）、`odoo`（odoo18）、`litellm`、`hermes-agent`（hermes）、`omnigent-server`（omnigent）、`open-design`、`code-server`（woow-code-server）、`headscale`、`woow-cf-tunnel`、`woowtechbot`、`woow-tailscale`；括號是 `~/.config/` 下的套件資料夾名稱。其他應用與系統範圍的服務顯示「應用本身的設定可在應用介面中調整」。

頁面不保存任何值：服務管理 helper 以服務擁有者身分，讀 `~/.config/<套件>/package-dir`（由套件的 `scripts/install.sh` 寫入）並執行該套件目錄裡的 `scripts/settings.py`，參數固定、不經過 shell。套件版本太舊、沒有這支程式時，頁面顯示「這台的應用套件版本沒有設定功能；請先更新應用套件並執行一次安裝或升級。」；套件尚未安裝在這個帳號時顯示套件回覆的原因。

- 欄位類型：文字、密碼、選單、開關、數字、網址、Email 與自訂環境變數（每列一個名稱與值）。`group: advanced` 的欄位收在「進階設定」。每個欄位的說明完整顯示在輸入框正下方（跨欄位的規則寫在說明裡，例如 Headscale 填了 ngrok 網域就要在同一次儲存把伺服器網址改成 `https://<網域>`），並標示何時生效：`runtime`「儲存後重新啟動服務生效（已停止的應用不會被啟動，下次啟動時生效）」、`install`「套用時會重新執行安裝程式並重新啟動服務」、`first`「只在第一次安裝時使用」。
- 密碼：從不顯示，標題旁只標示「已設定」或「未設定」（套件為了讓服務能啟動而放的隨機佔位值也算未設定）；podman 無法回答時標示「無法確認」，不會當成未設定；留空表示不變更。清單標為 `clearable` 的密碼另有「清除已設定的值」，其他的（例如 Hermes 的金鑰）只說明「只能輸入新的值取代」。新值只經由標準輸入交給 helper，不會出現在命令列或稽核紀錄。
- 只在第一次安裝時使用的欄位（`first`）在套件安裝後唯讀（引擎回報 `readonly`，頁面也依 `apply: first` 判斷）。設定檔裡現有的值有問題時（例如不在選單中），頁面照原值顯示並說明，沒有改的項目不會被改寫。
- 「儲存並套用」只送出有變更的項目，送出前先列出每一項的前後差異、需要再次確認的項目（`confirm_change`）及會重新啟動的服務或安裝程式。應用已停止時：`install` 項目會重新執行安裝程式，而安裝程式（如同手動重新安裝）通常會把應用啟動，所以表單上方另有提示，確認對話框也會寫「這項設定要重新執行安裝程式才會生效；應用目前已停止，套用後通常會被啟動」；只有 `runtime` 項目時應用維持停止，下次啟動才生效。
- 頁面先自己檢查格式；頁面或套件拒絕時，原因顯示在該欄位下方、緊接欄位說明（引擎的原因常只說格式不對，說明才寫要怎麼填），游標移到該欄位，表單下方只提示要修正哪一欄。
- 套件在使用者 systemd 的暫時服務背景套用，關閉瀏覽器不會中斷。進行中表單鎖定，顯示已經過的時間與引擎回傳的最後 12 行紀錄；頁面先每 5 秒讀一次狀態，跟得越久越慢（1 分鐘後 10 秒、5 分鐘後 15 秒、15 分鐘後 30 秒），不會因為時間長就放棄（例如 Cloudflare Tunnel 的升級約 15 分鐘），作業由引擎的 `apply_timeout` 結束。失敗或中斷時，原因與最後 40 行紀錄顯示在表單上方，旁邊就是「重新套用」：只有安裝程式才檢查的規則（例如 Nextcloud 線上文件只能開不能關、SMTP 有帳號沒密碼）會以失敗呈現。
- 維護動作（例如清除 Redis 快取）以按鈕列在「維護」，按下後先顯示套件提供的確認文字，同樣在背景執行並回報；目前設定下不能用的動作會停用並說明原因。
- 「重新套用」與「再執行一次」會再問一次那次作業原本要確認的事：對話框列出變更項目的 `confirm_change` 或維護動作的確認文字，按確定後才送 `{"confirm": true}`，套件不會沿用第一次的確認。套件回報「只保存了一部分」（`partial`）時，頁面重新讀取狀態，已保存的部分可以按「重新套用」生效。
- 不同帳號可以各自安裝同一個應用（例如 alice 的 n8n 與 bob 的 n8n）。卡片、應用頁標題、「設定」標題與每一個確認對話框與結果訊息都寫出帳號，例如「確定要套用「n8n」（帳號 bob）的設定？」；表單上方也說明項目、說明文字與套用程式都來自該帳號安裝的應用套件，並以該帳號的身分執行。
- 「前往應用設定」開啟應用自己的介面（區網連結、Pi Agent 的 Pi Web 或偵測到的連接埠），使用者、模型、通道路由等在應用內管理的項目不在這裡重做。
- 套件回傳的標題、說明、值與紀錄一律以純文字（textContent）顯示。

Omnigent 的套件仍使用協定 1，保留下方專用的「Omnigent 設定」；套件改為協定 2 後會自動改用通用表單。

## 相關文件

「相關文件」顯示套件 `doc guide`／`doc changelog` 回傳的 Markdown（每份最多 256 KiB，超過時只顯示前段並提示）。轉換程式 `markdown.js` 只支援標題、段落、清單、引用、表格、分隔線、程式碼區塊、行內程式碼、強調與連結，全部以 `createElement`／`textContent` 建立，從不解析 HTML：以 HTML 標籤開頭的區塊（例如 README 置中的 `<p align="center"><img …></p>` 標頭）整段不顯示，`<script>`、`<pre>`、`<style>`、`<textarea>` 到結束標籤為止，其他到下一個空行為止；段落中間的 HTML 照文字顯示，圖片不載入（改成連結），只有 http／https 網址會成為連結並在新分頁開啟，相對路徑或其他協定（javascript: 等）只留文字。括號與強調符號在每段文字裡先以單次掃描配對，所有規則都避免回溯，所以即使是刻意構造的 256 KiB 文件（大量未配對的 `[`、`*`、長串空白或未結束的註解）也能在瞬間轉換完成，不會讓頁面卡住。

## 資源用量與開機設定

「資源用量」讀取應用各元件的 systemd `MemoryCurrent` 與 `CPUUsageNSec`（helper 的 `app-stats`，不讀日誌）。記憶體為各元件合計；CPU 由兩次取樣的差計算，以全機所有核心為 100%，第一次開啟時約 3 秒後顯示，之後每 30 秒更新，只在「資訊」分頁顯示且瀏覽器分頁在前景時取樣；離開分頁或應用就停止。systemd 沒有提供的值顯示「未提供」。

「開機與當機」顯示主要服務是否開機自動啟動（`WantedBy` 經由 `default.target` 啟動，使用者帳號另需開啟 linger，否則要等該帳號登入）與當機自動重啟（`Restart=`、重啟間隔與自動重啟次數）。這兩項只顯示、不能在這裡切換，原因是在 Ubuntu 24.04／Podman 4.9.3 上沒有安全又可還原的做法：Quadlet 服務由套件安裝程式依 `.container` 檔的 `[Install]` 產生，Podman 4.9.3 的 Quadlet 不讀 drop-in 資料夾（`*.container.d/`），systemd 也不能 `enable`／`disable` 產生的服務；直接改 `.container` 檔會在下次安裝或升級時被套件覆蓋，而套件規範（quadlet-lib 的 CI 檢查）要求每個容器都有 `WantedBy=default.target`。唯一不動套件檔案的方法是在 `~/.config/systemd/user/default.target.wants/` 放指向 `/dev/null` 的連結遮住開機依賴，但整組 target（例如 `n8n.target` 的 `Wants=`）與元件之間的 `Requires=`／`Wants=` 仍會在開機時把服務帶起來，結果不可靠，也可能只擋下部分元件。需要變更時請由應用套件提供設定（例如安裝時渲染 `[Install]` 的選項）。

## 應用連結

每個應用的「設定」頁可分別儲存區網 HTTP(S) 網址與對外 HTTPS 網址；對外網址為空時不顯示對外連結。網址保存在主機 root 管理的 `/var/lib/woowtech-cockpit/app-links.json`，以管理範圍和服務識別名稱區隔，需 Cockpit 管理員權限才能讀寫。輸入網址僅建立捷徑，不會設定 Cloudflare Tunnel、DNS、憑證或使本機埠變成可連線；原本僅限 loopback 的服務仍需另行配置入口。

## Omnigent 設定

使用者帳號安裝的 Omnigent（Woow_podman_omnigent_package）在「設定」頁另有「Omnigent 設定」，項目與 WOOW Home Assistant 外掛「設定」頁相同：管理員帳號、管理員密碼、對外網址（base_url）、MCP 對外網址與功能旗標；外掛的 `env_vars` 沒有對應項目。頁面不保存任何值，讀取與套用都交給該套件的 `scripts/settings.py`：服務管理 helper 以服務擁有者身分執行 `~/.config/omnigent/package-dir` 記錄的套件目錄（由套件的 `scripts/install.sh` 寫入）裡的這支程式，參數固定；新密碼只經由標準輸入傳遞，不會出現在命令列、稽核紀錄或頁面以外的地方。套件版本太舊、沒有這支程式時，頁面會請使用者先更新套件並執行一次安裝或升級。

「儲存並套用」只送出有變更的項目。套件先把新密碼存進 podman secret，再以使用者 systemd 的暫時服務在背景執行 `scripts/install.sh --set …`，所以關閉瀏覽器不會中斷套用；頁面每 3 秒回報進度，結束後顯示結果與失敗時的安裝紀錄，失敗或中斷的套用可以按「重新套用」。密碼採「後改的為準」：在 Omnigent 內改過的密碼會保留，頁面會說明，且不能顯示（Omnigent 只存雜湊）；要從這裡重設，輸入新密碼即可，與之前相同也會套用。改密碼會讓該帳號原本的登入失效；改帳號名稱會建立新的管理員，原本的管理員帳號不會被刪除。「顯示目前密碼」只在保存的密碼仍是帳號密碼時可用，顯示 60 秒或到頁面重新整理為止。helper 會記錄每次套用與顯示密碼的操作，只記欄位名稱。

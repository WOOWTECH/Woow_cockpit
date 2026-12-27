# 服務管理

入口：Cockpit「系統 → 服務管理」，路徑 `/woowtechservices`。使用既有 Linux 帳號登入，再透過 Cockpit 頂端的管理員存取功能授權。

## 能做什麼

- 在「管理範圍」選擇本機系統，或安裝時設定的 rootless 服務擁有者。
- 查看啟用／未啟用／失敗狀態、服務類型、關聯容器、服務來源與最近100筆日誌。詳情另列 PID、記憶體、累計 CPU 時間、工作數、啟動時間、重啟規則與相依服務；系統未提供的值會標示未提供。
- 依名稱、描述、映像、狀態及類型搜尋，每頁最多40筆。
- 啟動、停止、重新啟動一個既有 systemd 服務；確認視窗會再讀取狀態並顯示目標服務與管理範圍。
- 查看 Podman 容器、映像、狀態與連接埠；有 `PODMAN_SYSTEMD_UNIT` 的容器可管理其對應服務。
- 原生 Podman 連結帶入擁有者 UID；Owner 選擁有者，Show 篩選容器狀態。沒有 systemd 關聯的一般容器沿用該頁的原生操作。

Quadlet 的操作執行 `systemctl --user start/stop/restart`，保留既有單元相依與重啟規則。停止 Quadlet 後容器可能被移除，但服務仍會列在清單，可再次啟動。此頁不執行映像升版、卷刪除或容器重建設定。

## 設定服務擁有者

```bash
sudo python3 scripts/manage.py install --service-owner <服務帳號>
# 多個服務帳號可重複指定；提供參數時會取代已設定的完整帳號清單
sudo python3 scripts/manage.py install --service-owner <帳號一> --service-owner <帳號二>
# 更新來源並保留現行帳號設定
sudo python3 scripts/manage.py install
```

設定存於 root 擁有、0600權限的 `/etc/woowtech-cockpit/services.json`，格式為 `{"owners":["operator"]}`。Root 服務固定使用「本機系統」範圍，不放進 owners。來源沒有內建任何主機帳號或密碼。

若不指定且設備原先沒有設定，僅提供本機系統範圍。使用者服務管理器必須已啟動；需要登出後持續運作的設備，依 deployment.md 設定 linger。安裝器不擅自啟動所有應用。

## 為何新增獨立頁面

在參考版本 Cockpit362／cockpit-podman124：

| 原生頁面 | 跨使用者限制 |
| --- | --- |
| Services 的 User 範圍 | 指的是目前登入者，提升管理權限不會切換成應用擁有者 |
| 未修補 Podman124 的 All | 合併系統與目前登入者，沒有合併所有使用者 |
| 未修補 Podman124 其他使用者選單 | 從運行中容器發現擁有者；只有停止容器的使用者可能不出現 |
| 其他使用者的 Quadlet | 原生頁刻意限制停止／重啟，未完整探索其停止中的生成服務 |

因此管理頁直接在已設定擁有者的身分下查詢其 systemd。它同時讀取已載入服務與 unit files，再取得狀態，避免只看運行中容器而漏掉可啟動的服務。未命名的 `foo@.service` 模板不是可運行的實例，不列入操作清單。

原生頁的擁有者導覽為 `/podman#/?owner=<UID>`。本頁只在系統範圍提供原生 Services 服務連結，避免把其他使用者的單元錯連到登入者範圍。

### 2026.11.12.3 的原生 Podman 整合

本專案為 cockpit-podman124 提供可重建的修補：從相同的服務擁有者設定讀取帳號，管理員模式下 `Owner → All` 自動連線至設定帳號，不必手動切換兩次；指定 UID 的網址會等待帳號載入。也處理提升權限後重新探索、重複 UID、無效 subordinate UID，以及快速切換擁有者時舊連線清理掉新資料的問題。

使用原生 Cockpit transport、Podman API 與容器控制，沒有新增 Web API 或獨立授權。未取得管理權限時仍不提供其他使用者資料。一般容器可使用原生頁的建立、啟停、日誌與刪除；其他使用者的 Quadlet 啟停仍使用「服務管理」。

修補只安裝到124版；125及其他版本保留 Ubuntu 提供的 JS，不能把本輪結果延伸成新版本已驗收。來源、上游版本、授權及重建見 [native/podman](../native/podman/README.md)。

服務管理若收到斷線錯誤，會提供「重新連線」重新載入該頁，建立新的 Cockpit transport；先前的啟停指令不會重送。若 Cockpit 整體工作階段已失效，仍須重新登入。

上游依據：[Podman124 擁有者選擇](https://github.com/cockpit-project/cockpit-podman/blob/124/src/ContainerHeader.jsx)、[其他使用者 Quadlet 控制限制](https://github.com/cockpit-project/cockpit-podman/blob/124/src/Containers.jsx)、[Cockpit362 Services](https://github.com/cockpit-project/cockpit/blob/362/pkg/systemd/services.jsx)。

## 權限與執行

靜態頁透過正式 `cockpit.spawn(..., {superuser: "require"})` API 呼叫 `/usr/local/libexec/woowtech-cockpit-services`。Helper 是複製到系統目錄的 root 檔案，不是指向使用者工作目錄的 symlink。Python 使用 isolated mode；下層指令使用固定執行檔、參數陣列與受控環境，不接受 shell 字串。

處理使用者服務時，helper 以 `runuser` 切換實際 UID，再設定該使用者的 runtime／D-Bus 位置。只設定環境變數不會改變執行身分，因此不能代替此步驟。

此功能給已獲管理員權限的操作者使用，沒有新增免密 sudo、共用 socket 權限或額外 Web API。未授權時不提供跨使用者資料。狀態輸出不包含容器環境變數、密鑰、mount資料或啟動命令。日誌是管理者有權讀取的服務日誌，仍可能含應用寫入的敏感內容，請勿直接公開。

同一服務的狀態操作會鎖定並等待 systemd 指令完成；逾時顯示結果未確認，需要重新整理。操作目標及結果寫入 journal 的 `woowtech-cockpit-services` tag，沒有記錄密碼。認證與登入紀錄由 Cockpit／系統負責。頁面顯示的是單元狀態；active 不代表應用業務功能或所有健康檢查通過。

## 應用軟體頁使用的指令

「工具 → 應用軟體」（[apps-catalog/README.md](../apps-catalog/README.md)）透過同一個 helper 呼叫下列指令。都需要 Cockpit 管理員權限；應用設定類指令只接受使用者範圍，並且只限 helper 內建清單裡的應用（以主要服務識別，對應 `~/.config/<套件>/package-dir`）。

| 指令 | 參數與標準輸入 | 回傳 |
| --- | --- | --- |
| `app-settings-get <範圍> <主要服務>` | — | 套件 `scripts/settings.py get` 的回覆（協定 v2；Omnigent 為協定 1）。密碼欄位的值一律改寫成 `{"set": true\|false}`。 |
| `app-settings-apply <範圍> <主要服務>` | 標準輸入一個 JSON 物件（≤ 64 KiB）：`{"set": {…}, "clear": […], "confirm": […]}`；重新執行上次失敗或中斷的作業時送 `{"id": "<那次作業的 id>"}`，那次作業有要確認的事時送 `{"confirm": true, "id": …}`（`confirm: true` 只能用在重新執行，而且一定要帶 id）；不帶 id 的 `{}` 仍可用。Omnigent 仍是協定 1 的 `{欄位: 文字}`。 | 套件的回覆，例如 `{"ok": true, "started": true, "id", "changes"}`；套件拒絕時 `{"ok": false, "code", "field", "message"}`。helper 自己也會用這個格式回 `stale-run`（指定的作業已經不是最後一次）與 `unconfirmed`（逾時被中止，見下方）。 |
| `app-settings-action <範圍> <主要服務> <動作 id>` | 標準輸入 `{"confirm": true}` 或 `{}` | 同上，`{"ok": true, "started": true, "id", "action"}`；逾時時 `unconfirmed` |
| `app-settings-omnigent-action <範圍> <主要服務>` | 僅 Omnigent；標準輸入為綁定請求：`{"operation":"retry","id":"…"}`，或 `{"operation":"sync-admin","id":null,"state":"idle","admin":"pending","username":"…"}`（其他狀態需填對應 id）。 | 套件在鎖內重驗作業與管理員狀態；不支援新協定或狀態已變更時拒絕，逾時或回覆不可靠時為 `unconfirmed`。 |
| `app-settings-doc <範圍> <主要服務> guide\|changelog` | — | `{"ok": true, "doc", "path", "markdown", "truncated"}`（helper 接受最多 2 MiB 的輸出） |
| `app-stats <範圍> <主要服務>` | — | `{"unit", "units": [{"id", "active", "memory", "cpu_nsec"}], "cpus", "sampled_ns"}`：應用各元件的 `MemoryCurrent`、`CPUUsageNSec`（未追蹤時為 null），以及取樣時的 CLOCK_MONOTONIC 奈秒 |
| `app-boot-get <範圍> <主要服務>` | — | `{"unit", "kind", "unit_file_state", "wanted_by", "boot_target", "linger", "starts_at_boot", "restart", "restart_sec", "restarts"}` |

- 套件程式以服務擁有者身分執行：`runuser` 後由固定的 Python 程式（`python3 -I -c`，不是 shell 字串）讀 `package-dir`，確認是絕對路徑且有 `scripts/settings.py` 後以固定參數執行；找不到時結束碼 3，頁面請使用者先更新套件。root 不讀寫擁有者家目錄裡的檔案，也不執行套件程式。
- 每次呼叫都在自己的暫時 scope 裡執行（root 的 `systemd-run --scope`，放在擁有者的 `user-<uid>.slice`，`MemoryMax=256M`、`MemorySwapMax=0`、`TasksMax=256`、`KillSignal=SIGKILL`、`TimeoutStopSec=5`、`RuntimeMaxSec`＝逾時加 15 秒）：擁有者的每人限制照樣適用，套件程式留下的程序（包括自己另開 session 的）都在同一個 cgroup。`runuser` 會替指令開新的 session，所以只殺 helper 的程序群組殺不到它們。
- **什麼時候結束整個 scope**：呼叫逾時、輸出超過上限、指令結束後還有程序開著輸出（等 2 秒後）、helper 自己出錯或被 Cockpit 結束（SIGTERM／SIGHUP，例如頁面關閉通道或不再等候）時，helper 以 `systemctl kill --signal=SIGKILL` 結束整個 scope。helper 被直接殺掉（SIGKILL、OOM）時由 `RuntimeMaxSec` 結束；`KillSignal=SIGKILL` 讓它立刻結束，不會像預設那樣先送 SIGTERM、再為忽略 SIGTERM 的程序等 90 秒。
- **正常結束時不殺**（指令結束而且關閉了輸出）：helper 以 systemd 的 `AbandonScope` 放開 scope——取消 `RuntimeMaxSec`，保留記憶體與程序數上限，scope 在最後一個程序結束時自己消失（通常指令什麼都沒留下，scope 早已不在）。取捨：擁有者沒有執行中的容器時，第一個 podman 指令（引擎的 `podman secret inspect`／`create`）會在呼叫者裡啟動 rootless podman 的 pause 程序，它持有擁有者的 user namespace、之後所有 podman 指令都靠它；在呼叫結束時殺掉它，可能讓擁有者之後的 podman 指令出問題。代價是套件留下的其他程序也會留著——它們以擁有者身分、在擁有者的 slice 和這個 scope 的上限內執行，擁有者本來就能用 `systemd-run --user` 做到同樣的事；套件仍不可依賴它們（呼叫被中止時會一起被殺）。多個這樣的 scope 的總量由主機對 `user-<uid>.slice` 的設定（例如 `MemoryMax=` drop-in）一起限制。
- **同時執行的數量**：同一個擁有者最多 3 個設定呼叫同時執行（頁面開啟應用時最多同時 3 個：`get`、說明、變更紀錄），這三個執行中的 scope 各有 256 MiB 上限；正常結束後保留的 scope 不計入三個呼叫的名額，因此不能保證所有遺留程序合計不超過 768 MiB。第 4 個最多等 10 秒，仍沒有空位就回「這個帳號同時進行中的應用設定操作太多」。`MemoryMax=256M` 的依據：引擎 `get`／`doc` 實測尖峰約 21 MiB，`get`／`apply` 會在同一個 scope 裡執行 podman（多幾十 MiB），256 MiB 足夠且讓單一惡意呼叫能佔的記憶體變小（原本 512M、沒有總量上限時，一個頁面就能讓惡意套件佔約 1.5 GiB 長達 120 秒）。
- helper 邊讀邊限制輸出：`get`／`apply`／`action` 最多 256 KiB、`doc` 最多 2 MiB，超過就立刻停止並結束整個 scope；讀取操作回「應用套件沒有回傳可讀取的設定結果」，變更操作則回「結果未確認」並記錄稽核，不會先把輸出全部讀進 root 的記憶體；標準錯誤直接丟棄。`get` 與 `doc` 的標準輸入是 `/dev/null`。指令結束後若有它留下的程序還開著輸出，最多再等 2 秒。最後一行 JSON 巢狀超過 32 層、數字超過 64 位數、或有 NaN／Infinity 時同樣視為沒有可讀取的結果，不會讓 helper 當掉；頁面送來的內容也用同樣的限制。
- **其他指令的輸出也有上限**：`inventory`、`details`、`logs`、`app-stats`、`app-boot-get` 用的 `systemctl`、`podman ps`、`journalctl`（使用者範圍以擁有者身分執行，輸出多少由擁有者的服務、容器與日誌決定）同樣邊讀邊限制：標準輸出最多 4 MiB（數千個服務的清單），超過就停止、結束它的程序群組並回「管理工具的輸出超過上限」（`podman ps` 超過時只少了容器清單並顯示警告）；標準錯誤只留前 16 KiB。日誌只保留最後 512 KiB（頁面顯示最後 100000 個字元）。這些是固定的系統工具、只有輸出受擁有者影響，所以不另開 scope（服務管理頁每 30 秒讀一次清單，每個 scope 會在系統日誌多兩行）；以擁有者身分執行的工具在另一個 session，關閉管道後會在下一次寫入時收到 EPIPE 結束。
- `app-settings-apply` 先檢查格式（只有 `set`／`clear`／`confirm`／`id`，鍵名只能是小寫英數與底線，不能重複、不能有 NaN），再以新讀到的 `get` 確認每個鍵都是套件宣告的欄位、值的 JSON 型別與長度合理（數字的絕對值最多 2^53）、只清除可清除的密碼；值本身由套件檢查。不帶 id 的 `{}` 不需要新的 `get`；Omnigent 的協定 1 套件收到任何協定 2 格式都會在新的 `get` 被擋下。`app-settings-action` 同樣先確認動作是套件宣告的。
- **重新執行綁定那一次作業**：頁面送出作業 id，helper 先檢查套件回報的引擎版本及最後作業，再將 id 原樣傳入引擎。已核准的引擎 2.0.3、2.0.4、2.0.5、2.0.6、2.0.7 與 2.0.8 會持鎖再比對 id 和狀態，不符回 `stale-run`；不支援或未知版本回 `replay-unsupported`，不執行。舊式不帶 id 的 `{}` 仍可用，但沒有綁定保障；舊套件必須更新引擎才能使用帶 id 的重試。 Omnigent 的新版套件使用獨立的綁定重試與管理員同步動作；舊版套件尚未支援時相關按鈕停用並提示更新。舊 UI 搭配新版套件的空請求會被拒絕並提示更新 Cockpit；舊 UI 配舊套件仍不具這項保障。
- **`apply`／`action` 的 90 秒**：套件自己那一段（檢查、保存值、以 `systemd-run --user` 開始背景套用）通常 2 秒內回覆；超過 90 秒時 helper 中止這次呼叫（結束整個 scope），稽核記 `result=unconfirmed`，頁面顯示「結果未確認」：可能已經保存了部分新的值（例如密碼已換掉），背景套用也可能已開始。檢查方法：按「重新讀取設定」看目前的值與上次作業狀態，確認已檢查後再決定下一步。已經開始的背景套用在擁有者的 systemd 裡執行，不受這 90 秒影響。頁面關閉通道時（離開頁面，或頁面不再等候），helper 同樣中止並記 `unconfirmed`。頁面的等候時間（`get` 180 秒、`apply`／`action` 330 秒、`doc` 120 秒）都長於 helper 可能花的最長時間（等空位 10 秒、呼叫期限、systemd 很慢時中止最多 35 秒，`apply`／`action` 另有先讀的 `get` 與稽核），所以正常情況下是 helper 先回覆；在「儲存並套用」的那一兩秒內離開頁面，則可能讓套用停在一半，回來時請重新讀取確認。
- 稽核紀錄（journal 的 `woowtech-cockpit-services` tag）只記欄位名稱或動作 id 與結果，例如 `action=settings-apply[smtp_host,smtp_password:clear] result=started`，從不記值；讀取類指令不記錄。套件拒絕時的代碼由套件決定，只保留 `[A-Za-z0-9_.:-]`、最多 40 個字元；每一段都會清掉換行、空白等可能偽造另一行或另一組 `key=value` 的字元。重新執行記成 `settings-apply[again:<作業 id>]`，附確認時是 `settings-apply[again:<作業 id>,confirmed]`（不帶 id 的 `{}` 記成 `again`）；逾時或被結束的套用與維護動作記 `result=unconfirmed`，綁定的作業已不是最後一次時記 `result=refused:stale-run`。
- 確認對話框裡來自套件或服務的文字（欄位名稱、目前與新的值、確認文字、維護動作名稱、整組啟停列出的服務說明）一律變成單行並截短：換行、控制字元與行分隔符號換成空白，bidi 覆寫等格式字元移除，所以不能在對話框裡另起一行或一段假裝是頁面的話；每個對話框的最後一行是頁面自己寫的「對象：「應用」（帳號 …）」，帳號來自 root 的設定。
- `app-stats` 與 `app-boot-get` 只執行 `systemctl show`（使用者範圍以擁有者身分），不讀日誌。`app-stats` 的元件清單與 `apps-catalog/stacks.js` 相同（測試會比對），清單以外的服務只看它自己。`app-boot-get` 沿著 `WantedBy`／`RequiredBy` 最多追三層 target，判斷是否由開機目標（使用者範圍為 `default.target`）帶起，linger 讀 `/var/lib/systemd/linger/<帳號>`。

## 邊界

- 只管理已註冊的 systemd 服務；任意終端或桌面程式不會自動變成服務。
- 不提供整組應用的升版、備份還原、複合啟停順序或新服務安裝。應用的備份與還原由獨立的「備份與還原」頁處理，見 [backup.md](backup.md)。
- 保留原有 `[Install]`、timer和開機設定；不對生成的 Quadlet 執行 `systemctl enable`。應用軟體頁的「開機自動啟動」與「當機自動重啟」只顯示，helper 沒有切換指令：Podman 4.9.3 的 Quadlet 不讀 drop-in 資料夾，改 `.container` 檔會在下次安裝時被套件覆蓋，遮住 `default.target.wants` 的連結又擋不住整組 target 與元件之間的依賴，所以變更要由套件提供（理由見 [apps-catalog/README.md](../apps-catalog/README.md)）。
- Cockpit、D-Bus、登入與使用者管理器等會中斷管理連線的關鍵單元，須從本機維護終端處理。
- 「本機自訂」分類依 unit 檔案來源判定；系統套件提供的原生服務仍可從系統範圍找到。
- 原生整合僅自動載入已設定的擁有者；不會把所有系統帳號一律加進管理範圍。跨使用者 Quadlet 仍使用本頁。

回退會還原此套件、helper及設定檔；不會回復操作者先前透過頁面執行的服務啟停。`--no-services` 僅停止管理套件檔案，不是解除安裝或撤銷既有服務操作。

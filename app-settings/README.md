# 應用設定引擎（Podman 套件設定協定 v2）

Cockpit「工具 → 應用軟體」的「設定」分頁要能替每個 Podman 套件顯示一張設定表單，項目與 Home Assistant 外掛的「設定」頁、PaaS 的服務設定對齊（見三平台設定對齊合約第 4 節）。做法是：**每個套件自己描述有哪些設定、怎麼存、怎麼生效**，Cockpit 只做通用表單。這個資料夾是那支共用程式（引擎）的正本，以及套件要照著寫的清單格式。

延續草稿 PR #30（Omnigent 設定頁）與 Woow_podman_omnigent_package PR #16 的做法：Cockpit 的服務管理 helper 讀 `~/.config/<套件>/package-dir`，以**應用擁有者身分**（不是 root）執行 `<套件目錄>/scripts/settings.py <動作>`，最後一行 stdout 是一個 JSON 物件。Omnigent 的 `schema: 1` 仍由 PR #30 的專用頁面處理；`schema: 2` 走通用表單。

| 檔案 | 用途 |
| --- | --- |
| `woow_app_settings.py` | 引擎正本（Python 3.8 以上標準函式庫，`python3 -I` 執行）。各套件**逐位元組相同**地放在 `scripts/lib/woow_app_settings.py`，不得修改。 |
| `settings-stub.py` | 各套件的 `scripts/settings.py`：只負責找到同目錄 `lib/` 下的引擎並執行它（維持 PR #30 的啟動合約）。 |
| `settings.schema.json` | 套件 `config/settings.json` 的 JSON Schema（說明與編輯器檢查用；引擎本身用同一套規則嚴格驗證）。 |
| `VERSIONS` | 每個引擎版本與它的 SHA-256。版本號是身分：引擎內容一改就要新的一行；套件測試釘的就是這一對。 |
| `examples/n8n.settings.json` | n8n 的完整範例（合約 2.3）。 |
| `examples/pi-agent.settings.json` | Pi Agent 的完整範例（合約 2.1）。 |

Woow_cockpit 的安裝程式（`scripts/manage.py`）**不會**安裝這個資料夾：Cockpit 主機上從不執行這裡的正本，執行的永遠是套件自己帶的那一份。

## 套件如何採用

1. 複製引擎與薄殼，內容不要改：
   ```bash
   cp Woow_cockpit/app-settings/woow_app_settings.py scripts/lib/woow_app_settings.py
   cp Woow_cockpit/app-settings/settings-stub.py scripts/settings.py && chmod 755 scripts/settings.py
   ```
2. 在套件的測試裡釘住引擎的 SHA-256（取 `VERSIONS` 裡同版本那一行），例如 `tests/settings-engine.sh`：
   ```bash
   echo "<VERSIONS 裡的 sha256>  scripts/lib/woow_app_settings.py" | sha256sum -c -
   ```
   升級引擎＝重新複製兩個檔案並更新這一行，不要只改其中一邊。
3. 新增 `config/settings.json`（格式見下方與 `settings.schema.json`；可從 `examples/` 開始改）。欄位的 `key` 盡量用 HA 外掛的選項名稱，`label`／`description` 盡量與 HA、PaaS 同一句話，說明「改了會怎樣、何時生效」。
4. 讓 `scripts/install.sh` 每次執行都寫入 `~/.config/<app>/package-dir`（套件目錄的絕對路徑一行，權限 0600），Cockpit 才找得到套件：
   ```bash
   (umask 077 && printf '%s\n' "$REPO" >"$HOME/.config/$APP/package-dir.tmp") && mv -f "$HOME/.config/$APP/package-dir.tmp" "$HOME/.config/$APP/package-dir"
   ```
5. 讓每個設定真的會生效：
   - `apply: runtime` 的 env 鍵必須是容器讀得到的（Quadlet `EnvironmentFile=` 指向的檔案），重新啟動列出的服務就生效。引擎用 `try-restart`：使用者停止的應用不會被啟動，下次啟動時才讀到新值。
   - `apply: install` 的 env 鍵由 `install.sh` 讀取並渲染（`quadlet/render-vars` 的 `@@VAR@@`）；引擎寫好 env 檔後執行 `install.argv`。
   - `env_list`（自訂環境變數）存成 env 檔最後的受管理區塊。若主要 env 檔只給安裝程式讀（例如 Pi Agent），請另開一個檔案（`storage.file`），在容器加上 `EnvironmentFile=%h/.config/<app>/<檔名>`，並讓 `install.sh` 在檔案不存在時建立一個空的（權限 0600），因為 podman 遇到不存在的 env 檔會無法啟動。
   - 新的 env 鍵記得加進 `config/<app>.env.example`（含英文註解），例如 Pi Agent 的 `PI_LOG_LEVEL`。
   - 秘密（密碼、金鑰、Token）依下方「秘密怎麼存」：應用支援時一律用 podman secret。

### 秘密怎麼存

**原則：應用支援從檔案讀取時（`_FILE` 環境變數，或固定讀某個路徑的檔案），一律存成 podman secret，以檔案掛進容器；只有應用不支援時，才存在權限 0600 的 env 檔。** env 檔的值會變成容器的環境變數：應用自己的程序都讀得到（例如 n8n 套件設定 `N8N_BLOCK_ENV_ACCESS_IN_NODE=false`，工作流程的 `$env` 就讀得到），`podman inspect` 也看得到；掛載的 secret 只是一個檔案。

- 清單：`"storage": {"kind": "podman_secret", "name": "<app>-<用途>"}`，不寫 `env`、不需要 `allow_chars`（值原樣保存，只拒絕控制字元）；`restart` 只列掛載這個 secret 的服務。
- 容器（例：n8n 的 `n8n.container`）：
  ```ini
  Secret=n8n-smtp-password,type=mount,target=n8n-smtp-password
  Environment=N8N_SMTP_PASS_FILE=/run/secrets/n8n-smtp-password
  ```
- Quadlet 的 `Secret=` 一定要找得到 secret，而 podman secret 不能是空的：`install.sh` 在 secret 不存在時建立一個隨機的「佔位」secret，加上標籤 `io.woowtech.placeholder=true`：
  ```bash
  podman secret exists n8n-smtp-password || head -c 32 /dev/urandom | base64 | podman secret create \
    --label io.woowtech.app=n8n --label io.woowtech.placeholder=true n8n-smtp-password - >/dev/null
  ```
- 引擎：`get` 把佔位 secret 當成「未設定」；設定新值時以 `podman secret create --replace` 從 stdin 寫入（不帶佔位標籤）；清除（`clear`）時**不會刪除** secret，而是換成新的隨機佔位值，`Secret=` 永遠找得到。只看 secret 的標籤，從不讀它的值。
6. 一次性維護動作（`actions`）寫成套件裡的腳本（例如 `scripts/clear-redis.sh`），引擎在背景以固定參數執行，不經過 shell 字串。
7. 提供文件：`docs.guide`（繁中說明，可直接用 README）與 `docs.changelog`（CHANGELOG.md）；版本來源 `version`（`VERSION` 檔、CHANGELOG 第一個版本標題、Quadlet 映像標籤或 `git describe`）。
8. 套件 CI 至少跑一次「全新家目錄」的讀取，確認清單通過引擎驗證：
   ```bash
   home=$(mktemp -d) && mkdir -p "$home/.config/<app>" && cp config/<app>.env.example "$home/.config/<app>/<app>.env"
   HOME=$home python3 -I scripts/settings.py get | tail -n1 | python3 -c 'import json,sys; assert json.load(sys.stdin)["ok"]'
   ```

Cockpit 端（helper 的應用清單、通用表單頁）是另一個工作項目；套件先採用不影響現有頁面。

## config/settings.json

最外層：

| 鍵 | 必填 | 說明 |
| --- | --- | --- |
| `schema` | ✓ | 固定 `2`。 |
| `app` | ✓ | 套件 id（小寫英數與 `-`）：`~/.config/<app>/package-dir`、狀態資料夾 `~/.local/state/<app>/`、背景服務 `<app>-settings-apply.service`。 |
| `title` |  | 顯示名稱，預設同 `app`。 |
| `env_file` | ✓ | 主要 env 檔，家目錄相對路徑，必須在 `.config/<資料夾>/` 底下，例如 `.config/n8n/n8n.env`。不存在時一律回 `not-installed`。 |
| `quadlet_app` |  | quadlet-lib 的 app 名稱（預設同 `app`），用來判斷「已安裝」（`~/.local/state/woow-quadlet/<名稱>/manifest`）、「安裝程式執行中」（`lock.d`）與待重新啟動的服務（`pending-restart`）。 |
| `version` |  | 版本來源陣列，依序取第一個有值的：`{"file": "VERSION"}`、`{"changelog": "CHANGELOG.md"}`、`{"image_tag": "quadlet/n8n.container"}`、`{"git": "describe"}`。 |
| `docs` |  | `guide`、`changelog`（套件內的 `.md` 相對路徑）、`homepage`（https 網址）。 |
| `units` | 有 runtime 項目或動作要重新啟動時 | 引擎唯一可以 `try-restart` 的服務（`.service`）。不能是範本、使用者工作階段、Podman 本身或引擎自己的服務。主機上沒有載入的（例如 n8n 非佇列模式的 worker）與沒有在執行的（使用者停止的）會略過。 |
| `install` | 有 install 項目時 | `{"argv": ["scripts/install.sh"], "pass_set": false}`。`pass_set` 為 true 時另外傳 `--set KEY=VALUE`（只含變更的 install 項目，從不含密碼）。 |
| `apply_timeout` |  | 背景套用的上限秒數（60–7200，預設 1800），也就是暫時服務的 `RuntimeMaxSec`。 |
| `fields` | ✓ | 設定項目（最多 64 個）。 |
| `actions` |  | 維護動作（最多 16 個）。 |

每個設定項目（`fields[]`）：

| 鍵 | 說明 |
| --- | --- |
| `key` | 項目名稱（小寫英數與 `_`），有 HA 選項就用同一個名字。 |
| `label`、`description` | 繁中標題與說明（說明寫「改了會怎樣、何時生效」）。 |
| `type` | `text`、`password`、`select`、`boolean`、`number`、`url`、`email`、`env_list`。 |
| `apply` | `runtime`：存好值後 `try-restart` `restart` 列出、正在執行的服務（停止中的不會被啟動）。`install`：寫 env 檔後執行安裝程式。`first`：只在第一次安裝時使用，安裝後唯讀。 |
| `env` | 存在 env 檔的鍵；可以是陣列（同一個值寫進多個鍵，讀取看第一個），例如 `["GENERIC_TIMEZONE", "TZ"]`。 |
| `storage` | 預設 `{"kind": "env"}`（`env_list` 預設 `{"kind": "env_block"}`），可加 `file` 指定別的 env 檔；密碼在應用支援 `_FILE`／掛載檔案時用 `{"kind": "podman_secret", "name": "<secret 名稱>"}`（見「秘密怎麼存」）。 |
| `restart` | `runtime` 必填，其他不可填；每個服務都必須列在 `units`。 |
| `default` | 鍵還沒設定時顯示的值，也會照輸入值的規則檢查。`password` 不可有；`boolean` 與必填的 `select` 必須有。 |
| `required` | 不能是空值（`boolean`、`env_list` 不適用）。 |
| `confirm_change` | 變更前要再確認的文字；`apply` 時該項目必須在 `confirm` 裡。 |
| `group` | `app`（預設）或 `advanced`（`env_list` 預設）。 |
| `clearable` | `password` 可用 `clear` 清除。 |
| `options` | `select` 的 `[{value, label}]`。 |
| `min`、`max`、`step`、`integer` | `number`（`integer` 預設 true；`step` 只是頁面提示）。 |
| `minlength`、`maxlength`、`pattern` | 文字長度與 Python 正規表示式（`re.fullmatch`）。 |
| `allow_chars` | 預設拒絕的字元中，這個項目允許哪些（空白、`"`、`'`、`\`、`$`、`` ` ``、`%`）。**只能用在只經由 podman `--env-file` 進容器、從不渲染進 Quadlet `Environment=` 的值**。 |
| `placeholder` | 輸入框的提示文字。 |
| `true_value`、`false_value` | `boolean` 寫進 env 檔的文字（預設 `true`／`false`）。 |
| `schemes` | `url` 允許的 `http`／`https`。 |
| `deny`、`max_items` | `env_list` 不可設定的變數名稱樣式（fnmatch）與筆數上限。引擎 2.0.5 起也拒絕同一個名稱的其他寫法（大小寫、連續底線，見「自訂環境變數名稱的比對」）。 |
| `hocon_prefix` | `env_list`（選用，引擎 2.0.5 起）：應用以 hocon 把哪個前綴開頭的環境變數讀成設定路徑（應用的 `HOCON_ENV_OVERRIDE_PREFIX`，例如 `APP_`）。有填時以設定路徑比對，沒有萬用字元的 `deny` 條目保護該路徑與上層、`X__*` 保護整棵子樹（見「自訂環境變數名稱的比對」）；沒填時與 2.0.4 的清單相容。大寫英數、單一底線分隔、以 `_` 結尾，最多 32 字。 |
| `companions` | 同時寫入的另一個鍵：值不是空的時寫 `if_set`，空的時寫 `if_empty`（`null`＝移除該鍵）。例：n8n 有 SMTP 主機才設 `N8N_EMAIL_MODE=smtp`。 |

維護動作（`actions[]`）：`id`、`label`、`description`、`confirm`（要求 `{"confirm": true}`）、`argv`（套件內腳本，`.sh` 用 bash、`.py` 用 `python3 -I`）、`restart`（腳本成功後 `try-restart`，只重新啟動正在執行的）、`timeout`（秒，預設 600）、`available_when`（`{"env": 鍵, "in": [值…], "default": 鍵不存在時的值, "note": 不能用時的說明}`）、`group`。

## 協定（Cockpit helper ↔ 套件）

### 啟動

helper 以應用擁有者執行（`runuser -u <owner> -- env XDG_RUNTIME_DIR=… DBUS_SESSION_BUS_ADDRESS=… HOME=…`，固定 PATH），讀 `~/.config/<app>/package-dir`，執行 `/usr/bin/python3 -I <套件目錄>/scripts/settings.py <動作>`。這段沿用 PR #30 的 `SETTINGS_LAUNCHER`；結束碼 **3** 保留給「套件沒有 scripts/settings.py」，引擎與薄殼從不使用。

每次呼叫都在 root 建立的暫時 scope 裡（`systemd-run --scope`，擁有者的 `user-<uid>.slice`，記憶體 256 MiB、程序數與執行時間上限；同一個擁有者最多 3 個呼叫同時執行）。呼叫逾時、輸出過多、留下的程序占著輸出或被中止時，scope 裡的程序全部被結束；正常結束時 helper 不殺留下的程序（擁有者第一個 podman 指令啟動的 rootless pause 程序可能就在裡面），只取消時間上限，它們仍受記憶體與程序數上限。所以 `get`／`apply`／`action`／`doc` 不能依賴留下的程序：背景作業一律交給 `systemd-run --user`（引擎的 `<app>-settings-apply.service`），它由使用者的 systemd 啟動，不在這個 scope 裡。`apply`／`action` 要在 90 秒內回覆，否則被中止、結果未確認（helper 回 `unconfirmed`）。helper 只讀最後一行之前最多 256 KiB（`doc` 2 MiB）的輸出，`get`／`doc` 的標準輸入是 `/dev/null`。重新執行時頁面送出它顯示的作業 id，helper 先以 `get` 的 `apply.id` 確認最後一次作業仍是那一次，再把不含 id 的 `{}`／`{"confirm": true}` 交給套件（見 [docs/services.md](../docs/services.md)）。

| 動作 | stdin | 成功時（exit 0） |
| --- | --- | --- |
| `get` | 不讀 | 見下方 |
| `apply` | 一個 JSON 物件（≤ 64 KiB）：`{"set": {key: 值}, "clear": [key], "confirm": [key]}`；`{}`＝重新執行上次失敗或中斷的背景作業（設定或維護動作），那次作業有要確認的事時改送 `{"confirm": true}`（見「重新套用」） | `{"ok": true, "started": true, "id", "changes": [key], "install": bool, "restart": [unit]}`；只是存值（例如安裝前的 first 項目）時 `started` 為 false；`{}` 的回覆另有 `"again": true`（重跑維護動作時是 `"action"`） |
| `action <id>` | 一個 JSON 物件：`{"confirm": true}`（沒有確認文字的動作也要送 `{}`，不能不送） | `{"ok": true, "started": true, "id", "action"}` |
| `doc guide` ／ `doc changelog` | 不讀 | `{"ok": true, "doc", "path", "markdown", "truncated"}`（markdown 最多 256 KiB，超過時在行尾截斷） |
| `run` | 不讀 | 內部用：由 `systemd-run` 啟動的背景作業 |

拒絕時 exit 1：`{"ok": false, "code", "field"?, "error"}`（`error` 是可以直接顯示的繁中句子）；命令列錯誤 exit 2、`code: "usage"`。不論成功失敗，stdout 只有一行 JSON。

`apply` 與 `action` 的 stdin 是終端機時直接拒絕，不會卡住等待；helper 一定要送內容（PR #30 的 `get` 沒有送 stdin，引擎在 `get`／`doc` 也從不讀）。`doc` 的輸出經 JSON 跳脫後可能超過 256 KiB，helper 對 `doc` 的輸出上限請至少放寬到 1 MiB。

### get

```json
{"ok": true, "schema": 2, "engine": "2.0.5", "app": "n8n", "title": "n8n", "package_version": "2.43.6",
 "installed": true,
 "fields": [{"key": "smtp_password", "label": "SMTP 密碼", "description": "…", "type": "password", "group": "app",
             "apply": "runtime", "required": false, "readonly": false, "maxlength": 1024, "clearable": true,
             "restart": ["n8n.service"]}, …],
 "values": {"timezone": "Asia/Taipei", "smtp_port": 465, "smtp_ssl": true, "smtp_password": {"set": true},
            "env_vars": [{"name": "N8N_DEFAULT_LOCALE", "value": "zh-TW"}]},
 "problems": {"smtp_ssl": "not-a-boolean"},
 "actions": [{"id": "clear-redis", "label": "清除 Redis 快取", "description": "…", "group": "app", "confirm": "…",
              "available": false, "note": "只在佇列模式（EXECUTIONS_MODE=queue）提供。"}],
 "apply": {"state": "failed", "id": "20261209-101500-4242", "kind": "settings", "changes": ["timezone"],
           "install": true, "restart": [], "requested_at": "2026-12-09T10:15:00+0800", "finished_at": "…",
           "code": "install-failed", "exit_code": 3, "error": "…", "log_tail": ["…"]},
 "docs": {"guide": "README.zh-TW.md", "changelog": "CHANGELOG.md", "homepage": "https://github.com/WOOWTECH/Woow_podman_n8n"},
 "pending_restart": ["n8n.service"]}
```

- `values`：密碼永遠只有 `{"set": true|false}`（podman 回答 secret 不存在（`no such secret`），或是佔位值時為 false；podman 失敗、逾時或回答看不懂時也是 false，但 `problems` 一定標 `secret-unknown`，頁面要顯示「無法確認」，不能當成未設定）；鍵沒設定時給 `default`；`env_list` 的值會顯示（與 HA 相同，說明裡要提醒不要放金鑰）。
- `problems`：env 檔裡現有的值有問題（`not-an-option`、`not-a-number`、`not-a-boolean`、`invalid-value`、`inconsistent`、`env-block-invalid`、`secret-unknown`），頁面照原值顯示並提示，使用者沒動的項目不會被改寫。
- `readonly`：`first` 項目在套件安裝後為 true。
- `apply.state`：`idle`、`queued`、`running`（附最後 12 行紀錄）、`succeeded`、`failed`（附最後 40 行紀錄）、`interrupted`（背景服務已不在，例如重新開機）。時間格式 `2026-12-09T10:15:00+0800`（與 PR #30 相同）。
- `pending_restart`：quadlet-lib 記錄還沒重新啟動的服務（例如 `install.sh --no-start` 之後）。2.0.8 起不列主機上沒有、套件也沒有安裝它的檔案的服務（例如 n8n 非佇列模式的 `n8n-worker-runners.service`），也不列 `Type=oneshot` 且 `RemainAfterExit=no` 的服務（計時器執行的工作，例如備份：下次執行就讀到新的服務檔，沒有東西要重新啟動）；`RemainAfterExit=yes` 的 oneshot（Quadlet 的 -volume／-network／-image 服務、佈建服務）照列，quadlet-lib 會重新啟動它們；systemd 答不出狀態的服務照列。對應安裝檔時也認 `.pod`、`.build`。這個欄位只影響頁面顯示，不影響套用時重新啟動哪些服務。

### apply 的規則

- 只送有變更的項目；送來的值與現值相同就不算變更，全部相同回 `no-change`。密碼送空字串＝不變更；要清除用 `clear`（只限 `clearable`）。
- 值的檢查依 `type`、`min`／`max`、`minlength`／`maxlength`、`pattern`、`options`。數字的絕對值最多 2^53（頁面以 JavaScript 數字處理，超過就不精確），更大的一律 `out-of-range`，從不轉換；清單的 `min`／`max`／`step`／`default` 同樣受限。env 檔裡超過 64 個字元或含非 ASCII 字元的數字直接回報 `not-a-number`，`get` 不會因此失敗。文字值（含 `env_list` 的名稱與值）先去掉前後空白；密碼照原樣保存，前後有空白就拒絕。另外一律拒絕：換行與控制字元、不可見的格式字元（例如雙向控制字元）、空白後緊接 `#`（會被當成註解）、以引號開頭、以反斜線結尾。預設再拒絕空白、`"`、`'`、`\`、`$`、`` ` ``、`%`（會破壞 Quadlet／systemd 的 `Environment=` 渲染），除非項目的 `allow_chars` 允許。存成 podman secret 的密碼只拒絕控制與格式字元。拒絕訊息從不引用密碼內容。
- `confirm_change` 項目有變更時必須列在 `confirm`；`first` 項目在安裝後拒絕（`first-only`）。
- 先檢查完整個請求才有副作用：所有值、`clear`、`confirm`、`first`，以及每個要改寫的 env 檔在儲存時會檢查的事（資料夾不是符號連結且屬於這個帳號、檔案不是符號連結、讀取後沒有被改過）。這些檢查不通過時什麼都沒改，訊息以「沒有做任何變更：」開頭。
- 先存 podman secret（`podman secret create --replace --label io.woowtech.app=<app> <名稱> -`，值從 stdin），再原子性改寫 env 檔，然後以暫時服務在背景套用：
  ```
  systemd-run --user --quiet --collect --unit=<app>-settings-apply.service --property=RuntimeMaxSec=<apply_timeout> \
    --description="Apply <app> settings (<id>)" -- /usr/bin/python3 -I <套件>/scripts/lib/woow_app_settings.py run
  ```
  背景作業：有 install 項目就先執行安裝程式；再對 runtime 項目宣告、主機上已載入且**正在執行**的服務做 `systemctl --user try-restart`（維護動作的 `restart` 清單也一樣），並確認沒有進入 failed；2.0.8 起之後再觀察 15 秒（見下方「重新啟動後才停止」）。使用者停止的應用不會被啟動（引擎從不 `start`／`restart`），下次啟動時才讀到新值。同一次套用同時有 install 與 runtime 項目時，順序固定是「安裝程式 → try-restart runtime 服務」；安裝程式自己也可能重新啟動同一個服務，所以這種少見情況下服務會重新啟動兩次，這是接受的取捨。
- 背景作業執行安裝程式與維護動作時，環境變數 `WOOW_SETTINGS_CHANGES` 是這次作業處理的設定鍵，以逗號分隔（例如 `login_server,hostname`；維護動作為空字串）。套件的安裝包裝可以據此決定額外參數，例如 Tailscale 只在身分欄位（已列在 `confirm` 而通過檢查）有變更時才加 `--allow-identity-change`。這個值只來自已通過驗證的變更，不要拿它當權限依據之外的用途，也不要用它重新讀取值（值一律從 env 檔或 secret 讀）。
- 無法啟動背景作業時（`start-failed`）新值已經存好，`{}` 可以再試。
- 已經存好一部分之後才失敗時（例如 secret 已寫入，env 檔卻在這期間被別的程式改了；或第二個 secret、第二個 env 檔寫入失敗），回 `partial`：訊息逐項說明哪些已保存、哪些沒有保存與原因。已保存的部分若需要重新啟動服務或執行安裝程式，會記成一次失敗的背景作業（`apply.code` 為 `partial`），按「重新套用」（`{}`）就會生效；沒有保存的項目要重新輸入。

### 重新套用（`{}`）

`{}` 依上次失敗或中斷作業記錄的計畫再執行一次（設定作業的值已經存好）。那次作業原本要確認的事會**再問一次**，不沿用第一次的確認：計畫裡有 `confirm_change` 項目時要送 `{"confirm": true}`（或在 `confirm` 列出這些項目），重跑有 `confirm` 的維護動作時要送 `{"confirm": true}`；否則回 `confirm-required`（`field` 指出項目，`error` 附上確認文字）。頁面的「重新套用」／「再執行一次」對話框要顯示同樣的確認文字，使用者按確定後才送 `{"confirm": true}`。`confirm: true` 只能用在重新套用，和 `set`／`clear` 一起送時回 `input`。

### 錯誤碼

| code | 意思 |
| --- | --- |
| `input` | stdin 不是單一 JSON 物件、超過 64 KiB、有多餘的鍵或格式不對 |
| `unknown-field` ／ `unknown-action` | 沒有這個設定項目／維護動作 |
| `type`、`required`、`too-long`、`too-short`、`out-of-range`、`not-an-integer`、`not-an-option`、`pattern`、`url-invalid`、`email-invalid` | 值不符合規則（`field` 指出項目） |
| `unsafe-chars` ／ `control-chars` | 會破壞 env 檔或服務單元的字元 |
| `env-name`、`env-duplicate`、`env-reserved`、`env-too-many` | 自訂環境變數的名稱不合法（systemd 的 `EnvironmentFile=` 不接受的名稱）、重複、由套件管理（含同一個名稱的其他寫法）、太多筆 |
| `not-clearable`、`first-only`、`confirm-required` | 不能清除、只在第一次安裝時使用、需要再次確認（重新套用時也會再問） |
| `partial` | 已保存一部分後才失敗：訊息說明哪些已保存、哪些沒有 |
| `no-change` | 沒有變更／沒有可重新套用的作業 |
| `busy` | 另一個套用正在進行、背景服務還在執行，或套件的安裝／升級程式正在執行（quadlet-lib 的鎖） |
| `unavailable` | 維護動作在目前的設定下不能用 |
| `not-installed` | 找不到主要 env 檔 |
| `secret-failed`、`start-failed`、`systemd-unavailable` | podman secret、systemd-run、systemctl 出錯（`secret-failed` 也包括 podman 無法確認 secret 狀態時的 `clear`） |
| `doc-missing` | 套件沒有這份文件 |
| `manifest-invalid`、`engine-misplaced`、`engine-missing` | 套件本身有問題（清單有誤、引擎位置不對或缺少） |
| `symlink`、`not-a-file`、`too-large`、`env-file-invalid`、`env-file-owner`、`env-file-changed`、`state-dir` | 檔案是符號連結、不是一般檔案、太大（env 檔 1 MiB、清單 256 KiB）、格式錯誤、不屬於這個帳號、套用期間被別的程式改了 |
| `failed`、`no-request` | 其他錯誤；`run` 沒有等待中的作業 |

背景作業失敗時的 `apply.code`：`install-failed`、`action-failed`、`restart-failed`、`timeout`、`start-failed`、`unknown-action`、`partial`（只保存了一部分，見上方）、`failed`（`exit_code` 是腳本的結束碼）。狀態檔裡型別不對的欄位一律略過，看不懂的狀態當成 `idle`。

## 安全規則

- 引擎只以應用擁有者身分執行；root 的 helper 不讀寫擁有者家目錄裡的檔案，也不執行套件程式。
- 秘密只從 stdin 進來：不出現在命令列參數、環境變數、狀態檔、紀錄或 `get` 的輸出。podman secret 的值經由 `podman secret create … -` 的 stdin；引擎從不讀回 secret 的值，也從不刪除 secret（清除＝換成佔位值）。應用支援時優先用 podman secret＋`_FILE`／掛載檔案，env 檔（0600）只給不支援的應用。
- env 檔維持 0600，以「暫存檔 → fsync → rename」原子性改寫；保留註解、不認得的行與順序，只改設定到的鍵（重複的鍵只留第一個位置，與 quadlet-lib 的 `ql_env_set` 相同）；拒絕符號連結、不屬於這個帳號的檔案，以及讀取後被別的程式改過的檔案。
- `env_list` 只寫在檔尾的受管理區塊（`# BEGIN woow-app-settings <key>` … `# END woow-app-settings <key>`），不能設定其他項目、companions、`deny`、`PATH`／`HOME`／`LD_*`，也不能設定區塊外已經有的鍵；大小寫或連續底線不同的寫法也算同一個名稱（引擎 2.0.5）。名稱只能是 systemd `EnvironmentFile=` 接受的名稱。
- 只對清單宣告、主機上已載入且正在執行的服務做 `try-restart`；從不 `start`（停止的應用維持停止），也從不動工作階段、Podman 或引擎自己的服務。
- 腳本以固定參數執行（`.sh` 用 bash），不經過 shell 字串，工作目錄是套件目錄；逾時會結束整個行程群組。
- 文件只讀套件內的一般檔案（不跟隨符號連結），最多 256 KiB；頁面必須以純文字（textContent）呈現，不能當 HTML。
- 同一時間只有一個套用：`~/.local/state/<app>/settings.lock`，加上背景服務名稱本身，以及 quadlet-lib 的安裝鎖。
- 狀態檔 `~/.local/state/<app>/settings-apply.json`、紀錄 `settings-apply.log`、交接檔 `settings-request.json` 都是 0600（資料夾 0700），只記項目名稱、服務名稱與動作 id，從不記值。

## 測試

本 repo：`python3 -m unittest tests.test_app_settings`（CI 的 `unittest discover` 會一起跑）。以假的套件目錄（薄殼＋引擎複本＋清單＋假腳本）與假的 `systemctl`、`systemd-run`、`podman`、`git`（PATH 上的替身）測試清單驗證、env 檔保留註解與順序、秘密遮蔽、型別檢查與注入字元、`confirm_change`、`first`、背景服務的命令列、`{}` 重新執行、中斷、動作、文件上限、結束碼與 JSON 形狀；數字上限、podman 失敗與 secret 不存在的區別、寫入前的完整檢查與部分保存、重新套用時再確認；`VERSIONS` 必須登記目前引擎的 SHA-256；自訂環境變數名稱的正規化（大小寫、重複與結尾底線、前綴、HOCON 路徑的上層與下層），以及以 git 歷史裡的引擎 2.0.4 對照：2.0.4 的清單驗證結果相同、2.0.4 拒絕的名稱照舊拒絕（同樣的錯誤碼與訊息），新增的拒絕都只是這些名稱的其他寫法。`scripts/check_source.py` 另檢查這個資料夾沒有 shell 呼叫、兩個範例清單通過引擎驗證。

套件端：釘住引擎 SHA-256、全新家目錄的 `get`，以及（有實機時）改一個 runtime 項目後確認 env 檔內容與權限、只有宣告且正在執行的服務重新啟動、停止中的應用沒有被啟動、應用確實套用新值。

### 綁定重新執行的作業（引擎 2.0.3）

重新執行可送 `{"id": "先前顯示的作業 id"}`，需要確認時送 `{"id": "…", "confirm": true}`。引擎持有設定鎖時重新讀取最後一次作業；id 不符或狀態不是 failed／interrupted 時回 `stale-run`，不啟動動作。id 不能和 set／clear 一起送。不帶 id 的舊式重新執行仍可用，無法保證綁定；呼叫端必須確認引擎支援後才依賴此保護。Cockpit helper 也必須透傳 id，舊版 helper 會移除它。

### systemd 狀態確認（引擎 2.0.4）

設定鎖內以 `systemctl --user show` 檢查背景服務的載入與執行狀態。服務不存在或確定已停止才允許繼續；執行中與啟停轉換中的服務回 `busy`。無法連線、逾時或狀態無法辨識時回 `systemd-unavailable`，在寫入 env、secret 或作業檔之前停止。狀態讀取失敗時不把執行中的作業推定為中斷。

### 自訂環境變數名稱的比對（引擎 2.0.5）

引擎拿 `env_list` 的名稱比對 `deny`、其他項目與 companions 的鍵、區塊外已有的鍵。有些應用讀名稱的方式比較寬：以 hocon 讀環境變數覆寫的應用（hocon 0.44.0，前綴由應用以 `HOCON_ENV_OVERRIDE_PREFIX` 指定）把前綴開頭的名稱當成設定路徑：前綴之後轉成小寫、以 `__` 分段、丟掉空的段落。大小寫不同或 `__` 數量不同的寫法，對它是同一個設定。2.0.5 讓這些寫法也算同一個名稱。

除了照打的比對，2.0.5 也比對**正規形式**（`env_canonical`）：轉成大寫，以 `__` 分段並丟掉空的段落，再以 `__` 接回；`deny` 的樣式也轉成同樣的形式。以 `deny` 有 `APP_A__B__*` 與 `DIRECT_URL` 為例：

| 名稱 | 正規形式 | 2.0.5 |
| --- | --- | --- |
| `APP_A__B__C`、`app_a__b__c`、`APP_A____B__C` | `APP_A__B__C` | 拒絕 |
| `DIRECT_URL`、`direct_url`、`DIRECT_URL__`、`__DIRECT_URL` | `DIRECT_URL` | 拒絕 |
| `APP_A___B__C`（三個底線） | `APP_A___B__C`：HOCON 讀成 `a._b.c`，是另一個路徑 | 接受 |
| `APP_A__C`、`HTTPS_PROXY`、`http_proxy` | 沒有對應的保護名稱 | 接受 |

拒絕的錯誤碼是 `env-reserved`：照打就符合保護名稱時，訊息與 2.0.4 相同；其他寫法的訊息說明「是同一個設定」。同一份清單裡 `FOO` 與 `foo` 仍是兩個變數（多數應用分大小寫）。大小寫的比對對所有應用都生效，包括分大小寫的應用，沒有關閉的選項：`deny` 有 `PORT` 時，`port`、`Port` 也不能設定。

**`hocon_prefix`（選用）**：應用以 hocon 讀環境變數時，清單要填應用的前綴（例如 `"hocon_prefix": "APP_"`）才有完整的設定路徑比對；沒填時只有上面的正規形式比對。有填時，以這個前綴開頭的名稱以 HOCON 路徑比對：

- 前綴後面緊接的空段落也丟掉：`APP___A__B` 與 `APP_A__B` 是同一個路徑 `a.b`。
- `X` 和 `X__` 是同一個路徑。
- HOCON 的值可以是整個物件，設定上層會連下層一起蓋掉，所以受保護路徑的上層也拒絕。

有 `hocon_prefix` 時，各種保護名稱的範圍：

| 保護名稱 | 拒絕（各種寫法） | 仍可設定 |
| --- | --- | --- |
| `deny` 沒有萬用字元的條目，例如 `APP_A__B` | 這個路徑與它的上層：`APP_A__B`、`app_a__b__`、`APP_A` | 它的下層與同層：`APP_A__B__X`、`APP_A__B__X__Y`、`APP_A__C` |
| `deny` 以 `__*` 結尾的條目，例如 `APP_A__B__*` | 整棵子樹、它的根與上層：`APP_A__B__X`、`APP_A__B`、`APP_A` | 同層：`APP_A__C`、`APP_A__BX` |
| `deny` 萬用字元在段落裡，例如 `APP_A__B_*` | 符合的名稱（照打也符合 `APP_A__B__X`），以及它們的上層：`APP_A__B_X`、`APP_A__B`、`APP_A` | `APP_A__C`、`APP_A__BX` |
| 其他項目與 companions 的鍵、區塊外的鍵（套件寫的值），例如 `APP_LOG__LEVEL` | 這個路徑、它的上層與下層：`APP_LOG`、`APP_LOG__LEVEL__X` | `APP_LOG__FORMAT` |

沒有萬用字元的 `deny` 條目只擋「以物件值整個指定這個路徑或它的上層」，不擋下層的個別設定；要保護整棵子樹，請寫 `X__*`（它同時擋 `X` 本身與上層）。受保護路徑的上層會自動拒絕，不必另外列；另外列出上層的精確名稱（例如同時列 `APP_A` 與 `APP_A__B__*`）也不會擋到 `APP_A` 底下其他的設定。

萬用字元不要用來代表段落之間的 `__`，或兩個 `__` 之間的一整個段落（例如 `APP_A__*__B`，或讓 `?` 代表底線）：這種樣式只比對照打的寫法，同一路徑的其他寫法（`APP_A__B`）比對不到。子樹請用結尾的 `__*`，其他萬用字元放在段落之內（`APP_A__B_*`、`*_TOKEN`）。

有 `hocon_prefix` 時，同一份清單裡同一個路徑的兩種寫法（例如 `APP_M__X` 與 `APP_m____x__`）回 `env-duplicate`。前綴的大小寫一律忽略（hocon 比對前綴時分大小寫，所以這只會多拒絕）。

名稱比對的限制：引擎不知道應用自己的別名，例如 HOCON 結構裡的欄位別名，或應用的啟動腳本另外讀、再改寫成設定路徑的名稱；這些要由套件在 `deny` 明確列出（列出的名稱也會比對其他寫法）。只靠前導萬用字元保護的名稱（例如 `*_TOKEN`）沒有固定的路徑，引擎擋不到「從它的上層以物件值設定」；這類設定要以精確條目或 `X__*` 列出它所在的路徑。

**相容性**：

- 2.0.4 的 `config/settings.json` 不用改就能用 2.0.5，驗證結果相同。照打就符合保護名稱的名稱，拒絕的錯誤碼與訊息都不變。新拒絕的只有這幾類：保護名稱（`deny` 條目、其他項目與 companions 的鍵、區塊外的鍵）的大小寫寫法；前後或中間多了 `__` 的寫法；有 `hocon_prefix` 時，另外加上前綴後的空段落、`X__`、受保護路徑的上層，以及套件所寫的鍵的下層。
- 已存好的清單若含有新拒絕的名稱，`get` 照常顯示，下次儲存這份清單時回 `env-reserved` 並指出名稱，刪掉那一筆即可。
- 用了 `hocon_prefix` 的清單需要 2.0.5 以上：較舊的引擎以 `manifest-invalid` 拒絕整份清單（設定頁不能用，不會略過這個鍵），所以引擎檔、`VERSIONS` 的雜湊與清單要在同一個套件提交裡一起更新。
- Cockpit helper 對 2.0.5 的處理與 2.0.4 相同（指定作業的重新套用，見 `services/service-manager.py` 的 `BOUND_REPLAY_ENGINES`）；只認 2.0.3、2.0.4 的較舊 Cockpit 不會為 2.0.5 的套件做指定作業的重新套用，所以套件改用 2.0.5 之前，先發布支援 2.0.5 的 Cockpit。

### 首次安裝欄位的保護（引擎 2.0.6）

標記檔已存在、格式異常或無法確認時，設定頁和儲存端都會鎖定 `apply: first` 欄位。
若安裝清單遺失，環境檔旁仍有 `package-dir`，也會鎖定。只有兩個標記都不存在時才允許首次填寫。
兩者都遺失時無法區分既有安裝與全新安裝。應先核對原機安裝記錄，避免把遺失的標記當成變更網段的依據。
這項保護不會啟動服務，也不會改寫既有的安裝標記。
Cockpit helper 從 2026.12.22.1 起接受 2.0.6 做指定作業的重新套用，處理與 2.0.5 相同；較舊的 Cockpit 對 2.0.6 的套件回 `replay-unsupported`，所以裝置先更新 Cockpit，再更新改用 2.0.6 的套件。

### 失敗後自動回退與密碼的第一次建立（引擎 2.0.7）

- **密碼第一次建立**：podman 4.9（Ubuntu 24.04）對還不存在的 secret 拒絕 `podman secret create --replace`（"no secret data with ID"，結束碼 125），2.0.6 以前因此存不進第一次設定的密碼（例如 Headscale 全新安裝後的 ngrok Authtoken）。2.0.7 先查 secret 是否存在，只有已存在時才加 `--replace`，和 quadlet-lib 的 `ql_secret_ensure` 相同；第一種寫法失敗時依錯誤訊息再試另一種。
- **失敗後自動回退**：儲存時引擎先把會改到的 env 檔留一份 0600 的副本。背景作業失敗（安裝程式結束碼非 0，或 `try-restart` 後服務沒有起來）時，只把這次變更的欄位對應的 env 鍵改回副本裡的值（其他鍵維持現狀，安裝程式可能寫過），再以舊值重跑安裝程式（`install` 欄位），或對 `runtime` 欄位 `reset-failed` 後重新啟動被那次 `try-restart` 停下或失敗的服務。作業狀態記 `rolled_back` 與 `kept`；頁面顯示「已回退」。podman secret 不會改回（引擎從不讀 secret 的值），這些欄位列在 `kept`，訊息寫明密碼維持這次的變更。回退本身也失敗時，env 檔寫回這次的新值，讓設定檔、作業紀錄與「重新套用」三者一致。
- 已回退的作業不能「重新套用」（引擎拒絕，頁面也不提供）；副本在作業結束後刪除。重新套用與維護動作不留副本，不會回退。
- 限制（2.0.7）：服務在 `try-restart` 回報成功之後才當掉時，引擎看不到，不會回退（2.0.6 也一樣）。2.0.8 處理，見下一節。
- Cockpit helper 從 2026.12.25.1 起接受 2.0.7 做指定作業的重新套用；較舊的 Cockpit 對 2.0.7 的套件回 `replay-unsupported`，所以裝置先更新 Cockpit，再更新改用 2.0.7 的套件。

### 重新啟動後才停止、等待重新啟動的提示（引擎 2.0.8）

- **重新啟動後才停止**：Podman Quadlet 的服務在容器一啟動就算 active，`systemctl try-restart` 因此回報成功；應用若讀到新設定隨即結束（`Restart=` 讓它反覆重新啟動），2.0.7 看不到。2.0.8 在 `try-restart` 成功後再觀察 15 秒（不超過作業期限），每秒讀一次 `ActiveState`、`SubState`、`NRestarts`：服務停止（inactive、deactivating、failed）、進入 `auto-restart`，或 `NRestarts` 比剛重新啟動時多，就當作重新啟動失敗（`restart-failed`），照上一節回退；回退時這些服務一律 `reset-failed` 後 `restart`，之後同樣觀察。systemd 沒有回報 `NRestarts` 的服務不觀察（紀錄寫 `cannot watch`）。每次有服務重新啟動的套用因此多花約 15 秒；啟動超過 15 秒才失敗的應用仍看不到。
- **等待重新啟動的提示**：見上方 `pending_restart`。只影響 `get` 的回答與頁面提示，不改 quadlet-lib 的 `pending-restart` 檔。
- **回退紀錄的用字**：被觀察到停止的服務，紀錄寫「stopped or failed after this run's restart」；這次有改到密碼（podman secret）而回退後服務仍起不來時，訊息寫「改回套用前的設定（密碼除外）後…仍無法啟動」，因為密碼本來就不會改回。
- Cockpit helper 從 2026.12.27.1 起接受 2.0.8 做指定作業的重新套用（重新套用與鎖的程式和 2.0.7 相同）；較舊的 Cockpit 對 2.0.8 的套件回 `replay-unsupported`，所以裝置先更新 Cockpit，再更新改用 2.0.8 的套件。

# 三平台設定規格

`settings.json` 定義 12 個服務的 48 個共同欄位。每個服務依陣列順序顯示，使用 `group` 分類、`label` 命名和 `help` 說明。跨平台配對使用服務和欄位鍵。HA 採用不同名稱時使用 `haKey`。排序與說明是共同設計規格，各服務目前仍用各自的介面實作。

## 設定與相容性

- `profiles.json` 記錄已審查的欄位類型、選項順序、預設、必要性及套用方式。已知差異保留原貌，避免把仍待實作的項目列為通過。公開輸入由 `sources.json` 固定到提交。使用新版來源時要一併檢查差異、更新固定版本及測試。
- `freshTarget` 只適用於全新安裝。值為 auto 的項目代表沿用應用程式的自動模式。舊檔的明確值、空值和缺鍵都必須分開處理。不得透過更新表單預設來改寫既有選項。LiteLLM Podman 的表單預設等於新裝值，並另外對照範例；舊檔缺鍵由套件安裝程式補回原行為，規則在套件測試。LiteLLM 記錄等級三平台都只有 ERROR／WARNING（HA 為小寫）。
- Tailscale 必須有有效的初始節點名稱。既有節點的選填提示只適用於留白沿用有效舊名的情況。Headscale 的兩個網段僅供建立時設定，部署時仍需確認 UI 與引擎版本及安裝標記。變更無關欄位時，不得順帶更換 DNS、裝置身分或憑證。
- 候選範本中的平台定義以逐欄 SHA-256 比對，同時核對必填群組、位置、說明、值域、確認提示及憑證引用。平台對照表由該環境提供，格式為服務名、共同欄名、實際欄名的二層 JSON 物件。機密、正式設定和租戶資料不屬於測試輸入。

## 如何驗證

在倉庫根目錄使用 Python 3.12 與 PyYAML。公開輸入檢查另需要 GitHub CLI 及唯讀權限。

```sh
python3 -IB tests/test_settings_parity.py
python3 -IB app-settings/parity/verify.py --public
python3 -IB app-settings/parity/verify.py --ha pi-agent=../ha/woow_ha_pi_agent --podman litellm=../litellm
python3 -IB app-settings/parity/verify.py --paas ../cloud_app_templates.xml --mapping ../paas-map.json
```

一般 CI 比對 22 個固定的公開套件來源和本倉庫的 Omnigent 介面。平台單元測試使用合成資料。實際 XML 與 HA WoowtechBot 應由能存取對應原始碼的工作環境另行輸入。HA WoowtechBot 的本地檢查只涵蓋標籤和控制項類型。跨倉庫更新時可在發行前直接用候選目錄執行上面的檢查。固定版本通過無法證明各倉庫的最新分支或已安裝系統完全相同。

驗收正式環境時，另外檢查範本資料庫、版本條件、登入後操作、儲存與讀回。需重啟的服務依核可窗口與回復流程操作。

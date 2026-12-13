# NVMeChecker

NVMeChecker 是一支以 C 撰寫的 Linux NVMe 檢查工具，透過 NVMe Admin Command Passthru 查詢控制器與 Namespace 的 Identify 資訊及各類 Log Page，解析 SMART/Health、Persistent Event Log 與 OCP SMART Extended 內容並給出 PASS/WARN/FAIL 健康判定，適合產線檢查與 CI 腳本以結束碼判斷成敗。附 QEMU + Alpine 虛擬環境，無實體 SSD 也能開發與驗證。

## 功能特色

- 讀取 Identify Controller：VID、序號、型號、韌體版本、Namespace 數量（NN），以及 128-bit 的 Total / Unallocated NVM Capacity（以十進位 bytes 與 GiB 完整輸出，不截斷）
- 讀取 Identify Namespace（預設 NSID 1）：Namespace Size、Capacity、Utilization 與 128-bit NVM Capacity，並依 LBA 大小換算容量
- 探測 Supported Log Pages，判斷裝置支援的 Log Page 清單，未支援的 Log Page 會跳過並提示
- **解析 SMART/Health Information（LID `02h`）**：Critical Warning 逐 bit 解讀、Composite Temperature（Kelvin 轉 Celsius）、Available Spare 與門檻、Percentage Used、Data Units Read/Written（128-bit，換算 bytes 與 GiB）、Host Read/Write Commands、Controller Busy Time、Power Cycles、Power On Hours、Unsafe Shutdowns、Media Errors、Error Log Entries，以及溫度感測器與 Thermal Management 統計
- **健康判定 PASS/WARN/FAIL**：依下方門檻表逐項判定並列出觸發原因，判定結果反映在結束碼（PASS `0`、WARN `2`、FAIL `3`），與執行錯誤（`1`）區分
- **解析 Persistent Event Log（LID `0Dh`）**：先讀 header 取得 Total Log Length，再分段取得完整 log；輸出 Log Revision、事件總數（TNEV）、TLL、Generation Number 與快照時的 Power On Hours / Power Cycle Count，並統計各事件類型數量、列出事件的 type、header 長度與 payload 長度（各事件類型的 payload 內容未逐項解碼）
- **解析 OCP SMART/Health Extended（LID `C0h`）**：依 OCP Datacenter NVMe SSD Specification §4.8.6 佈局解碼 Physical Media Units Read/Written、Bad User/System NAND Blocks（raw 與 normalized）、XOR Recovery Count、Uncorrectable Read Error Count、Soft ECC Error Count、End-to-End Correction Counts、System Data % Used、Refresh Counts、User Data Erase Counts、Thermal Throttling Status/Count、PCIe Correctable Error Count、Capacitor Health、Endurance Estimate 等欄位，並檢查 Log Page GUID 是否符合 OCP C0h 定義
- 取得 OCP Telemetry Host-Initiated Log Page（LID `07h`）：僅確認可取得資料，內容為廠商定義的 telemetry 資料區，本工具不解碼
- 錯誤處理：每一步失敗都會印出指出失敗步驟的錯誤訊息，並以結束碼 `1` 退出，方便腳本與 CI 判斷；例外是可選 log page（Supported Log Pages `00h`、Persistent Event Log `0Dh`、OCP SMART Extended `C0h`）被裝置以 SC=`02h`（Invalid Field in Command）拒絕時，視為裝置不支援該頁，以 `[INFO] ... not supported by device (SC=0x02), skipped` 略過，不算執行錯誤，結束碼仍由健康判定決定。SMART（`02h`）取得失敗（含 SC=`02h`）、ioctl 本身失敗與其他狀態碼仍為執行錯誤
- 解析邏輯獨立於 `nvme_parse.c`，以合成 buffer 做單元測試（`make test`），不需 NVMe 硬體即可驗證
- 僅依賴 Linux `nvme_ioctl.h`，以 `make`（gcc）即可建置；附 QEMU 虛擬 NVMe 測試環境腳本（`run.sh`）

### 健康判定門檻

| 條件 | 判定 | 依據 |
|---|---|---|
| Critical Warning 任一 bit 設定 | FAIL | 控制器主動回報嚴重狀況：bit 0 spare 低於門檻、bit 1 溫度超限、bit 2 可靠性降級、bit 3 唯讀模式、bit 4 揮發性備份失效、bit 5 Persistent Memory Region 異常；保留 bit 設定亦視為 FAIL |
| Available Spare < Available Spare Threshold | FAIL | 門檻由廠商設定，低於門檻代表備用區塊即將耗盡（與 Critical Warning bit 0 對應） |
| Composite Temperature > 85°C | FAIL | 經驗門檻：多數裝置的 WCTEMP 約 70–85°C、CCTEMP 約 85–95°C，超過 85°C 已達或超過常見警告線 |
| Available Spare 在門檻上方 10 個百分點以內 | WARN | 提前預警，避免直接跨入 FAIL |
| Percentage Used ≥ 100 | WARN | 廠商額定耐久估計已耗盡；規格允許超過 100 且裝置可能仍可運作，故為 WARN（規劃更換）而非 FAIL |
| Percentage Used ≥ 90 | WARN | 接近額定耐久的早期預警 |
| Media and Data Integrity Errors > 0 | WARN | 終身累計計數器、不會重置，非零代表曾發生完整性事件但不必然是當下故障；進行中的可靠性降級由 Critical Warning bit 2 以 FAIL 表示 |
| Composite Temperature > 70°C | WARN | 經驗門檻：常見 NVMe 工作溫度上限約 70°C |
| Composite Temperature 未回報（0 K） | WARN | 無法驗證熱狀態 |

溫度門檻為經驗值而非規格值；若裝置在 Identify Controller 回報 WCTEMP/CCTEMP，以該裝置數值為準更佳，本工具目前使用固定門檻並在輸出中明示。FAIL 優先於 WARN：任一 FAIL 條件成立即判定 FAIL，同時仍列出所有 WARN 原因。

Available Spare 與其門檻皆回報 0% 時，視為裝置未回報此欄位（部分裝置與模擬器會留下 0/0），上表兩條 spare 規則都略過，輸出會標示 `Available Spare: not reported`；spare 為 0% 但門檻非零時仍 FAIL，Critical Warning bit 0 亦獨立判定 FAIL，不受此略過影響。

## 前置需求

- 作業系統：Linux
- GCC（支援 C11；128-bit 欄位計算使用 GCC/Clang 的 `unsigned __int128`，需 64-bit 目標平台）與 Linux kernel headers（`linux/nvme_ioctl.h`）
- 權限：需 root/sudo 才能開啟 NVMe 裝置檔案
- 硬體：NVMe SSD；無實體裝置時可用 `run.sh` 的 QEMU + Alpine 虛擬環境替代。單元測試（`make test`）不需要硬體與 root

## 建置 / 安裝

```bash
make
```

或直接以 gcc 建置：

```bash
gcc -Wall -Wextra -std=c11 -O2 -o nvme_checker main.c nvme_parse.c
```

## 使用方式

```bash
sudo ./nvme_checker /dev/nvme0n1 00:03.0
```

參數說明：

- 第 1 個參數：NVMe 裝置路徑，例如 `/dev/nvme0n1`（`run.sh` 範例用法）或 `/dev/nvme0`
- 第 2 個參數：PCI BDF，例如 `00:03.0`。目前僅供資訊顯示、保留未來用途，程式不以 BDF 選裝置

結束碼對照表：

| 結束碼 | 意義 |
|---|---|
| `0` | 健康判定 PASS，全部檢查完成 |
| `1` | 執行錯誤：參數錯誤、開裝置失敗、命令失敗（可選 log page 回 SC=`02h` 的不支援略過除外，見上），或 SMART 不可用導致無法判定（檢查不完整） |
| `2` | 健康判定 WARN |
| `3` | 健康判定 FAIL |

執行錯誤優先於健康判定：只要任一檢查步驟失敗就回傳 `1`，即使 SMART 已得出判定。

## 輸出範例

以下為**合成資料範例**：以手寫的合成 Log Page buffer 執行 `make demo` 得到的真實程式輸出（數值為示範用合成資料，非實體裝置量測）。實際執行時，SMART、PEL、OCP 三段輸出前方還會有 Identify 資訊與各命令的成功訊息，格式相同。

```
=== Synthetic demo data (hand-built buffers, not a real drive) ===
[INFO] --- SMART/Health Information (LID 02h) ---
[INFO] Critical Warning: 0x00
[INFO] Composite Temperature: 40 C (313 K)
[INFO] Available Spare: 100% (threshold 10%)
[INFO] Percentage Used: 12%
[INFO] Data Units Read: 2500000
[INFO] Data Read (Data Units x 512000): 1280000000000 bytes (~1192.09 GiB)
[INFO] Data Units Written: 2000000
[INFO] Data Written (Data Units x 512000): 1024000000000 bytes (~953.67 GiB)
[INFO] Host Read Commands: 987654321
[INFO] Host Write Commands: 123456789
[INFO] Controller Busy Time (minutes): 43210
[INFO] Power Cycles: 321
[INFO] Power On Hours: 8765
[INFO] Unsafe Shutdowns: 7
[INFO] Media and Data Integrity Errors: 0
[INFO] Number of Error Information Log Entries: 0
[INFO] Warning Temperature Time: 0 minutes
[INFO] Critical Temperature Time: 0 minutes
[INFO] Temperature Sensor 1: 40 C (313 K)
[INFO] Temperature Sensor 2: 35 C (308 K)
[INFO] Thermal Mgmt Temp 1 Transition Count: 2
[INFO] Thermal Mgmt Temp 2 Transition Count: 0
[INFO] Thermal Mgmt Temp 1 Total Time: 15 seconds
[INFO] Thermal Mgmt Temp 2 Total Time: 0 seconds
[INFO] Health verdict: PASS (exit code 0)
[INFO] --- Persistent Event Log (LID 0Dh) ---
[INFO] Log Revision: 1
[INFO] Total Number of Events (TNEV): 3
[INFO] Total Log Length (TLL): 608 bytes
[INFO] Log Header Length (LHL): 512 bytes
[INFO] Generation Number: 2
[INFO] Power On Hours at log snapshot: 8765
[INFO] Power Cycle Count at log snapshot: 321
[INFO] Bytes fetched: 608
[INFO] Events parsed: 3
[INFO] Event type 0x00 (SMART/Health Log Snapshot): 1
[INFO] Event type 0x03 (Power-on or Reset): 1
[INFO] Event type 0x0c (Thermal Excursion): 1
[INFO] Event 0: type 0x03 (Power-on or Reset), rev 1, header 24 bytes, payload 8 bytes, total 32 bytes, CNTLID 1
[INFO] Event 1: type 0x00 (SMART/Health Log Snapshot), rev 1, header 24 bytes, payload 0 bytes, total 24 bytes, CNTLID 1
[INFO] Event 2: type 0x0c (Thermal Excursion), rev 1, header 24 bytes, payload 16 bytes, total 40 bytes, CNTLID 1
[INFO] --- OCP SMART/Health Extended (LID C0h) ---
[INFO] Log Page Version: 4
[INFO] Log Page GUID: afd514c97c6f4f9ca4f2bfea2810afc5 (matches OCP C0h GUID)
[INFO] DSSD Specification Version: 2.5.0 errata 0
[INFO] Physical Media Units Written: 555000111222 bytes (~516.88 GiB)
[INFO] Physical Media Units Read: 444000111222 bytes (~413.50 GiB)
[INFO] Bad User NAND Blocks: raw 17, normalized 98%
[INFO] Bad System NAND Blocks: raw 3, normalized 99%
[INFO] XOR Recovery Count: 42
[INFO] Uncorrectable Read Error Count: 1
[INFO] Soft ECC Error Count: 9001
[INFO] End-to-End Correction Counts: detected 10, corrected 9
[INFO] System Data % Used: 4%
[INFO] Refresh Counts: 123456
[INFO] User Data Erase Counts: max 800, min 120
[INFO] Thermal Throttling: status 1 (0=unthrottled, 1-3=throttle level), events 5
[INFO] PCIe Correctable Error Count: 77
[INFO] Incomplete Shutdowns: 6
[INFO] % Free Blocks: 88%
[INFO] Capacitor Health: 120%
[INFO] Unaligned I/O Count: 31415
[INFO] Security Version Number: 2
[INFO] Total NUSE: 209715200 LBA
[INFO] PLP Start Count: 11
[INFO] Endurance Estimate: 3072000000000 bytes (~2861.02 GiB)
[INFO] PCIe Link Retraining Count: 4
[INFO] Power State Change Count: 55
```

健康判定不通過時，SMART 段會在 `Health verdict` 前逐項印出觸發原因，例如 `[FAIL] Available Spare 5% is below the vendor threshold 10%` 或 `[WARN] Percentage Used 100%: rated endurance estimate consumed; plan replacement`，Critical Warning 的每個設定 bit 也會逐項解讀。

## 專案結構

| 檔案 | 說明 |
|---|---|
| `main.c` | 主流程：Identify 結構定義、Admin Command 封裝、Log Page 取得（含 PEL 分段抓取）、資訊呈現與結束碼 |
| `nvme_parse.h` / `nvme_parse.c` | 純解析層：SMART/Health、PEL、OCP C0h 的欄位解碼、健康判定與格式化輸出，不做 ioctl，可獨立測試 |
| `tests/test_parse.c` | 單元測試：以合成 buffer 驗證解析值與判定結果（健康、spare 過低、spare 0/0 未回報、Percentage Used 過高、Media Errors、Critical Warning bits、溫度異常、PEL 截斷/格式錯誤、OCP 欄位與 GUID），以及 log page 取得結果分類（SC=`02h` 略過 vs 執行錯誤） |
| `tests/synthetic_demo.c` | 合成資料示範程式，輸出即本文件「輸出範例」（`make demo`） |
| `Makefile` | 建置規則（`-Wall -Wextra -std=c11 -O2`），含 `test` 與 `demo` 目標 |
| `run.sh` | QEMU + Alpine 虛擬 NVMe 測試環境啟動腳本，含環境準備註解 |
| `README.md` | 本文件 |
| `LICENSE` | MIT 授權全文 |
| `.gitignore` | 排除建置產物與 QEMU 磁碟映像 |

## 運作原理

- 透過 `NVME_IOCTL_ADMIN_CMD` passthru 送出 Admin Command：Identify（opcode `06h`，CNS `01h` 查 Controller、CNS `00h` 查 Namespace）與 Get Log Page（opcode `02h`），結構定義逐欄位對照 NVMe Base Specification 2.1 的 byte offset。
- 先以 Supported Log Pages（LID `00h`）取得支援清單，再依清單決定是否取得 SMART（LID `02h`）、Persistent Event Log（LID `0Dh`）與 OCP Log Page（LID `07h`、`C0h`）。
- SMART/Health Log Page 的 NSID 語意：傳入特定 NSID 取得該 Namespace 的 SMART 資料，傳入廣播值 `FFFFFFFFh` 取得控制器層級的 SMART 資料。本工具以明確的目標 NSID（預設 1，與 Identify Namespace 相同）查詢，避免把 Namespace 總數 NN 誤當 NSID。
- 128-bit 欄位（TNVMCAP、UNVMCAP、NVMCAP 與 SMART 的各計數器）以小端序完整解析為 `unsigned __int128` 後輸出十進位值，不截斷為 64-bit；Namespace 容量另以 NSZE × LBA 大小換算，LBA 大小由 FLBAS 選定的 LBAF 條目之 LBADS 推導。SMART 的 Data Units 以每單位 512,000 bytes 換算為 bytes 與 GiB。
- Persistent Event Log 採完整流程：先取得 512-byte header 讀出 Total Log Length（TLL），再以 Log Page Offset 分段（每段 4096 bytes）取得完整 log，最後逐事件走訪：事件 header 總長為 EHL + 3 bytes，其後為 EL bytes 的事件資料；走訪在事件被截斷或 header 格式異常時停止並回報，不猜測後續內容。TLL 超過 16 MiB 安全上限時只解析 header。
- OCP C0h 欄位依 OCP Datacenter NVMe SSD Specification v2.5 §4.8.6 的 byte offset 解碼（全欄位小端序），並比對 Log Page GUID（bytes 511:496）與 OCP 定義值；Bad System NAND Blocks 欄位全為 `FFh` 時表示該欄位無效、Bad User 涵蓋全部區塊，程式會據此標示。

## 安全與限制

- 本工具只送出唯讀的 Admin Command（Identify、Get Log Page），不寫入裝置、不變更裝置狀態；但仍需 root/sudo 開啟裝置，請在可信任的測試環境執行。
- 健康判定門檻中，spare 與 Critical Warning 規則來自 NVMe 規格，溫度（70°C / 85°C）與 Percentage Used（90 / 100）為經驗門檻，不是規格保證值；判定結果是檢查輔助，不取代廠商的保固或更換政策。
- Persistent Event Log 的各事件類型 payload（例如 SMART 快照內容、韌體提交細節）未逐項解碼，目前輸出事件類型統計與每筆事件的 type、header 長度、payload 長度。
- OCP Telemetry Host-Initiated（LID `07h`）僅取得資料、不解碼其廠商定義的 telemetry 內容。
- OCP C0h 解析依 OCP Datacenter SSD Specification v2.5 佈局；若裝置的 Log Page GUID 與 OCP 定義不符，程式會警告該頁可能採廠商佈局，欄位解讀僅供參考。
- 目前只檢查單一 Namespace（預設 NSID 1）；遍歷全部 Namespace（1..NN）為規劃中功能。
- 第 2 個參數 BDF 目前未被程式使用，僅供資訊顯示。
- 128-bit 計算依賴 GCC/Clang 的 `unsigned __int128`（64-bit 目標平台）；其他編譯器需改以分段計算。
- 尚未提供 JSON 輸出、原始資料傾印與期望值比對模式（規劃中）。

## 測試

單元測試（不需硬體與 root）：

```bash
make test
```

以合成 buffer 驗證 SMART 解析與健康判定（健康 PASS、spare 低於門檻 FAIL、spare 接近門檻 WARN、spare 0/0 視為未回報而 PASS 且不掩蓋 Critical Warning bit 0、Percentage Used 90/100/255、Media Errors > 0、Critical Warning 逐 bit、溫度 70/75/85/90°C 與未回報、FAIL 優先於 WARN）、PEL header 與事件走訪（含截斷與格式錯誤）、OCP C0h 欄位解碼（含 Bad System 全 `FFh` 與 GUID 不符）、log page 取得結果分類（可選頁 SC=`02h` 略過、SMART SC=`02h` 與 ioctl 失敗與 SC=`0Bh` 為執行錯誤、DNR 高位元不影響 SC 欄位判斷），以及結束碼對照。全部通過時輸出 `ALL TESTS PASSED`。

合成資料示範（README 輸出範例的來源）：

```bash
make demo
```

建置檢查：`make` 應以零警告完成編譯（`-Wall -Wextra`）。

實機驗證以 `run.sh` 的 QEMU 虛擬環境手動進行：依腳本內註解準備 Alpine ISO 與虛擬磁碟、啟動 guest、安裝 `build-base` 與 `linux-headers` 後建置並執行，確認 Identify 資訊、SMART 判定與結束碼正確。注意：ioctl 成功路徑需在有 NVMe 裝置（實體或 QEMU guest）的環境驗證，單元測試只涵蓋解析與判定邏輯。

## 授權

MIT License，詳見 [LICENSE](LICENSE)。

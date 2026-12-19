# NVMeChecker

NVMeChecker 是一支以 C 撰寫的 Linux NVMe 檢查工具，透過 NVMe Admin Command Passthru 查詢控制器與 Namespace 的 Identify 資訊及各類 Log Page，解析 SMART/Health、Persistent Event Log、OCP SMART Extended 與多種標準 Log Page，並給出 PASS/WARN/FAIL 健康判定，適合產線檢查與 CI 腳本以結束碼判斷成敗。附 QEMU + Alpine 虛擬環境，無實體 SSD 也能開發與驗證。

版本 2.0.0 起新增：完整 Identify Controller/Namespace 解碼、多種 Log Page 純解析器、裝置溫度門檻（WCTEMP/CCTEMP）健康判定與壽命估算、JSON 輸出、多裝置/多 Namespace 檢查、歷史紀錄（CSV/JSONL）、watch 輪詢模式，以及 ASan/UBSan 與 fuzz 測試目標。

## 功能特色

- **Identify Controller（CNS `01h`）完整解碼**：VID/SSVID、SN/MN/FR、MDTS、CNTLID、VER、RTD3R/E、OAES、CTRATT、RRLS、BPCAP、NSSL、PLSI、CNTRLTYPE、FGUID、CRDT1–3、NVMSR、VWCI、MEC、OACS、ACL、AERL、FRMW、LPA、ELPE、NPSS、AVSCC、APSTA、WCTEMP/CCTEMP、MTFA、HMPRE/HMMIN、TNVMCAP/UNVMCAP（128-bit 完整輸出）、RPMBS、EDSTT、DSTO、FWUG、KAS、HCTMA、MNTMT/MXTMT、SANICAP、HMMINDS、HMMAXD、NSETIDMAX、ENDGIDMAX、ANATT、ANACAP、ANAGRPMAX、NANAGRPID、PELS、Domain ID、MEGCAP、SQES/CQES、MAXCMD、NN、ONCS、FUSES、FNA、VWC、AWUN/AWUPF、NVSCC、NWPC、ACWU、OCFS、SGLS、MNAN、SUBNQN、IOCCSZ/IORCSZ、ICDOFF、FCATT、MSDBD、OFC 與 Power State Descriptors。`--verbose` 印出全部欄位，一般模式印重點欄位
- **Identify Namespace（CNS `00h`）完整解碼**：NSZE/NCAP/NUSE、NSFEAT、NLBAF、FLBAS、MC、DPC、DPS、NMIC、RESCAP、FPI、DLFEAT、NAWUN/NAWUPF/NACWU、NABSN/NABO/NABSPF、NOIOB、NVMCAP（128-bit）、NPWG/NPWA、NPDG/NPDA、NOWS、MSSRL、MCL、MSRC、ANAGRPID、NSATTR、NSETID、ENDGID、NGUID、EUI64，以及 LBAF 格式表逐項解碼（MS、LBADS、RP 與作用中格式標示）
- **CNS 變體**：Active Namespace List（`02h`，`--all-namespaces` 使用）、Allocated Namespace List（`10h`）與 Namespace Descriptor（`03h`）、UUID List（`17h`）皆有純解析器；`--verbose` 會額外查詢 Namespace Descriptor 與 UUID List
- **Supported Log Pages（LID `00h`）**：解析支援清單，未支援的 Log Page 跳過並提示；裝置以 SC=`02h` 拒絕可選頁時視為不支援略過（見「錯誤處理」）
- **SMART/Health（LID `02h`）**：Critical Warning 逐 bit 解讀、Composite Temperature、Available Spare 與門檻、Percentage Used、Data Units Read/Written（128-bit 換算 bytes/GiB）、Host Commands、Controller Busy Time、Power Cycles、Power On Hours、Unsafe Shutdowns、Media Errors、Error Log Entries、溫度感測器逐個輸出與 Thermal Management 統計
- **健康判定 PASS/WARN/FAIL**：見下方門檻表。溫度門檻優先使用裝置 Identify 回報的 WCTEMP/CCTEMP，未回報時退回固定經驗門檻 70/85°C 並在輸出明示來源。判定反映在結束碼（見「結束碼」）
- **壽命估算**：TBW（Data Units Written 換算）、年化寫入量、DWPD 估算（需 TNVMCAP），以及依 Percentage Used 線性外推的剩餘壽命。全部標示為估算：Percentage Used 是廠商估計值，外推假設歷史平均磨耗率不變，實際工作負載通常不同
- **Persistent Event Log（LID `0Dh`）**：header + 分段抓取完整 log，事件類型統計與逐筆列表，並解碼 Thermal Excursion（過溫/低溫與溫度）與 SMART 快照事件的 payload 摘要
- **OCP SMART/Health Extended（LID `C0h`）**：依 OCP Datacenter NVMe SSD Specification §4.8.6 解碼，含 GUID 比對
- **擴充 Log Page 解析**（裝置支援時自動取得，`--no-extra-logs` 可關閉）：Error Information（`01h`，含 Status Field 逐欄位解碼）、Firmware Slot Information（`03h`）、Changed Namespace List（`04h`）、Commands Supported and Effects（`05h`）、Device Self-test（`06h`）、Telemetry Host-Initiated 標頭（`07h`）、Endurance Group Information（`09h`）、Asymmetric Namespace Access（`0Ch`）、Feature Identifiers Supported（`12h`）、Sanitize Status（`81h`，唯讀狀態）。另有 Predictable Latency（`0Ah`）、LBA Status（`0Eh`）、Endurance Group Event Aggregate（`0Fh`）、Media Unit Status（`10h`）、Supported Capacity Configuration List（`11h`）、NVMe-MI Commands Supported（`13h`，與 `12h` 共用解析器）、Command and Feature Lockdown（`14h`）的純解析器與單元測試；`10h`/`11h`/`14h` 為基本標頭/識別欄位解碼，尚未經實機驗證（見「安全與限制」）
- **狀態碼完整解碼**：ioctl 回傳的 SCT/SC 依 NVMe 規格狀態碼表解讀（Generic、Command Specific、Media and Data Integrity、Path Related、Vendor Specific），含 More 與 Do Not Retry 位元；Error Information 條目的 Status Field 亦逐欄位解碼
- **CLI**：`--json` 穩定 schema 輸出、`--namespace`/`--all-namespaces`、`--all-devices` 列舉 `/dev/nvme*` 逐台檢查、`--quiet`、`--verbose`、歷史紀錄 append（CSV/JSONL，UTC 時間戳）、`--watch` 輪詢模式（只在有意義變化時輸出：判定改變、Critical Warning 改變、Media Errors 增加、Spare/Percentage Used 改變、溫度變化 ≥5°C、Unsafe Shutdowns 增加）
- **錯誤處理**：權限不足（EACCES/EPERM）與裝置中途消失（ENODEV/ENOENT/ENXIO）有專屬錯誤訊息；截斷或格式異常的回應由解析器長度檢查攔下並回報，不猜測後續內容。可選 Log Page（`00h`、`0Dh`、`C0h`，以及擴充 Log 在支援狀態未知時）被裝置以 SC=`02h` 拒絕時視為不支援略過，不算執行錯誤；SMART（`02h`）取得失敗、ioctl 失敗與其他狀態碼仍為執行錯誤
- 解析邏輯獨立於 `nvme_parse.c`，以合成 buffer 做單元測試（`make test`，474 checks），另有 ASan/UBSan 測試與確定性 fuzz 驅動（`make check`），不需 NVMe 硬體即可驗證

### 健康判定門檻

| 條件 | 判定 | 依據 |
|---|---|---|
| Critical Warning 任一 bit 設定 | FAIL | 控制器主動回報嚴重狀況（bit 0 spare 低於門檻、bit 1 溫度超限、bit 2 可靠性降級、bit 3 唯讀模式、bit 4 揮發性備份失效、bit 5 Persistent Memory Region 異常；保留 bit 亦 FAIL） |
| Endurance Group Critical Warning Summary 非零 | FAIL | Endurance Group 層級的 Critical Warning 彙總 |
| Available Spare < Available Spare Threshold | FAIL | 門檻由廠商設定，低於門檻代表備用區塊即將耗盡 |
| Composite Temperature > CCTEMP（未回報時 > 85°C） | FAIL | 裝置回報的 Critical 溫度門檻；未回報時用經驗門檻 85°C |
| 任一溫度感測器 > CCTEMP（未回報時 > 85°C） | FAIL | 單一感測器過熱即使 Composite 正常亦屬嚴重 |
| Available Spare 在門檻上方 10 個百分點以內 | WARN | 提前預警 |
| Percentage Used ≥ 100 | WARN | 額定耐久估計已耗盡；規格允許超過 100 且裝置可能仍可運作，故為 WARN（規劃更換） |
| Percentage Used ≥ 90 | WARN | 接近額定耐久的早期預警 |
| Media and Data Integrity Errors > 0 | WARN | 終身累計計數器，非零代表曾發生完整性事件；進行中的降級由 Critical Warning bit 2 以 FAIL 表示 |
| Composite Temperature > WCTEMP（未回報時 > 70°C） | WARN | 裝置回報的 Warning 溫度門檻；未回報時用經驗門檻 70°C |
| 任一溫度感測器 > WCTEMP（未回報時 > 70°C） | WARN | 同上，逐感測器檢查 |
| Warning/Critical Temperature Time > 0 | WARN | 裝置曾累積超溫時間 |
| Unsafe Shutdowns 超過 Power Cycles 的一半（且 Power Cycles ≥ 20） | WARN | 經驗啟發式：過半關機未正常完成，提示檢查供電/關機流程 |
| Error Information Log Entries > 0 | WARN | 錯誤日誌有紀錄，提示查看 LID `01h` 細節 |
| Composite Temperature 未回報（0 K） | WARN | 無法驗證熱狀態 |

FAIL 優先於 WARN：任一 FAIL 條件成立即判定 FAIL，同時仍列出所有 WARN 原因。Available Spare 與門檻皆為 0% 時視為裝置未回報（部分裝置與模擬器如此），spare 兩條規則略過並標示 `Available Spare: not reported`；spare 0% 但門檻非零仍 FAIL，Critical Warning bit 0 亦獨立 FAIL。

## 前置需求

- 作業系統：Linux
- GCC（支援 C11；128-bit 欄位使用 GCC/Clang 的 `unsigned __int128`，需 64-bit 目標平台）與 Linux kernel headers（`linux/nvme_ioctl.h`）
- 權限：需 root/sudo 才能開啟 NVMe 裝置檔案
- 硬體：NVMe SSD；無實體裝置時可用 `run.sh` 的 QEMU + Alpine 虛擬環境替代。單元測試不需要硬體與 root

## 建置 / 安裝

```bash
make
```

或直接以 gcc 建置：

```bash
gcc -Wall -Wextra -std=c11 -O2 -o nvme_checker main.c nvme_parse.c
```

嚴格建置（`-Wpedantic -Werror`）與全部無硬體測試：

```bash
make check
```

## 使用方式

舊版用法不變：

```bash
sudo ./nvme_checker /dev/nvme0n1 00:03.0
```

新選項（完整清單見 `./nvme_checker --help`）：

```bash
sudo ./nvme_checker --json /dev/nvme0
sudo ./nvme_checker --all-devices --quiet
sudo ./nvme_checker --namespace 2 --verbose /dev/nvme0
sudo ./nvme_checker --all-namespaces /dev/nvme0
sudo ./nvme_checker --history ~/nvme-history.csv /dev/nvme0
sudo ./nvme_checker --watch 60 --history-jsonl ~/nvme-history.jsonl /dev/nvme0
```

參數說明：

- 位置參數 1：NVMe 裝置路徑，例如 `/dev/nvme0n1` 或 `/dev/nvme0`
- 位置參數 2（可選）：PCI BDF，例如 `00:03.0`。僅供資訊顯示，程式不以 BDF 選裝置
- `--all-devices`：列舉 `/dev/nvme<N>` 控制器逐台檢查，不可與裝置路徑併用；JSON 模式輸出陣列
- `--namespace <nsid>` / `--nsid`：指定 Namespace（預設 1）；`--all-namespaces` 以 Active Namespace List 逐一檢查 SMART，總判定取最嚴重者
- `--watch <秒>`：每隔指定秒數取樣 SMART，只在有意義變化時輸出（首筆必輸出）；`--watch-count <n>` 限定取樣次數，預設到 Ctrl-C 為止。watch 模式同時支援 `--json`（每筆變化一行 JSON）與 `--history`
- `--history <file>`：每次 SMART 取樣 append 一筆 CSV（檔案不存在或為空時自動寫表頭）；`--history-jsonl <file>` 改寫 JSON Lines。欄位：`timestamp,device,nsid,verdict,critical_warning,temp_c,spare_pct,spare_threshold,pct_used,tbw_bytes,power_on_hours,media_errors,unsafe_shutdowns,error_log_entries`（溫度未回報時 `temp_c` 為 -999）
- `--no-extra-logs`：跳過擴充 Log Page，只做 Identify、SMART、PEL、OCP

### 結束碼

預設沿用 1.x 的對照（CI 相容）：

| 結束碼 | 意義 |
|---|---|
| `0` | 健康判定 PASS，全部檢查完成 |
| `1` | 執行錯誤：參數錯誤、開裝置失敗、命令失敗（可選頁 SC=`02h` 略過除外），或 SMART 不可用導致無法判定 |
| `2` | 健康判定 WARN |
| `3` | 健康判定 FAIL |

加上 `--strict-exit-codes` 後改用嚴重程度排序：`0`=OK、`1`=WARN、`2`=CRITICAL（FAIL）、`3`=錯誤。執行錯誤優先於健康判定：任一檢查步驟失敗即回傳錯誤碼。

### JSON 輸出

`--json` 時 stdout 只輸出 JSON（診斷訊息走 stderr）。單裝置輸出一個物件，`--all-devices` 輸出陣列。128-bit 計數器以 JSON 字串輸出避免精度遺失。Schema（欄位穩定，新增欄位只加不改）：

```json
{
  "device": "/dev/nvme0",
  "exec_error": false,
  "identify_controller": {
    "vid": 6966, "ssvid": 6966,
    "serial_number": "...", "model_number": "...", "firmware_revision": "...",
    "nvme_version": "2.0.0", "controller_id": 1, "controller_type": 1,
    "number_of_namespaces": 1, "mdts": 6,
    "tnvmcap_bytes": "1000000000000", "unvmcap_bytes": "250000000000",
    "wctemp_k": 353, "cctemp_k": 363, "oacs": 23, "oncs": 255,
    "sanicap": 7, "nn": 1, "subnqn": "nqn...."
  },
  "identify_namespace": {
    "nsid": 1, "nsze_lba": 244140625, "ncap_lba": 244140625,
    "nuse_lba": 1000000, "lba_size_bytes": 4096, "active_lbaf": 1,
    "lbaf_count": 2, "nvmcap_bytes": "1000000000000",
    "anagrpid": 0, "nsetid": 0, "endgid": 0
  },
  "smart": {
    "critical_warning": 0,
    "composite_temperature_c": 40, "composite_temperature_k": 313,
    "available_spare_pct": 100, "available_spare_threshold": 10,
    "percentage_used": 12, "endurance_group_critical_warning": 0,
    "data_units_read": "2500000", "data_units_written": "2000000",
    "tbw_bytes": "1024000000000",
    "host_read_commands": "987654321", "host_write_commands": "123456789",
    "controller_busy_minutes": "43210", "power_cycles": "321",
    "power_on_hours": "8765", "unsafe_shutdowns": "7",
    "media_errors": "0", "error_log_entries": "0",
    "warning_temperature_time_min": 0, "critical_temperature_time_min": 0,
    "temperature_sensors_c": [40, 35],
    "thermal_mgmt": {"temp1_transitions": 2, "temp2_transitions": 0,
                     "temp1_total_sec": 15, "temp2_total_sec": 0},
    "verdict": "PASS", "fail_reasons": 0, "warn_reasons": 0,
    "temperature_cutoffs_c": {"warn": 80, "fail": 90, "from_device": true},
    "estimates": {"annualized_write_bytes": "1024116828294",
                  "power_on_years_x100": 99, "dwpd_x100": 102,
                  "estimated_remaining_days": 2678,
                  "estimated_total_life_hours": 73041}
  },
  "verdict": "PASS",
  "exit_code": 0
}
```

`fail_reasons`/`warn_reasons` 為 `nvme_parse.h` 中 `HEALTH_REASON_*` 位元遮罩。無法取得的區段（例如 SMART 失敗）整段省略，`verdict` 為 `null`。

## 輸出範例

以下為**合成資料範例**：以手寫的合成 buffer 執行 `make demo` 得到的真實程式輸出（數值為示範用合成資料，非實體裝置量測）。實際執行時前方還會有 Identify 與各命令的訊息，格式相同。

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
[INFO] --- Lifetime Estimates (estimates, not guarantees) ---
[INFO] Total Bytes Written (TBW so far): 1024000000000 bytes (~953.67 GiB)
[INFO] Total Bytes Read so far: 1280000000000 bytes (~1192.09 GiB)
[INFO] Power-on time: 8765 hours (~0.99 years)
[INFO] Annualized write rate at historical average: 1024116828294 bytes (~953.78 GiB)
[INFO] Estimated DWPD at historical average: 1.02
[INFO] Linear remaining-life estimate from Percentage Used: ~2678 days (64276 hours of ~73041 total)
[INFO] Estimate assumes the historical wear rate continues; real workloads vary
[INFO] Temperature cutoffs applied: WARN > 80 C, FAIL > 90 C (from Identify Controller WCTEMP/CCTEMP)
[INFO] --- JSON output (same synthetic SMART data) ---
{"critical_warning":0,"composite_temperature_c":40,"composite_temperature_k":313,"available_spare_pct":100,"available_spare_threshold":10,"percentage_used":12,"endurance_group_critical_warning":0,"data_units_read":"2500000","data_units_written":"2000000","tbw_bytes":"1024000000000","host_read_commands":"987654321","host_write_commands":"123456789","controller_busy_minutes":"43210","power_cycles":"321","power_on_hours":"8765","unsafe_shutdowns":"7","media_errors":"0","error_log_entries":"0","warning_temperature_time_min":0,"critical_temperature_time_min":0,"temperature_sensors_c":[40,35],"thermal_mgmt":{"temp1_transitions":2,"temp2_transitions":0,"temp1_total_sec":15,"temp2_total_sec":0},"verdict":"PASS","fail_reasons":0,"warn_reasons":0,"temperature_cutoffs_c":{"warn":80,"fail":90,"from_device":true},"estimates":{"annualized_write_bytes":"1024116828294","power_on_years_x100":99,"dwpd_x100":102,"estimated_remaining_days":2678,"estimated_total_life_hours":73041}}
[INFO] --- Identify Controller (CNS 01h) ---
[INFO] PCI Vendor ID: 0x1b36
[INFO] PCI Subsystem Vendor ID: 0x1b36
[INFO] Serial Number: SYNTHETIC12345678
[INFO] Model Number: Synthetic NVMe Ctrl
[INFO] Firmware Revision: FW2.0
[INFO] NVMe Version: 2.0.0 (raw 0x00020000)
[INFO] Controller ID: 1
[INFO] Controller Type: 1 (I/O controller)
[INFO] Number of Namespaces (NN): 1
[INFO] Total NVM Capacity (TNVMCAP): 1000000000000 bytes (~931.32 GiB)
[INFO] Unallocated NVM Capacity (UNVMCAP): 250000000000 bytes (~232.83 GiB)
[INFO] Warning Composite Temperature Threshold (WCTEMP): 80 C (353 K)
[INFO] Critical Composite Temperature Threshold (CCTEMP): 90 C (363 K)
[INFO] --- Identify Namespace (NSID 1) ---
[INFO] Namespace Size (NSZE): 244140625 LBA
[INFO] Namespace Capacity (NCAP): 244140625 LBA
[INFO] Namespace Utilization (NUSE): 1000000 LBA
[INFO] LBA size: 4096 bytes (LBAF 1)
[INFO] Namespace capacity (NSZE x LBA size): 1000000000000 bytes (~931.32 GiB)
[INFO] NVM Capacity (NVMCAP): 1000000000000 bytes (~931.32 GiB)
[INFO] --- Error Information Log (LID 01h): 1 entries in 8 slots ---
[INFO] Error #5: SQID 1 CID 42 Generic / Invalid Field in Command (SCT=0 SC=0x02), PEL byte 10 bit 3, LBA 123456, NSID 1, CSI 0x0
[INFO] --- Firmware Slot Information (LID 03h) ---
[INFO] Active firmware slot: 2, next active slot: 3
[INFO] Firmware slot 1: FW1.0
[INFO] Firmware slot 2: FW2.0 [active]
[INFO] Firmware slot 3: FW3.0 [next]
[INFO] Firmware slot 4: (empty)
[INFO] Firmware slot 5: (empty)
[INFO] Firmware slot 6: (empty)
[INFO] Firmware slot 7: (empty)
[INFO] --- Device Self-test Log (LID 06h) ---
[INFO] No self-test in progress
[INFO] Recorded self-test results: 1
[INFO] Result 0: short test, Completed without error (segment 0, POH 8000, NSID 1, failing LBA 0)
[INFO] --- Sanitize Status (LID 81h, read-only status) ---
[INFO] Status: Most recent sanitize completed successfully (code 1), progress 65535/65535, passes completed 0
[INFO] Estimated times (s): overwrite 3600, block erase 600, crypto erase 60
[INFO] Estimated times, no-deallocate (s): overwrite 0, block erase 0, crypto erase 0
```

健康判定不通過時，SMART 段會在 `Health verdict` 前逐項印出觸發原因，例如 `[FAIL] Available Spare 5% is below the vendor threshold 10%`，Critical Warning 的每個設定 bit 也會逐項解讀。

## 專案結構

| 檔案 | 說明 |
|---|---|
| `main.c` | 主流程：CLI 解析、Admin Command 封裝、Log Page 取得（含 PEL 分段抓取）、多裝置/多 Namespace、watch、history、JSON 組裝與結束碼 |
| `nvme_parse.h` / `nvme_parse.c` | 純解析層：Identify Controller/Namespace 與 CNS 變體、SMART/Health、PEL（含 payload 解碼）、OCP C0h、擴充 Log Page 解析器、狀態碼解碼、健康判定（含裝置門檻與壽命估算）、JSON 與 history 格式化，不做 ioctl，可獨立測試 |
| `tests/test_parse.c` | 單元測試：合成 buffer 驗證全部解析器與判定（474 checks） |
| `tests/fuzz_parse.c` | 確定性 fuzz 驅動：固定 seed 產生隨機/截斷/變異 buffer 餵給所有解析器 |
| `tests/synthetic_demo.c` | 合成資料示範程式，輸出即本文件「輸出範例」（`make demo`） |
| `Makefile` | 建置規則，含 `test`、`demo`、`fuzz`、`test-asan`、`check` 目標 |
| `run.sh` | QEMU + Alpine 虛擬 NVMe 測試環境啟動腳本，含環境準備註解 |
| `README.md` | 本文件 |
| `LICENSE` | MIT 授權全文 |

## 運作原理

- 透過 `NVME_IOCTL_ADMIN_CMD` passthru 送出 Admin Command：Identify（opcode `06h`）與 Get Log Page（opcode `02h`），欄位偏移對照 NVMe Base Specification。Identify Controller 有三處與舊版私有 struct 不同的偏移，本工具依規格：FGUID 在 bytes 127:112（CRDT 在 133:128）、ANA 區塊自 ANATT byte 342 起（HMMINDS 335:332、HMMAXD 337:336、NSETIDMAX 339:338、ENDGIDMAX 341:340、PELS 355:352）、SUBNQN 在 bytes 1023:768
- 先以 Supported Log Pages（LID `00h`）取得支援清單，再依清單決定取得哪些 Log Page；支援狀態未知時改以「嘗試取得、SC=`02h` 略過」處理擴充 Log
- SMART/Health 的 NSID 語意：特定 NSID 取得該 Namespace 的 SMART，廣播值 `FFFFFFFFh` 取得控制器層級 SMART。本工具以明確的目標 NSID 查詢（預設 1，可由 `--namespace`/`--all-namespaces` 改變），NN=0 時用廣播值
- 128-bit 欄位以小端序完整解析為 `unsigned __int128`（經 `__extension__` typedef 包裝使 `-Wpedantic` 乾淨）後輸出十進位值，不截斷；Data Units 以每單位 512,000 bytes 換算
- Persistent Event Log 先讀 512-byte header 取得 Total Log Length，再以 Log Page Offset 分段（每段 4096 bytes）取得完整 log；事件走訪在截斷或格式異常時停止並回報。TLL 超過 16 MiB 安全上限時只解析 header
- OCP C0h 欄位依 OCP Datacenter SSD Specification v2.5 §4.8.6 解碼並比對 GUID；不符時警告可能為廠商佈局
- 壽命估算：年化寫入量 = TBW × 8766 / Power On Hours；DWPD = 年化寫入量 / TNVMCAP；剩餘壽命以 Percentage Used 線性外推（總壽命小時 = Power On Hours × 100 / Percentage Used）。皆為估算並在輸出標示

## 安全與限制

- **預設唯讀**：一般模式只送出 Identify 與 Get Log Page，不寫入裝置、不變更裝置狀態
- **唯一狀態變更操作是 Device Self-test 啟動/中止**（`--self-test short|extended|abort`），且需雙重確認：同時給 `--i-understand-this-is-destructive` 旗標並在互動提示輸入 `YES`，缺一即拒絕執行，沒有跳過互動確認的旗標。Self-test 會增加裝置負載，extended 測試可能執行很久；進度可用一般模式的 Device Self-test Log（LID `06h`）查看
- **Sanitize、Format NVM、Firmware 下載/提交刻意不實作**：傳入 `--sanitize`/`--format`/`--firmware` 會被明確拒絕並說明原因。需要這些操作時請在變更管控下使用 nvme-cli 等工具。Sanitize Status（LID `81h`）的讀取是唯讀狀態查詢，不會觸發 sanitize
- 仍需 root/sudo 開啟裝置，請在可信任的測試環境執行
- 健康判定門檻中，spare 與 Critical Warning 規則來自 NVMe 規格；溫度優先用裝置 WCTEMP/CCTEMP，未回報時用經驗門檻 70/85°C；Percentage Used（90/100）與 Unsafe Shutdown 比例為經驗啟發式。判定是檢查輔助，不取代廠商保固或更換政策
- 壽命估算依歷史平均磨耗率外推，工作負載改變時估算會失真；Percentage Used 本身是廠商估計值
- Media Unit Status（`10h`）、Supported Capacity Configuration List（`11h`）、Command and Feature Lockdown（`14h`）與 UUID List（`17h`）為基本標頭/識別欄位解碼，尚未經實機驗證；Predictable Latency（`0Ah`）與 LBA Status（`0Eh`）同為基本解碼。這些解析器有合成 buffer 單元測試與 fuzz 覆蓋，但欄位語意應在取得支援裝置後再對照規格複核
- Persistent Event Log 的 payload 解碼僅涵蓋 Thermal Excursion 與 SMART 快照摘要，其餘事件類型輸出類型統計與長度資訊
- Telemetry 資料區為廠商定義，僅解碼標頭（Data Area Last Block、Generation Number）
- OCP C0h 解析依 OCP Datacenter SSD Specification v2.5 佈局；GUID 不符時欄位解讀僅供參考
- `--all-devices` 只列舉 `/dev/nvme<N>` 控制器節點，不含 Namespace 節點；每個控制器的 Namespace 以 `--namespace`/`--all-namespaces` 決定
- 第 2 個位置參數 BDF 目前未被程式使用，僅供資訊顯示
- 128-bit 計算依賴 GCC/Clang 的 `unsigned __int128`（64-bit 目標平台）；其他編譯器需改以分段計算

## 測試

```bash
make test       # 單元測試（474 checks，不需硬體與 root）
make fuzz       # 確定性 fuzz（20,000 次迭代）
make test-asan  # ASan + UBSan 下跑單元測試與 50,000 次 fuzz
make check      # -Wpedantic -Werror 嚴格建置 + 全部以上測試
make demo       # 合成資料示範（README 輸出範例來源）
```

單元測試以合成 buffer 驗證：SMART 解析與健康判定（含裝置溫度門檻、逐感測器、Endurance Group CW、溫度時間、Unsafe Shutdown 比例、Error Log Entries、壽命估算邊界）、Identify Controller/Namespace 逐欄位與 LBAF 解碼、CNS 清單與 Descriptor、Supported Log Pages、Error Information、Firmware Slot、Changed Namespace、Commands Supported、Device Self-test、Telemetry 標頭、Endurance Group、Predictable Latency、ANA（含截斷）、LBA Status、EG Event Aggregate、Media Unit、Capacity Config、Lockdown、Sanitize Status、PEL header/事件走訪與 payload 解碼、OCP C0h、狀態碼解碼、watch 變化偵測、history CSV/JSONL 格式化、JSON 輸出，以及 log page 取得結果分類（SC=`02h` 略過 vs 執行錯誤）與結束碼對照。全部通過時輸出 `ALL TESTS PASSED`。

實機驗證以 `run.sh` 的 QEMU 虛擬環境手動進行：依腳本內註解準備 Alpine ISO 與虛擬磁碟、啟動 guest、安裝 `build-base` 與 `linux-headers` 後建置並執行。注意：ioctl 成功路徑（Identify/Get Log Page 實際往返、watch 輪詢、self-test 啟動）需在有 NVMe 裝置（實體或 QEMU guest）的環境驗證，單元測試與 fuzz 只涵蓋解析、判定與格式化邏輯。

## 授權

MIT License，詳見 [LICENSE](LICENSE)。

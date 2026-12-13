# NVMeChecker

NVMeChecker 是一支以 C 撰寫的 Linux NVMe 檢查工具，透過 NVMe Admin Command Passthru 查詢控制器與 Namespace 的 Identify 資訊及各類 Log Page，快速確認裝置身分、容量與支援功能。附 QEMU + Alpine 虛擬環境，無實體 SSD 也能開發與驗證。

本專案為韌體／驗證用途的檢查原型：Identify 資訊的取得與呈現已可運作，Log Page 的內容解析仍在開發中（見「功能特色」與「安全與限制」）。

## 功能特色

- 讀取 Identify Controller：VID、序號、型號、韌體版本、Namespace 數量（NN），以及 128-bit 的 Total / Unallocated NVM Capacity（以十進位 bytes 與 GiB 完整輸出，不截斷）
- 讀取 Identify Namespace（預設 NSID 1）：Namespace Size、Capacity、Utilization 與 128-bit NVM Capacity，並依 LBA 大小換算容量
- 探測 Supported Log Pages，判斷裝置支援的 Log Page 清單，未支援的 Log Page 會跳過並提示
- 取得 SMART/Health、Persistent Event Log 與 OCP Telemetry Host-Initiated／SMART Extended Log Page（**解析功能開發中**：目前只確認可成功取得資料，內容解析尚未實作，程式會印出提示）
- 錯誤處理：每一步失敗都會印出指出失敗步驟的錯誤訊息，並以非零結束碼退出，方便腳本與 CI 判斷成敗
- 單一 C 檔案、僅依賴 Linux `nvme_ioctl.h`，以 `make`（gcc）即可建置
- 附 QEMU 虛擬 NVMe 測試環境腳本（`run.sh`）

## 前置需求

- 作業系統：Linux
- GCC（支援 C11；128-bit 容量計算使用 GCC/Clang 的 `unsigned __int128`，需 64-bit 目標平台）與 Linux kernel headers（`linux/nvme_ioctl.h`）
- 權限：需 root/sudo 才能開啟 NVMe 裝置檔案
- 硬體：NVMe SSD；無實體裝置時可用 `run.sh` 的 QEMU + Alpine 虛擬環境替代

## 建置 / 安裝

```bash
make
```

或直接以 gcc 建置：

```bash
gcc -Wall -Wextra -std=c11 -O2 -o nvme_checker main.c
```

## 使用方式

```bash
sudo ./nvme_checker /dev/nvme0n1 00:03.0
```

參數說明：

- 第 1 個參數：NVMe 裝置路徑，例如 `/dev/nvme0n1`（`run.sh` 範例用法）或 `/dev/nvme0`
- 第 2 個參數：PCI BDF，例如 `00:03.0`。目前僅供資訊顯示、保留未來用途，程式不以 BDF 選裝置

結束碼：全部檢查成功為 `0`；任一步驟失敗（參數錯誤、開裝置失敗、命令失敗等）為非零，並在 stderr 印出失敗步驟。

### 輸出範例

以下為**範例輸出**（格式示意，數值非實測，實際數值依裝置而異）：

```
[INFO] Device opened successfully: /dev/nvme0n1 (BDF 00:03.0; BDF is currently informational only)
[INFO] CMD succeeded! opcode is 0x06, dw10 is 0x00000001
[INFO] CMD succeeded! opcode is 0x06, dw10 is 0x00000000
[INFO] CMD succeeded! opcode is 0x02, dw10 is 0x00ff0000
[INFO] CMD succeeded! opcode is 0x02, dw10 is 0x007f0002
[INFO] SMART/Health log page fetched for NSID 1 (512 bytes); parsing is not implemented yet
[INFO] CMD succeeded! opcode is 0x02, dw10 is 0x007f000d
[INFO] Persistent Event Log header fetched (512 bytes); parsing is not implemented yet
[INFO] PCI Vendor ID: 0x1b36
[INFO] PCI Subsystem Vendor ID: 0x1b36
[INFO] Serial Number: 12345678
[INFO] Model Number: QEMU NVMe Ctrl
[INFO] Firmware Revision: 1.0
[INFO] Number of Namespaces (NN): 1
[INFO] Total NVM Capacity (TNVMCAP): 107374182400 bytes (~100.00 GiB)
[INFO] Total NVM Capacity (TNVMCAP) (raw): 0x00000000000000000000001900000000
[INFO] Unallocated NVM Capacity (UNVMCAP): 0 bytes (~0.00 GiB)
[INFO] Unallocated NVM Capacity (UNVMCAP) (raw): 0x00000000000000000000000000000000
[INFO] Namespace ID checked: 1
[INFO] Namespace Size (NSZE): 209715200 LBA
[INFO] Namespace Capacity (NCAP): 209715200 LBA
[INFO] Namespace Utilization (NUSE): 209715200 LBA
[INFO] LBA size: 512 bytes
[INFO] Namespace capacity (NSZE x LBA size): 107374182400 bytes (~100.00 GiB)
[INFO] NVM Capacity (NVMCAP): 107374182400 bytes (~100.00 GiB)
[INFO] NVM Capacity (NVMCAP) (raw): 0x00000000000000000000001900000000
[INFO] Device closed successfully
```

## 專案結構

| 檔案 | 說明 |
|---|---|
| `main.c` | 全部程式邏輯：Identify 結構定義、Admin Command 封裝、資訊呈現與主流程 |
| `Makefile` | 建置規則（`-Wall -Wextra -std=c11 -O2`） |
| `run.sh` | QEMU + Alpine 虛擬 NVMe 測試環境啟動腳本，含環境準備註解 |
| `README.md` | 本文件 |
| `LICENSE` | MIT 授權全文 |
| `.gitignore` | 排除建置產物與 QEMU 磁碟映像 |

## 運作原理

- 透過 `NVME_IOCTL_ADMIN_CMD` passthru 送出 Admin Command：Identify（opcode `06h`，CNS `01h` 查 Controller、CNS `00h` 查 Namespace）與 Get Log Page（opcode `02h`），結構定義逐欄位對照 NVMe Base Specification 2.1 的 byte offset。
- 先以 Supported Log Pages（LID `00h`）取得支援清單，再依清單決定是否取得 SMART（LID `02h`）、Persistent Event Log（LID `0Dh`）與 OCP Log Page（LID `07h`、`C0h`）。
- SMART/Health Log Page 的 NSID 語意：傳入特定 NSID 取得該 Namespace 的 SMART 資料，傳入廣播值 `FFFFFFFFh` 取得控制器層級的 SMART 資料。本工具以明確的目標 NSID（預設 1，與 Identify Namespace 相同）查詢，避免把 Namespace 總數 NN 誤當 NSID。
- 128-bit 容量欄位（TNVMCAP、UNVMCAP、NVMCAP）以小端序完整解析為 `unsigned __int128` 後輸出十進位 bytes 與 GiB，不截斷為 64-bit；Namespace 容量另以 NSZE × LBA 大小換算，LBA 大小由 FLBAS 選定的 LBAF 條目之 LBADS 推導。

## 安全與限制

- 本工具只送出唯讀的 Admin Command（Identify、Get Log Page），不寫入裝置、不變更裝置狀態；但仍需 root/sudo 開啟裝置，請在可信任的測試環境執行。
- Log Page 內容解析**開發中**：SMART、Persistent Event Log、OCP Telemetry Host-Initiated 與 OCP SMART Extended 目前只取得資料並提示「parsing is not implemented yet」，尚未解讀欄位，也未給健康判定。
- Persistent Event Log 的完整流程（先讀 header 取得 Total Log Length，再分段取得完整 log）尚未實作，目前只取得前 512 bytes。
- 目前只檢查單一 Namespace（預設 NSID 1）；遍歷全部 Namespace（1..NN）為規劃中功能。
- 第 2 個參數 BDF 目前未被程式使用，僅供資訊顯示。
- 128-bit 計算依賴 GCC/Clang 的 `unsigned __int128`（64-bit 目標平台）；其他編譯器需改以分段計算。
- 尚未提供 JSON 輸出、原始資料傾印與期望值比對模式（規劃中）。

## 測試

目前尚無自動化單元測試。建置檢查：

```bash
make
```

應以零警告完成編譯（`-Wall -Wextra`）。功能驗證以 `run.sh` 的 QEMU 虛擬環境手動進行：依腳本內註解準備 Alpine ISO 與虛擬磁碟、啟動 guest、安裝 `build-base` 與 `linux-headers` 後建置並執行，確認 Identify 資訊與容量輸出正確、結束碼為 0。

（規劃中）以固定 payload 樣本驗證解析邏輯的單元測試，以及 GitHub Actions 編譯檢查。

## 授權

MIT License，詳見 [LICENSE](LICENSE)。

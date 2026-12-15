#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <stdbool.h>
#include <stdint.h>
#include <inttypes.h>
#include <string.h>
#include <errno.h>
#include <linux/nvme_ioctl.h>

#include "nvme_parse.h"

/* Fixed-width aliases (U8/U16/U32/U64), the little-endian field
 * helpers and the log-page parsers live in nvme_parse.h/.c so the
 * parsing logic can be unit-tested without hardware. U64 is
 * uint64_t (not unsigned long long) so that PRIu64 format
 * specifiers match the argument type on every platform. */

/* DEBUG_MODE can be overridden at build time, e.g. -DDEBUG_MODE=0.
 * INFO/WARN are user-facing output and stay enabled regardless of
 * DEBUG_MODE; DEBUG_MODE only gates the optional DBG macro. */
#ifndef DEBUG_MODE
#define DEBUG_MODE  (1U)
#endif

#define TRUE  (1U)
#define FALSE (0U)
#define NONE  (0U)
#define DW_IN_BYTES     (4U)
#define SECTOR_IN_BYTES (512U)
#define LC_IN_BYTES     (4096U)

/* Bit helpers for bitmaps stored as an array of 32-bit words.
 * bits_per_elem is the number of bits in one array element (32 for U32),
 * NOT the byte size of the whole array. All macro arguments are
 * parenthesised to avoid precedence and multiple-evaluation surprises. */
#define LOG_PAGE_BITS_PER_WORD (32U)
#define GET_BIT(X, bits_per_elem, bit_num) \
    ((((X)[(bit_num) / (bits_per_elem)]) >> ((bit_num) % (bits_per_elem))) & 1U)
#define SET_BIT(X, bits_per_elem, bit_num) \
    (((X)[(bit_num) / (bits_per_elem)]) |= (1U << ((bit_num) % (bits_per_elem))))
#define CHK_BIT(X, bits_per_elem, bit_num) \
    ((((X)[(bit_num) / (bits_per_elem)]) & (1U << ((bit_num) % (bits_per_elem)))) != 0U)

/* NOTE: the previous ASSERT macro ended in while (1); and hung the
 * program on every error path. It has been removed. Error paths now
 * print a message that names the failing step (with errno where
 * applicable) and return/exit with a non-zero status. */

#define INFO(fmt, ...) \
    do { \
        fprintf(stdout, "[INFO] " fmt "\n", ##__VA_ARGS__); \
    } while (0)

#define WARN(fmt, ...) \
    do { \
        fprintf(stderr, "[WARN] " fmt "\n", ##__VA_ARGS__); \
    } while (0)

#if DEBUG_MODE
#define DBG(fmt, ...) \
    do { \
        fprintf(stdout, "[DEBUG] " fmt "\n", ##__VA_ARGS__); \
    } while (0)
#else
#define DBG(fmt, ...)
#endif

// NVMe Spec 2.1
#define IDENTIFY_OPCODE       (0x06U)
#define     CNS_IDENTIFY_NS          (0x00U)
#define     CNS_IDENTIFY_CTRL        (0x01U)

#define GET_LOG_PAGE_OPCODE   (0x02U)
/* LIDs that classify_log_page_fetch() (nvme_parse.h) also knows
 * about alias its constants so the values have a single source. */
#define     LID_SUP_LOG_PAGES        NVME_LID_SUPPORTED_LOG_PAGES
#define     LID_ERROR_INFO           (0x01U)
#define     LID_SMART_INFO           NVME_LID_SMART_HEALTH
#define     LID_DEVICE_SELF_TEST     (0x06U)
#define     LID_TLMY_HOST_INIT_LOG   (0x07U) // OCP Spec
#define     LID_PERSISTENT_EVENT_LOG NVME_LID_PERSISTENT_EVENT_LOG
#define     LID_SMART_INFO_EXT       NVME_LID_OCP_SMART_EXT // OCP Spec
#define     LID_TLMY_STRING          (0xC9U) // OCP Spec

/* NSID values (NVMe Base Spec):
 * - A specific NSID (1..NN) addresses one namespace.
 * - NSID_BROADCAST (FFFFFFFFh) addresses the controller / all
 *   namespaces. For the SMART/Health Information log page (LID 02h),
 *   a specific NSID requests namespace-level SMART data, while
 *   NSID_BROADCAST requests controller-level SMART data. The two are
 *   not interchangeable, and NN (the namespace count) is never a
 *   valid NSID by itself. */
#define NSID_BROADCAST (0xFFFFFFFFU)
#define DEFAULT_NSID   (1U)

struct analysis_info
{
    /* identify controller data */
    U8  vid[2U];       // PCI Vendor ID
    U8  ssvid[2U];     // PCI Subsystem Vendor ID
    U8  sn[20U];       // Serial Number
    U8  mn[40U];       // Model Number
    U8  fr[8U];        // Firmware Revision
    U8  tnvmcap[16U];  // Total NVM Capacity (128-bit, bytes)
    U8  unvmcap[16U];  // Unallocated NVM Capacity (128-bit, bytes)
    U32 nn;            // Number of Namespaces (NN)

    /* identify namespace data */
    U8  nsze[8U];      // Namespace Size (Total LBA Capacity)
    U8  ncap[8U];      // Namespace Capacity (Maximum Allocatable LBA)
    U8  nuse[8U];      // Namespace Utilization (Current Allocated LBA)
    U8  nvmcap[16U];   // NVM Capacity (Total bytes allocated to NS, 128-bit)

    /* bookkeeping for the checks above */
    U32  nsid;             // Namespace ID that was checked
    U64  lba_size_bytes;   // LBA size derived from FLBAS/LBAF, 0 if unknown
    bool ctrl_valid;       // Identify Controller succeeded
    bool ns_valid;         // Identify Namespace succeeded
};

struct identify_ctrl_data
{
    U8  vid[2U];       // [01:00] PCI Vendor ID
    U8  ssvid[2U];     // [03:02] PCI Subsystem Vendor ID
    U8  sn[20U];       // [23:04] Serial Number
    U8  mn[40U];       // [63:24] Model Number
    U8  fr[8U];        // [71:64] Firmware Revision
    U8  rab;           // [72:72] Recommended Arbitration Burst
    U8  ieee[3U];      // [75:73] IEEE OUI Identifier
    U8  cmic;          // [76:76] Controller Multi-Path I/O Capabilities
    U8  mdts;          // [77:77] Maximum Data Transfer Size
    U8  cntlid[2U];    // [79:78] Controller ID
    U8  ver[4U];       // [83:80] Version
    U8  rtd3r[4U];     // [87:84] RTD3 Resume Latency
    U8  rtd3e[4U];     // [91:88] RTD3 Entry Latency
    U8  oaes[4U];      // [95:92] Optional Asynchronous Events Supported
    U8  ctratt[4U];    // [99:96] Controller Attributes
    U8  rrls[2U];      // [101:100] Read Recovery Levels Supported
    U8  bpcap;         // [102:102] Boot Partition Capabilities
    U8  rsv103;        // [103:103] Reserved
    U8  nssl[4U];      // [107:104] NVM Subsystem Shutdown Latency
    U8  rsv108[2U];    // [109:108] Reserved
    U8  plsi[4U];      // [113:110] Power Loss State Indicator
    U8  rsv114[10U];   // [123:114] Reserved
    U8  fguid[16U];    // [139:124] FRU Globally Unique Identifier
    U8  crdt1[2U];     // [141:140] Controller Recovery Timeout 1
    U8  crdt2[2U];     // [143:142] Controller Recovery Timeout 2
    U8  crdt3[2U];     // [145:144] Controller Recovery Timeout 3
    U8  rsv146[106U];  // [251:146] Reserved
    U8  nvmsr[2U];     // [253:252] NVM Subsystem Report
    U8  vwc;           // [254:254] Volatile Write Cache
    U8  rsv255;        // [255:255] Reserved
    U8  oacs[2U];      // [257:256] Optional Admin Command Support
    U8  acl;           // [258:258] Abort Command Limit
    U8  aerl;          // [259:259] Asynchronous Event Request Limit
    U8  frmw;          // [260:260] Firmware Updates
    U8  lpa;           // [261:261] Log Page Attributes
    U8  elpe;          // [262:262] Error Log Page Entries
    U8  npss;          // [263:263] Number of Power States Support
    U8  avscc;         // [264:264] Admin Vendor Specific Command Configuration
    U8  apsta;         // [265:265] Autonomous Power State Transition Attributes
    U8  wctemp[2U];    // [267:266] Warning Composite Temperature Threshold
    U8  cctemp[2U];    // [269:268] Critical Composite Temperature Threshold
    U8  mtfa[2U];      // [271:270] Maximum Time for Firmware Activation
    U8  hmpre[4U];     // [275:272] Host Memory Buffer Preferred Size
    U8  hmmin[4U];     // [279:276] Host Memory Buffer Minimum Size
    U8  tnvmcap[16U];  // [295:280] Total NVM Capacity
    U8  unvmcap[16U];  // [311:296] Unallocated NVM Capacity
    U8  rpmbs[4U];     // [315:312] Replay Protected Memory Block Support
    U8  edstt[2U];     // [317:316] Extended Device Self-test Time
    U8  dsto;          // [318:318] Device Self-test Options
    U8  fwug;          // [319:319] Firmware Update Granularity
    U8  kas[2U];       // [321:320] Keep Alive Support
    U8  hctma[2U];     // [323:322] Host Controlled Thermal Management Attributes
    U8  mntmt[2U];     // [325:324] Minimum Thermal Management Temperature
    U8  mxtmt[2U];     // [327:326] Maximum Thermal Management Temperature
    U8  sanicap[4U];   // [331:328] Sanitize Capabilities
    U8  hmmyds[4U];    // [335:332] Host Memory Buffer Minimum Descriptor Entry Size
    U8  nsetidmax[2U]; // [337:336] NVM Set Identifier Maximum
    U8  endgidmax[2U]; // [339:338] Endurance Group Identifier Maximum
    U8  anatt;         // [340:340] ANA Attributes
    U8  anacap;        // [341:341] ANA Capabilities
    U8  anagrpmax[4U]; // [345:342] ANA Group Identifier Maximum
    U8  nanagrpid[4U]; // [349:346] Number of ANA Group Identifiers
    U8  pels[4U];      // [353:350] Persistent Event Log Size
    U8  domainid[2U];  // [355:354] Domain Identifier
    U8  rsv356[10U];   // [365:356] Reserved
    U8  megcap[16U];   // [381:366] Max Endurance Group Capacity
    U8  rsv382[130U];  // [511:382] Reserved
    U8  sqes;          // [512:512] Submission Queue Entry Size
    U8  cqes;          // [513:513] Completion Queue Entry Size
    U8  maxcmd[2U];    // [515:514] Maximum Outstanding Commands
    U8  nn[4U];        // [519:516] Number of Namespaces
    U8  oncs[2U];      // [521:520] Optional NVM Command Support
    U8  fuses[2U];     // [523:522] Fused Operation Support
    U8  fna;           // [524:524] Format NVM Attributes
    U8  vwc_attr;      // [525:525] Volatile Write Cache Attributes
    U8  awun[2U];      // [527:526] Atomic Write Unit Normal
    U8  awupf[2U];     // [529:528] Atomic Write Unit Power Fail
    U8  icsvs;         // [530:530] NVM Vendor Specific Command Configuration
    U8  nwpc;          // [531:531] Namespace Write Protection Capabilities
    U8  acwu[2U];      // [533:532] Atomic Compare & Write Unit
    U8  ocfs[2U];      // [535:534] Copy Format Support
    U8  sgls[4U];      // [539:536] SGL Support
    U8  mnan[4U];      // [543:540] Maximum Number of Allowed Namespaces
    U8  subnqn[256U];  // [799:544] NVM Subsystem NVMe Qualified Name (NQN)
    U8  rsv800[224U];  // [1023:800] Reserved
    U8  rsv1024[768U]; // [1791:1024] Reserved for I/O Command Set Attributes
    U8  ioccsz[4U];    // [1795:1792] I/O Queue Command Capsule Supported Size
    U8  iorcsz[4U];    // [1799:1796] I/O Queue Response Capsule Supported Size
    U8  icdoff[2U];    // [1801:1800] In-Capsule Data Offset
    U8  fcatt;         // [1802:1802] Controller Attributes for Fabrics
    U8  msdbd;         // [1803:1803] Maximum SGL Data Block Descriptors
    U8  ofcs[2U];      // [1805:1804] Optional Fabric Commands Support
    U8  rsv1806[242U]; // [2047:1806] Reserved for Fabrics
    U8  psd[32U][32U]; // [3071:2048] Power State Descriptors (32 * 32 Bytes)
    U8  vs[1024U];     // [4095:3072] Vendor Specific Data
};

struct identify_ns_data
{
    U8  nsze[8U];      // [07:00] Namespace Size (Total LBA Capacity)
    U8  ncap[8U];      // [15:08] Namespace Capacity (Maximum Allocatable LBA)
    U8  nuse[8U];      // [23:16] Namespace Utilization (Current Allocated LBA)
    U8  nsfeat;        // [24:24] Namespace Features
    U8  nlbaf;         // [25:25] Number of LBA Formats
    U8  flbas;         // [26:26] Formatted LBA Size
    U8  mc;            // [27:27] Metadata Capabilities
    U8  dpc;           // [28:28] End-to-end Data Protection Capabilities
    U8  dps;           // [29:29] End-to-end Data Protection Type Settings
    U8  nmic;          // [30:30] Namespace Multi-path I/O and Namespace Sharing Capabilities
    U8  rescap;        // [31:31] Reservation Capabilities
    U8  fpi;           // [32:32] Format Progress Indicator
    U8  dlfeat;        // [33:33] Deallocate Logical Block Features
    U8  nawun[2U];     // [35:34] Namespace Atomic Write Unit Normal
    U8  nawupf[2U];    // [37:36] Namespace Atomic Write Unit Power Fail
    U8  nacwu[2U];     // [39:38] Namespace Atomic Compare & Write Unit
    U8  nabsn[2U];     // [41:40] Namespace Atomic Boundary Size Normal
    U8  nabo[2U];      // [43:42] Namespace Atomic Boundary Offset
    U8  nabspf[2U];    // [45:44] Namespace Atomic Boundary Size Power Fail
    U8  noiob[2U];     // [47:46] Namespace Optimal I/O Boundary
    U8  nvmcap[16U];   // [63:48] NVM Capacity (Total bytes allocated to NS)
    U8  npwg[2U];      // [65:64] Namespace Preferred Write Granularity
    U8  npwa[2U];      // [67:66] Namespace Preferred Write Alignment
    U8  npdg[2U];      // [69:68] Namespace Preferred Deallocate Granularity
    U8  npda[2U];      // [71:70] Namespace Preferred Deallocate Alignment
    U8  nows[2U];      // [73:72] Namespace Optimal Write Size
    U8  mssrl[2U];     // [75:74] Maximum Single Source Range Length (Copy)
    U8  mcl[4U];       // [79:76] Maximum Copy Length
    U8  msrc[1U];      // [80:80] Maximum Source Range Count (Copy)
    U8  rsv81[11U];    // [91:81] Reserved
    U8  anagrpid[4U];  // [95:92] ANA Group Identifier
    U8  rsv96[3U];     // [98:96] Reserved
    U8  nsattr;        // [99:99] Namespace Attributes
    U8  nsetid[2U];    // [101:100] NVM Set Identifier
    U8  endgid[2U];    // [103:102] Endurance Group Identifier
    U8  nguid[16U];    // [119:104] Namespace Globally Unique Identifier
    U8  eui64[8U];     // [127:120] IEEE Extended Unique Identifier (64-bit)
    U8  lbaf[16U][4U]; // [191:128] LBA Format 0 ~ 15 Support
    U8  rsv192[192U];  // [383:192] Reserved for Extended LBA Formats / Future Specs
    U8  vs[3712U];     // [4095:0384] Vendor Specific Data
};

_Static_assert(sizeof(struct identify_ctrl_data) == 4096U,
               "identify_ctrl_data must be exactly 4096 bytes");
_Static_assert(sizeof(struct identify_ns_data) == 4096U,
               "identify_ns_data must be exactly 4096 bytes");

/* ---- capacity printing helpers --------------------------------------- */

/* The 128-bit capacity fields (TNVMCAP/UNVMCAP/NVMCAP) are parsed
 * with le128_from_bytes() from nvme_parse.c, without truncating
 * them to 64 bits. */
static void print_u128_value(const char *label, unsigned __int128 value)
{
    char dec[64];
    char gib_whole[64];
    unsigned __int128 gib_frac;

    format_u128(value, dec, sizeof(dec));
    format_u128(value >> 30U, gib_whole, sizeof(gib_whole));
    gib_frac = ((value & ((((unsigned __int128)1U) << 30U) - 1U)) * 100U) >> 30U;
    INFO("%s: %s bytes (~%s.%02u GiB)", label, dec, gib_whole,
         (unsigned int)gib_frac);
}

static void print_u128_field(const char *label, const U8 bytes[16U])
{
    print_u128_value(label, le128_from_bytes(bytes));
    INFO("%s (raw): 0x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x",
         label,
         bytes[15U], bytes[14U], bytes[13U], bytes[12U],
         bytes[11U], bytes[10U], bytes[9U], bytes[8U],
         bytes[7U], bytes[6U], bytes[5U], bytes[4U],
         bytes[3U], bytes[2U], bytes[1U], bytes[0U]);
}

/* Length of a space-padded ASCII field with trailing spaces/NULs removed. */
static int trimmed_len(const U8 *s, size_t len)
{
    while (len > 0U && (s[len - 1U] == ' ' || s[len - 1U] == '\0'))
    {
        len--;
    }
    return (int)len;
}

/* LBA size in bytes from FLBAS (bits 3:0 select the active LBAF entry)
 * and that entry's LBADS byte (LBAF bits 23:16). Returns 0 when the
 * reported LBADS is out of a plausible range. */
static U64 lba_size_from_ns(const struct identify_ns_data *ns)
{
    U8 lbaf_index;
    U8 lbads;

    if (ns == NULL)
    {
        return 0U;
    }
    lbaf_index = (U8)(ns->flbas & 0x0FU);
    if (lbaf_index >= 16U)
    {
        return 0U;
    }
    lbads = ns->lbaf[lbaf_index][2U];
    if (lbads < 9U || lbads > 63U)
    {
        return 0U;
    }
    return (U64)1U << lbads;
}

/* ---- command plumbing ------------------------------------------------ */

/* Returns 0 on success, the NVMe status (non-zero) when the device
 * completed the command with an error, or -1 when the ioctl itself
 * failed or the arguments are invalid. Never loops forever. */
int send_admin_cmd(int fd, struct nvme_passthru_cmd *cmd, U8 opcode, U32 nsid, void *payload, U32 data_len, U32 dw10, U32 dw11, U32 dw12, U32 dw13, U32 timeout_ms)
{
    int status;

    if (fd < 0 || cmd == NULL || (data_len > 0U && payload == NULL))
    {
        fprintf(stderr, "[ERROR] send_admin_cmd: invalid parameters (fd=%d, cmd=%p, payload=%p, data_len=%u)\n",
                fd, (void *)cmd, payload, data_len);
        return -1;
    }
    memset(cmd, 0, sizeof(struct nvme_passthru_cmd));
    if (data_len > 0U)
    {
        memset(payload, 0, data_len);
    }
    cmd->opcode = opcode;
    cmd->nsid = nsid;
    cmd->addr = (U64)(uintptr_t)payload;
    cmd->data_len = data_len;
    cmd->cdw10 = dw10;
    cmd->cdw11 = dw11;
    cmd->cdw12 = dw12;
    cmd->cdw13 = dw13;
    cmd->timeout_ms = (timeout_ms == NONE) ? 1000U : timeout_ms;

    status = ioctl(fd, NVME_IOCTL_ADMIN_CMD, cmd);
    if (status < 0)
    {
        int saved_errno = errno;

        fprintf(stderr, "[ERROR] ioctl(NVME_IOCTL_ADMIN_CMD) failed: opcode=0x%02x, dw10=0x%08x, nsid=0x%08x: %s\n",
                cmd->opcode, cmd->cdw10, cmd->nsid, strerror(saved_errno));
        return -1;
    }
    if (status != 0)
    {
        /* SC/SCT field positions are defined once in nvme_parse.h
         * (SC bits [7:0], SCT bits [10:8] of the ioctl status). */
        U8 sc  = nvme_status_sc(status);
        U8 sct = nvme_status_sct(status);

        WARN("CMD failed! opcode is 0x%02x, dw10 is 0x%08x, SCT: 0x%01x, SC: 0x%02x", cmd->opcode, cmd->cdw10, sct, sc);
    }
    else
    {
        INFO("CMD succeeded! opcode is 0x%02x, dw10 is 0x%08x", cmd->opcode, cmd->cdw10);
    }
    return status;
}

/* Fetch len bytes of log page lid at byte offset into buf.
 * NUMD (dw10[31:16] | dw11[15:0]) is the zero-based dword count;
 * the Log Page Offset goes in dw12 (lower) and dw13 (upper).
 * Returns 0 on success, non-zero otherwise (send_admin_cmd status). */
static int get_log_page(int fd, struct nvme_passthru_cmd *cmd, U8 lid, U32 nsid,
                        void *buf, U32 len, U64 offset)
{
    U32 numd;
    U32 dw10;
    U32 dw11;

    if (len == 0U || (len % DW_IN_BYTES) != 0U)
    {
        fprintf(stderr, "[ERROR] get_log_page: length %u is not a positive multiple of 4\n", len);
        return -1;
    }
    numd = len / DW_IN_BYTES - 1U;
    dw10 = ((numd & 0xFFFFU) << 16U) | (U32)lid;
    dw11 = (numd >> 16U) & 0xFFFFU;
    return send_admin_cmd(fd, cmd, GET_LOG_PAGE_OPCODE, nsid, buf, len, dw10, dw11,
                          (U32)(offset & 0xFFFFFFFFU), (U32)(offset >> 32U), NONE);
}

/* Upper bound accepted for the PEL Total Log Length. Real PELs are
 * far smaller; the cap only guards against a corrupt TLL value
 * causing a huge allocation. */
#define PEL_MAX_LOG_BYTES (16U * 1024U * 1024U)
#define PEL_FETCH_CHUNK   4096U

/* Fetch and parse the Persistent Event Log: read the 512-byte
 * header first, then fetch the remaining TLL bytes in chunks using
 * the Log Page Offset, and summarize the events. Returns 0 when
 * the header was fetched (event truncation is reported, not fatal),
 * 1 when the device does not support the PEL (SC=02h on the header
 * fetch; an INFO line is printed and the caller must not treat
 * this as an execution error), and -1 on any real failure
 * (transport error, other device status, allocation or parse
 * failure). */
static int check_persistent_event_log(int fd, struct nvme_passthru_cmd *cmd)
{
    U8 *log_buf;
    size_t fetched = PEL_HEADER_LEN;
    struct pel_header header;
    struct pel_summary summary;
    size_t header_len;

    log_buf = malloc(PEL_HEADER_LEN);
    if (log_buf == NULL)
    {
        fprintf(stderr, "[ERROR] failed to allocate PEL header buffer: %s\n", strerror(errno));
        return -1;
    }
    {
        int pel_status = get_log_page(fd, cmd, LID_PERSISTENT_EVENT_LOG, NONE,
                                      log_buf, PEL_HEADER_LEN, 0U);

        if (pel_status != 0)
        {
            if (classify_log_page_fetch(LID_PERSISTENT_EVENT_LOG, pel_status) ==
                LOG_PAGE_FETCH_SKIPPED_UNSUPPORTED)
            {
                INFO("Persistent Event Log (LID 0x%02x) not supported by device (SC=0x02), skipped",
                     LID_PERSISTENT_EVENT_LOG);
                free(log_buf);
                return 1;
            }
            fprintf(stderr, "[ERROR] Get Persistent Event Log header (LID 0x%02x) failed\n",
                    LID_PERSISTENT_EVENT_LOG);
            free(log_buf);
            return -1;
        }
    }
    if (parse_pel_header(log_buf, PEL_HEADER_LEN, &header) != 0)
    {
        fprintf(stderr, "[ERROR] failed to parse Persistent Event Log header\n");
        free(log_buf);
        return -1;
    }

    if (header.total_log_length > PEL_HEADER_LEN &&
        header.total_log_length <= PEL_MAX_LOG_BYTES)
    {
        /* Allocate the dword-rounded length: the final chunk is
         * rounded up to a 4-byte multiple before transfer, so an
         * exact-size allocation would be written past its end when
         * total_log_length is not a multiple of 4. */
        U8 *full = realloc(log_buf, pel_buffer_size(header.total_log_length));

        if (full == NULL)
        {
            WARN("failed to allocate %llu-byte PEL buffer; summarizing the header only",
                 (unsigned long long)header.total_log_length);
        }
        else
        {
            log_buf = full;
            while (fetched < (size_t)header.total_log_length)
            {
                size_t remaining = (size_t)header.total_log_length - fetched;
                U32 chunk = (remaining > PEL_FETCH_CHUNK) ? PEL_FETCH_CHUNK : (U32)remaining;

                /* Log page transfers are dword-granular; round the
                 * final chunk up and clamp the byte count after. */
                chunk = (chunk + DW_IN_BYTES - 1U) & ~(DW_IN_BYTES - 1U);
                if (get_log_page(fd, cmd, LID_PERSISTENT_EVENT_LOG, NONE,
                                 log_buf + fetched, chunk, (U64)fetched) != 0)
                {
                    WARN("PEL fetch stopped at %zu of %llu bytes; summarizing the partial log",
                         fetched, (unsigned long long)header.total_log_length);
                    break;
                }
                fetched += chunk;
                if (fetched > (size_t)header.total_log_length)
                {
                    fetched = (size_t)header.total_log_length;
                }
            }
        }
    }
    else if (header.total_log_length > PEL_MAX_LOG_BYTES)
    {
        WARN("PEL Total Log Length %llu exceeds the %u-byte sanity cap; summarizing the header only",
             (unsigned long long)header.total_log_length, PEL_MAX_LOG_BYTES);
    }

    header_len = (header.log_header_length >= PEL_HEADER_LEN &&
                  (size_t)header.log_header_length <= fetched)
                     ? (size_t)header.log_header_length
                     : (size_t)PEL_HEADER_LEN;
    if (parse_pel_events(log_buf, fetched, header_len,
                         header.total_number_of_events, &summary) != 0)
    {
        fprintf(stderr, "[ERROR] failed to parse Persistent Event Log events\n");
        free(log_buf);
        return -1;
    }
    print_pel_summary(stdout, &header, &summary, fetched);
    free(log_buf);
    return 0;
}

int print_info(struct analysis_info *info)
{
    if (info == NULL)
    {
        fprintf(stderr, "[ERROR] print_info: info is NULL\n");
        return -1;
    }

    if (!info->ctrl_valid)
    {
        INFO("Identify Controller data: not available");
    }
    else
    {
        INFO("PCI Vendor ID: 0x%04x", le16_from_bytes(info->vid));
        INFO("PCI Subsystem Vendor ID: 0x%04x", le16_from_bytes(info->ssvid));
        INFO("Serial Number: %.*s", trimmed_len(info->sn, sizeof(info->sn)), info->sn);
        INFO("Model Number: %.*s", trimmed_len(info->mn, sizeof(info->mn)), info->mn);
        INFO("Firmware Revision: %.*s", trimmed_len(info->fr, sizeof(info->fr)), info->fr);
        INFO("Number of Namespaces (NN): %u", info->nn);
        print_u128_field("Total NVM Capacity (TNVMCAP)", info->tnvmcap);
        print_u128_field("Unallocated NVM Capacity (UNVMCAP)", info->unvmcap);
    }

    if (!info->ns_valid)
    {
        INFO("Identify Namespace data: not available");
        return 0;
    }

    {
        U64 nsze = le64_from_bytes(info->nsze);
        U64 ncap = le64_from_bytes(info->ncap);
        U64 nuse = le64_from_bytes(info->nuse);

        INFO("Namespace ID checked: %u", info->nsid);
        INFO("Namespace Size (NSZE): %" PRIu64 " LBA", nsze);
        INFO("Namespace Capacity (NCAP): %" PRIu64 " LBA", ncap);
        INFO("Namespace Utilization (NUSE): %" PRIu64 " LBA", nuse);
        if (info->lba_size_bytes > 0U)
        {
            unsigned __int128 capacity_bytes;

            INFO("LBA size: %" PRIu64 " bytes", info->lba_size_bytes);
            capacity_bytes = (unsigned __int128)nsze * (unsigned __int128)info->lba_size_bytes;
            print_u128_value("Namespace capacity (NSZE x LBA size)", capacity_bytes);
        }
        else
        {
            INFO("LBA size: unknown (LBADS out of range); capacity in bytes not computed");
        }
        print_u128_field("NVM Capacity (NVMCAP)", info->nvmcap);
    }
    return 0;
}

static void print_usage(const char *prog)
{
    fprintf(stderr, "Usage: %s <nvme-device> <bdf>\n", prog);
    fprintf(stderr, "  <nvme-device>  NVMe device path, e.g. /dev/nvme0n1 (requires root/sudo)\n");
    fprintf(stderr, "  <bdf>          PCI BDF, e.g. 00:03.0 (currently informational only)\n");
    fprintf(stderr, "Exit codes: 0 = health PASS, 1 = execution error (checks incomplete),\n");
    fprintf(stderr, "            2 = health WARN, 3 = health FAIL\n");
}

int main(int argc, char *argv[])
{
    const char *ctrl, *bdf;
    int fd;
    struct analysis_info info;
    struct nvme_passthru_cmd adm_cmd;
    void *payload;
    U32 payload_len = LC_IN_BYTES;
    U32 num_of_ns = 0U;
    U32 target_nsid = DEFAULT_NSID;
    U32 supported_log_pages[8] = {0U}; // 256 bits, each bit represents a log page
    bool supported_known = false;
    /* Exit-code model: an execution error (a check could not run)
     * yields exit 1 and takes precedence; otherwise the SMART
     * health verdict decides (PASS 0, WARN 2, FAIL 3). When SMART
     * is unavailable there is no verdict, which is itself an
     * execution error. An optional log page (LID 00h/0Dh/C0h) that
     * the device rejects with SC=02h is not an execution error: it
     * is skipped with an INFO line (classify_log_page_fetch) so
     * the verdict exit code still surfaces. */
    bool exec_error = false;
    bool have_verdict = false;
    enum health_verdict verdict = HEALTH_PASS;

    if (argc != 3)
    {
        fprintf(stderr, "[ERROR] invalid number of arguments: got %d, expected 2\n", argc - 1);
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }

    ctrl = argv[1];
    bdf  = argv[2];
    fd = open(ctrl, O_RDWR);
    if (fd < 0)
    {
        fprintf(stderr, "[ERROR] failed to open device '%s': %s\n", ctrl, strerror(errno));
        return EXIT_FAILURE;
    }
    INFO("Device opened successfully: %s (BDF %s; BDF is currently informational only)", ctrl, bdf);

    payload = malloc(payload_len);
    if (payload == NULL)
    {
        fprintf(stderr, "[ERROR] failed to allocate %u-byte payload buffer: %s\n",
                payload_len, strerror(errno));
        close(fd);
        return EXIT_FAILURE;
    }

    memset(&info, 0, sizeof(info));
    info.nsid = target_nsid;

    /* Identify Controller. NSID is not applicable for CNS 01h and is
     * set to 0. Without NN from this step the namespace checks below
     * cannot run, so a failure here is fatal. */
    if (send_admin_cmd(fd, &adm_cmd, IDENTIFY_OPCODE, NONE, payload, payload_len, CNS_IDENTIFY_CTRL, NONE, NONE, NONE, NONE) == 0)
    {
        const struct identify_ctrl_data *ctrl_data = (const struct identify_ctrl_data *)payload;

        memcpy(info.vid, ctrl_data->vid, sizeof(info.vid));
        memcpy(info.ssvid, ctrl_data->ssvid, sizeof(info.ssvid));
        memcpy(info.sn, ctrl_data->sn, sizeof(info.sn));
        memcpy(info.mn, ctrl_data->mn, sizeof(info.mn));
        memcpy(info.fr, ctrl_data->fr, sizeof(info.fr));
        memcpy(info.tnvmcap, ctrl_data->tnvmcap, sizeof(info.tnvmcap));
        memcpy(info.unvmcap, ctrl_data->unvmcap, sizeof(info.unvmcap));
        num_of_ns = le32_from_bytes(ctrl_data->nn);
        info.nn = num_of_ns;
        info.ctrl_valid = true;
    }
    else
    {
        fprintf(stderr, "[ERROR] Identify Controller (CNS 0x%02x) failed; cannot continue\n",
                CNS_IDENTIFY_CTRL);
        free(payload);
        close(fd);
        return EXIT_FAILURE;
    }

    if (num_of_ns == 0U)
    {
        WARN("Controller reports NN=0; namespace checks are skipped and SMART will use broadcast NSID 0x%08x",
             NSID_BROADCAST);
        target_nsid = NSID_BROADCAST;
        info.nsid = target_nsid;
    }

    /* Identify Namespace for the explicit target NSID. The same
     * target_nsid is used for the SMART log page below so both steps
     * refer to the same namespace. (Multi-namespace iteration over
     * 1..NN is planned; see README.) */
    if (num_of_ns > 0U)
    {
        if (send_admin_cmd(fd, &adm_cmd, IDENTIFY_OPCODE, target_nsid, payload, payload_len, CNS_IDENTIFY_NS, NONE, NONE, NONE, NONE) == 0)
        {
            const struct identify_ns_data *ns_data = (const struct identify_ns_data *)payload;

            memcpy(info.nsze, ns_data->nsze, sizeof(info.nsze));
            memcpy(info.ncap, ns_data->ncap, sizeof(info.ncap));
            memcpy(info.nuse, ns_data->nuse, sizeof(info.nuse));
            /* NVMCAP is a 128-bit field: copy all 16 bytes. The
             * previous code copied only sizeof(U64) bytes and
             * silently truncated the capacity. */
            memcpy(info.nvmcap, ns_data->nvmcap, sizeof(info.nvmcap));
            info.lba_size_bytes = lba_size_from_ns(ns_data);
            info.ns_valid = true;
        }
        else
        {
            fprintf(stderr, "[ERROR] Identify Namespace (NSID %u) failed\n", target_nsid);
            exec_error = true;
        }
    }

    /* Get Supported Log Pages (LID 00h, 1024 bytes: 256 entries of
     * 4 bytes, bit 0 of each entry means "supported"). This page
     * is optional: a device that rejects it with SC=02h (observed
     * on QEMU's NVMe model) is skipped with an INFO line and the
     * support-gated checks below fall back to attempting SMART and
     * PEL directly; only a real fetch failure is an execution
     * error. */
    {
        int sup_status = get_log_page(fd, &adm_cmd, LID_SUP_LOG_PAGES, NONE,
                                      payload, 1024U, 0U);

        if (sup_status == 0)
        {
            U16 i;

            supported_known = true;
            for (i = 0U; i <= 0xFFU; i++)
            {
                if (((U8 *)payload)[i * 4U] & 1U)
                {
                    SET_BIT(supported_log_pages, LOG_PAGE_BITS_PER_WORD, i);
                }
            }
        }
        else if (classify_log_page_fetch(LID_SUP_LOG_PAGES, sup_status) ==
                 LOG_PAGE_FETCH_SKIPPED_UNSUPPORTED)
        {
            INFO("Supported Log Pages (LID 0x%02x) not supported by device (SC=0x02), skipped; support checks will be skipped",
                 LID_SUP_LOG_PAGES);
        }
        else
        {
            fprintf(stderr, "[ERROR] Get Supported Log Pages (LID 0x%02x) failed; support checks will be skipped\n",
                    LID_SUP_LOG_PAGES);
            exec_error = true;
        }
    }

    /* Get SMART/Health Information log page (LID 02h).
     * NSID semantics: a specific NSID requests namespace-level SMART
     * data; NSID_BROADCAST (FFFFFFFFh) requests controller-level
     * SMART data. The previous code passed num_of_ns (NN) as the
     * NSID, which is wrong: NN is a count, not an identifier, and it
     * only happened to equal NSID 1 when NN==1. Use target_nsid, the
     * same explicit NSID as Identify Namespace above. SMART is
     * required for the verdict, so any fetch failure here -
     * including SC=02h - stays an execution error; the SC=02h skip
     * in classify_log_page_fetch applies only to optional pages. */
    if (supported_known && !CHK_BIT(supported_log_pages, LOG_PAGE_BITS_PER_WORD, LID_SMART_INFO))
    {
        INFO("SMART/Health log page (LID 0x%02x) is not reported as supported; no health verdict is possible", LID_SMART_INFO);
        exec_error = true;
    }
    else
    {
        if (get_log_page(fd, &adm_cmd, LID_SMART_INFO, target_nsid, payload, SMART_LOG_LEN, 0U) == 0)
        {
            struct smart_health smart;
            struct health_assessment assessment;

            if (parse_smart_health((const U8 *)payload, SMART_LOG_LEN, &smart) == 0 &&
                assess_smart_health(&smart, &assessment) == 0)
            {
                print_smart_health(stdout, &smart, &assessment);
                verdict = assessment.verdict;
                have_verdict = true;
            }
            else
            {
                fprintf(stderr, "[ERROR] failed to parse SMART/Health log page data\n");
                exec_error = true;
            }
        }
        else
        {
            fprintf(stderr, "[ERROR] Get SMART/Health log page (LID 0x%02x, NSID %u) failed\n",
                    LID_SMART_INFO, target_nsid);
            exec_error = true;
        }
    }

    /* Get Persistent Event Log (LID 0Dh): read the header for the
     * Total Log Length, fetch the complete log in chunks, and
     * summarize the events by type (per-type payloads are listed
     * by type and length, not decoded). */
    if (supported_known && !CHK_BIT(supported_log_pages, LOG_PAGE_BITS_PER_WORD, LID_PERSISTENT_EVENT_LOG))
    {
        INFO("Persistent Event Log (LID 0x%02x) is not reported as supported; skipping", LID_PERSISTENT_EVENT_LOG);
    }
    else if (check_persistent_event_log(fd, &adm_cmd) < 0)
    {
        /* Return 1 (SC=02h, device does not support the PEL) is a
         * skip, not an execution error; see the function's
         * contract. Only -1 lands here. */
        exec_error = true;
    }

    if (CHK_BIT(supported_log_pages, LOG_PAGE_BITS_PER_WORD, LID_TLMY_HOST_INIT_LOG))
    {
        /* Get Telemetry Host-Initiated log page (LID 07h, OCP).
         * Fetch-only: telemetry data areas are vendor-defined and
         * are not decoded by this tool. */
        if (get_log_page(fd, &adm_cmd, LID_TLMY_HOST_INIT_LOG, NONE, payload, 512U, 0U) == 0)
        {
            INFO("Telemetry Host-Initiated log page fetched (512 bytes); telemetry contents are vendor-defined and are not decoded");
        }
        else
        {
            fprintf(stderr, "[ERROR] Get Telemetry Host-Initiated log page (LID 0x%02x) failed\n",
                    LID_TLMY_HOST_INIT_LOG);
            exec_error = true;
        }
    }

    if (CHK_BIT(supported_log_pages, LOG_PAGE_BITS_PER_WORD, LID_SMART_INFO_EXT))
    {
        /* Get OCP SMART Extended log page (LID C0h) and parse it
         * with the OCP Datacenter SSD layout. The parser reports
         * whether the page GUID matches the OCP C0h GUID; a
         * mismatch warns that the layout may be vendor-specific.
         * The page is optional: SC=02h (device does not implement
         * it despite the Supported Log Pages bit) is skipped, not
         * an execution error. */
        {
            int ocp_status = get_log_page(fd, &adm_cmd, LID_SMART_INFO_EXT, NONE,
                                          payload, OCP_SMART_EXT_LEN, 0U);

            if (ocp_status == 0)
            {
                struct ocp_smart_ext ext;

                if (parse_ocp_smart_ext((const U8 *)payload, OCP_SMART_EXT_LEN, &ext) == 0)
                {
                    print_ocp_smart_ext(stdout, &ext);
                }
                else
                {
                    fprintf(stderr, "[ERROR] failed to parse OCP SMART Extended log page data\n");
                    exec_error = true;
                }
            }
            else if (classify_log_page_fetch(LID_SMART_INFO_EXT, ocp_status) ==
                     LOG_PAGE_FETCH_SKIPPED_UNSUPPORTED)
            {
                INFO("OCP SMART Extended log page (LID 0x%02x) not supported by device (SC=0x02), skipped",
                     LID_SMART_INFO_EXT);
            }
            else
            {
                fprintf(stderr, "[ERROR] Get OCP SMART Extended log page (LID 0x%02x) failed\n",
                        LID_SMART_INFO_EXT);
                exec_error = true;
            }
        }
    }

    if (print_info(&info) != 0)
    {
        exec_error = true;
    }

    free(payload);
    if (close(fd) < 0)
    {
        fprintf(stderr, "[ERROR] failed to close device '%s': %s\n", ctrl, strerror(errno));
        exec_error = true;
    }
    else
    {
        INFO("Device closed successfully");
    }

    if (exec_error || !have_verdict)
    {
        INFO("Overall result: execution error (exit code %d); checks are incomplete",
             NVME_CHECKER_EXIT_EXEC_ERROR);
        return NVME_CHECKER_EXIT_EXEC_ERROR;
    }
    INFO("Overall result: health %s (exit code %d)", health_verdict_name(verdict),
         health_verdict_exit_code(verdict));
    return health_verdict_exit_code(verdict);
}

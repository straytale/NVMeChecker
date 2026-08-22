#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <linux/nvme_ioctl.h>

typedef unsigned char       U8;
typedef unsigned short     U16;
typedef unsigned int       U32;
typedef unsigned long long U64;

#define DEBUG_MODE  (1U)

#define TRUE  (1U)
#define FALSE (0U)
#define NONE  (0U)
#define DW_IN_BYTES     (4U)
#define SECTOR_IN_BYTES (512U)
#define LC_IN_BYTES     (4096U)

#define GET_BIT(X, type, bit_num)       (((X[bit_num / type]) >> (bit_num % type)) & 1U)
#define SET_BIT(X, type, bit_num)       ((X[bit_num / type]) |= (1U << (bit_num % type)))
#define CHK_BIT(X, type, bit_num)       (((X[bit_num / type]) & (1U << (bit_num % type))) != 0U)

#define ASSERT(fmt, ...) \
    do { \
        fprintf(stderr, "[ASSERT] " fmt "\n\r", ##__VA_ARGS__); \
        while (1); \
    } while (0)

#if DEBUG_MODE
#define INFO(fmt, ...) \
    do { \
        fprintf(stdout, "[INFO] " fmt "\n\r", ##__VA_ARGS__); \
    } while (0)

#define WARN(fmt, ...) \
    do { \
        fprintf(stdout, "[WARN] " fmt "\n\r", ##__VA_ARGS__); \
    } while (0)

#else
#define INFO(fmt, ...)
#define WARN(fmt, ...)
#endif

// NVMe Spec 2.1
#define IDENTIFY_OPCODE       (0x06U)
#define     CNS_IDENTIFY_NS          (0x00U)
#define     CNS_IDENTIFY_CTRL        (0x01U)

#define GET_LOG_PAGE_OPCODE   (0x02U)
#define     LID_SUP_LOG_PAGES        (0x00U)
#define     LID_ERROR_INFO           (0x01U)
#define     LID_SMART_INFO           (0x02U)
#define     LID_DEVICE_SELF_TEST     (0x06U)
#define     LID_TLMY_HOST_INIT_LOG   (0x07U) // OCP Spec
#define     LID_PERSISTENT_EVENT_LOG (0x0DU)
#define     LID_SMART_INFO_EXT       (0xC0U) // OCP Spec
#define     LID_TLMY_STRING          (0xC9U) // OCP Spec

struct analysis_info
{
    /* identify controller data */
    U8  vid[2U];       // PCI Vendor ID
    U8  ssvid[2U];     // PCI Subsystem Vendor ID
    U8  sn[20U];       // Serial Number
    U8  mn[40U];       // Model Number
    U8  fr[8U];        // Firmware Revision

    /* identify namespace data */
    U8  nsze[8U];      // Namespace Size (Total LBA Capacity)
    U8  ncap[8U];      // Namespace Capacity (Maximum Allocatable LBA)
    U8  nuse[8U];      // Namespace Utilization (Current Allocated LBA)
    U8  nvmcap[16U];   // NVM Capacity (Total bytes allocated to NS)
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

int send_admin_cmd(int fd, struct nvme_passthru_cmd *cmd, U8 opcode, U32 nsid, void *payload, U32 data_len, U32 dw10, U32 dw11, U32 dw12, U32 dw13, U32 timeout_ms)
{
    if (fd == NONE || cmd == NULL)
    {
        ASSERT("invalid input parameters");
    }
    memset(cmd, 0, sizeof(struct nvme_passthru_cmd));
    cmd->opcode = opcode;
    cmd->nsid = nsid;
    cmd->addr = (U64)payload;
    cmd->data_len = data_len;
    cmd->cdw10 = dw10;
    cmd->cdw11 = dw11;
    cmd->cdw12 = dw12;
    cmd->cdw13 = dw13;
    cmd->timeout_ms = (timeout_ms == NONE) ? 1000U : timeout_ms;

    int status = ioctl(fd, NVME_IOCTL_ADMIN_CMD, cmd);
    if (status < 0) 
    {
        ASSERT("ioctl failed opcode is 0x%02x, dw10 is 0x%08x", cmd->opcode, cmd->cdw10);
    }
    else
    {
        if (status != 0)
        {
            U8 sc  = (U8)(status & 0xFFU);          // Bits [07:00]
            U8 sct = (U8)((status >> 8U) & 0x07U);  // Bits [10:08]

            WARN("CMD failed! opcode is 0x%02x, dw10 is 0x%08x, SCT: 0x%01x, SC: 0x%02x", cmd->opcode, cmd->cdw10, sct, sc);
        }
        else
        {
            INFO("CMD succeeded! opcode is 0x%02x, dw10 is 0x%08x", cmd->opcode, cmd->cdw10);
        }
    }
    return status;
}

void print_info(struct analysis_info *info)
{
    if (info == NULL)
    {
        ASSERT("invalid input parameters");
    }
    INFO("PCI Vendor ID: 0x%02x%02x", info->vid[1U], info->vid[0U]);
    INFO("PCI Subsystem Vendor ID: 0x%02x%02x", info->ssvid[1U], info->ssvid[0U]);
    INFO("Serial Number: %.*s", (U8)sizeof(info->sn), info->sn);
    INFO("Model Number: %.*s", (U8)sizeof(info->mn), info->mn);
    INFO("Firmware Revision: %.*s", (U8)sizeof(info->fr), info->fr);
    INFO("Namespace size: 0x%02x%02x%02x%02x%02x%02x%02x%02x", info->nsze[7U], info->nsze[6U], info->nsze[5U], info->nsze[4U], info->nsze[3U], info->nsze[2U], info->nsze[1U], info->nsze[0U]);
    INFO("Namespace capacity: 0x%02x%02x%02x%02x%02x%02x%02x%02x", info->ncap[7U], info->ncap[6U], info->ncap[5U], info->ncap[4U], info->ncap[3U], info->ncap[2U], info->ncap[1U], info->ncap[0U]);
    INFO("Namespace utilization: 0x%02x%02x%02x%02x%02x%02x%02x%02x", info->nuse[7U], info->nuse[6U], info->nuse[5U], info->nuse[4U], info->nuse[3U], info->nuse[2U], info->nuse[1U], info->nuse[0U]);
    INFO("NVM Capacity: 0x%02x%02x%02x%02x%02x%02x%02x%02x", info->nvmcap[7U], info->nvmcap[6U], info->nvmcap[5U], info->nvmcap[4U], info->nvmcap[3U], info->nvmcap[2U], info->nvmcap[1U], info->nvmcap[0U]);
}

int main(int argc, char *argv[])
{
    const char *ctrl, *bdf;
    int fd;
    struct analysis_info info;
    struct nvme_passthru_cmd adm_cmd;
    void* payload;
    U32 payload_len = LC_IN_BYTES;
    U32 num_of_ns = 1U;
    U32 supported_log_pages[8] = {0U}; // 256 bits, each bit represents a log page
    U32 dw10, dw11, dw12, dw13, timeout_ms, numdl;
    
#if DEBUG_MODE
    SET_BIT(supported_log_pages, sizeof(supported_log_pages), LID_TLMY_HOST_INIT_LOG);
    SET_BIT(supported_log_pages, sizeof(supported_log_pages), LID_SMART_INFO_EXT);
#endif

    if (argc != 3U)
    {
        ASSERT("invalid number of arguments");
    }

    ctrl = argv[1];
    bdf  = argv[2];
    fd = open(ctrl, O_RDWR);
    if (fd < 0) 
    {
        ASSERT("opening device failed");
    }
#if DEBUG_MODE
    else
    {
        INFO("device opened successfully");
    }
#endif

    payload = malloc(payload_len);
    if (payload == NULL)
    {
        ASSERT("malloc failed");
    }

    // identify ctrl
    if (send_admin_cmd(fd, &adm_cmd, IDENTIFY_OPCODE, NONE, payload, payload_len, CNS_IDENTIFY_CTRL, NONE, NONE, NONE, NONE) == 0)
    {
        memcpy(&info.vid, ((struct identify_ctrl_data*)payload)->vid, sizeof(info.vid));
        memcpy(&info.ssvid, ((struct identify_ctrl_data*)payload)->ssvid, sizeof(info.ssvid));
        memcpy(&info.sn, ((struct identify_ctrl_data*)payload)->sn, sizeof(info.sn));
        memcpy(&info.mn, ((struct identify_ctrl_data*)payload)->mn, sizeof(info.mn));
        memcpy(&info.fr, ((struct identify_ctrl_data*)payload)->fr, sizeof(info.fr));
        num_of_ns = ((struct identify_ctrl_data*)payload)->nn[0] | (((struct identify_ctrl_data*)payload)->nn[1] << 8U) | (((struct identify_ctrl_data*)payload)->nn[2] << 16U) | (((struct identify_ctrl_data*)payload)->nn[3] << 24U);
    }

    // identify ns
    if (num_of_ns > 0U)
    {
        if (send_admin_cmd(fd, &adm_cmd, IDENTIFY_OPCODE, 1U, payload, payload_len, CNS_IDENTIFY_NS, NONE, NONE, NONE, NONE) == 0)
        {
            memcpy(&info.nsze, ((struct identify_ns_data*)payload)->nsze, sizeof(U64));
            memcpy(&info.ncap, ((struct identify_ns_data*)payload)->ncap, sizeof(U64));
            memcpy(&info.nuse, ((struct identify_ns_data*)payload)->nuse, sizeof(U64));
            memcpy(&info.nvmcap, ((struct identify_ns_data*)payload)->nvmcap, sizeof(U64));
        }
    }

    // get supported log pages
    numdl = 1024U / DW_IN_BYTES - 1U;
    dw10  = (numdl << 16) | LID_SUP_LOG_PAGES;
    if (send_admin_cmd(fd, &adm_cmd, GET_LOG_PAGE_OPCODE, NONE, payload, payload_len, dw10, NONE, NONE, NONE, NONE) == 0)
    {
        // TODO: parse supported log pages data
        // TODO: set supported_log_pages variable based on the parsed data
    }

    // get error info log page
    numdl = 64U / DW_IN_BYTES - 1U;
    dw10  = (numdl << 16) | LID_ERROR_INFO;
    if (send_admin_cmd(fd, &adm_cmd, GET_LOG_PAGE_OPCODE, NONE, payload, payload_len, dw10, NONE, NONE, NONE, NONE) == 0)
    {
        // TODO: parse error info log page data
    }

    // get smart log page
    numdl = 512U / DW_IN_BYTES - 1U;
    dw10  = (numdl << 16) | LID_SMART_INFO;
    if (send_admin_cmd(fd, &adm_cmd, GET_LOG_PAGE_OPCODE, num_of_ns, payload, payload_len, dw10, NONE, NONE, NONE, NONE) == 0)
    {
        // TODO: parse smart log page data
    }
    

    // get persistent event log page
    numdl = 512U / DW_IN_BYTES - 1U;
    dw10  = (numdl << 16) | LID_PERSISTENT_EVENT_LOG;
    if (send_admin_cmd(fd, &adm_cmd, GET_LOG_PAGE_OPCODE, NONE, payload, payload_len, dw10, NONE, NONE, NONE, NONE) == 0)
    {
        // TODO: get TLL and then parse persistent event log page data
    }

    if (CHK_BIT(supported_log_pages, sizeof(supported_log_pages), LID_TLMY_HOST_INIT_LOG))
    {
        // get tlmy host init log page
        numdl = 512U / DW_IN_BYTES - 1U;
        dw10  = (numdl << 16) | LID_TLMY_HOST_INIT_LOG;
        if (send_admin_cmd(fd, &adm_cmd, GET_LOG_PAGE_OPCODE, NONE, payload, payload_len, dw10, NONE, NONE, NONE, NONE) == 0)
        {
            // TODO: parse tlmy host init log page data
        }
    }

    if (CHK_BIT(supported_log_pages, sizeof(supported_log_pages), LID_SMART_INFO_EXT))
    {
        // get smart info extended log page
        numdl = 512U / DW_IN_BYTES - 1U;
        dw10  = (numdl << 16) | LID_SMART_INFO_EXT;
        if (send_admin_cmd(fd, &adm_cmd, GET_LOG_PAGE_OPCODE, NONE, payload, payload_len, dw10, NONE, NONE, NONE, NONE) == 0)
        {
            // TODO: chk if the log page is defined in the OCP spec, if yes, parse the log page data
            // TODO: parse error recovery log page data
        }
    }

    print_info(&info);

    free((void*)payload);
    close(fd);

    INFO("device closed successfully");
}
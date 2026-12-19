/*
 * nvme_parse.h - pure parsing and health assessment for NVMe log pages.
 *
 * Everything in this module operates on caller-provided byte buffers
 * only: no ioctl, no file I/O except printing to a caller-provided
 * FILE*. That separation is what makes the parsing logic unit
 * testable with synthetic buffers (see tests/test_parse.c) without
 * NVMe hardware.
 *
 * Field layouts follow:
 *  - SMART/Health Information (LID 02h): NVMe Base Specification,
 *    "SMART / Health Information Log Page" (512 bytes).
 *  - Persistent Event Log (LID 0Dh): NVMe Base Specification,
 *    "Persistent Event Log" header and event entry formats.
 *  - SMART/Health Information Extended (LID C0h): OCP Datacenter
 *    NVMe SSD Specification v2.5, section 4.8.6.
 *
 * All multi-byte fields in these log pages are little-endian.
 */
#ifndef NVME_PARSE_H
#define NVME_PARSE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

typedef uint8_t  U8;
typedef uint16_t U16;
typedef uint32_t U32;
typedef uint64_t U64;

/* 128-bit fields use unsigned __int128 (GCC/Clang, 64-bit targets).
 * The __extension__ typedef keeps -Wpedantic quiet about the GNU
 * extension while the rest of the code stays strictly checked. */
#if !defined(__SIZEOF_INT128__)
#error "nvme_parse requires a 64-bit GCC/Clang target with unsigned __int128 support"
#endif
__extension__ typedef unsigned __int128 u128_t;

/* ---- little-endian helpers (shared with main.c) --------------------- */

U16 le16_from_bytes(const U8 *p);
U32 le32_from_bytes(const U8 *p);
U64 le64_from_bytes(const U8 *p);
u128_t le128_from_bytes(const U8 *p);

/* Format an u128_t as a decimal string. buf_len >= 40
 * holds every possible value (39 digits + NUL). */
void format_u128(u128_t value, char *buf, size_t buf_len);

/* =====================================================================
 * Log page IDs and fetch-outcome classification
 * ===================================================================== */

#define NVME_LID_SUPPORTED_LOG_PAGES  (0x00U)
#define NVME_LID_SMART_HEALTH         (0x02U)
#define NVME_LID_PERSISTENT_EVENT_LOG (0x0DU)
#define NVME_LID_OCP_SMART_EXT        (0xC0U)

/* NVMe completion status as returned to userspace by the Linux
 * NVME_IOCTL_ADMIN_CMD passthru ioctl: the kernel strips the phase
 * bit, so the Status Code (SC) occupies bits [7:0] and the Status
 * Code Type (SCT) bits [10:8]. Higher bits may also be set (e.g.
 * Do Not Retry at bit 14), so SC must always be extracted by field,
 * never by comparing the whole status value. These helpers are
 * valid for status >= 0; a negative ioctl result is a transport
 * failure, not a device status. */
#define NVME_SCT_GENERIC      (0U)
#define NVME_SC_INVALID_FIELD (0x02U) /* Generic: Invalid Field in Command */

U8 nvme_status_sc(int status);
U8 nvme_status_sct(int status);

/* How a log-page fetch result affects the run. */
enum log_page_fetch_outcome
{
    LOG_PAGE_FETCH_OK = 0,              /* fetch succeeded */
    LOG_PAGE_FETCH_SKIPPED_UNSUPPORTED, /* optional page, device answered SC=02h: skip, not an error */
    LOG_PAGE_FETCH_EXEC_ERROR           /* fetch really failed: execution error (exit 1) */
};

/* Classify a log-page fetch result. status follows the
 * send_admin_cmd() convention in main.c: 0 = success, -1 =
 * ioctl/transport failure, >0 = device completion status (field
 * layout above).
 *
 * SC=02h (Invalid Field in Command, SCT Generic) means the device
 * does not implement the request as issued. For the optional log
 * pages this tool reads (Supported Log Pages 00h, Persistent Event
 * Log 0Dh, OCP SMART Extended C0h) that is treated as "not
 * supported, skipped", so the SMART health verdict still decides
 * the exit code. Every other failure - transport errors, timeouts,
 * any other SC or SCT, and any failure of the required SMART page
 * (02h) - is an execution error. */
enum log_page_fetch_outcome classify_log_page_fetch(U8 lid, int status);

/* =====================================================================
 * SMART / Health Information log page (LID 02h), 512 bytes
 * ===================================================================== */

#define SMART_LOG_LEN 512U

/* Critical Warning (byte 0) bit meanings, NVMe Base Specification:
 *   bit 0: available spare space has fallen below the threshold
 *   bit 1: a temperature is above an over-temperature threshold or
 *          below an under-temperature threshold
 *   bit 2: NVM subsystem reliability has been degraded due to
 *          significant media-related errors or an internal error
 *   bit 3: the media has been placed in read-only mode
 *   bit 4: the volatile memory backup device has failed
 *   bit 5: a persistent memory region has become read-only or
 *          unreliable (newer revisions; treated like the others)
 *   bits 6-7: reserved
 */
#define SMART_CW_SPARE_BELOW_THRESHOLD (1U << 0U)
#define SMART_CW_TEMPERATURE           (1U << 1U)
#define SMART_CW_RELIABILITY_DEGRADED  (1U << 2U)
#define SMART_CW_READ_ONLY             (1U << 3U)
#define SMART_CW_VOLATILE_BACKUP_FAIL  (1U << 4U)
#define SMART_CW_PMR_UNRELIABLE        (1U << 5U)

struct smart_health
{
    U8  critical_warning;          /* byte 0 */
    U16 composite_temp_kelvin;     /* bytes 2:1 */
    int composite_temp_celsius;    /* kelvin - 273; valid only if kelvin != 0 */
    U8  available_spare_pct;       /* byte 3, normalized 0-100 */
    U8  available_spare_threshold; /* byte 4, normalized 0-100 */
    U8  percentage_used;           /* byte 5, may exceed 100 */
    U8  endurance_group_cw;        /* byte 6, Endurance Group Critical Warning Summary */

    /* 128-bit counters. Data Units are in units of 512,000 bytes
     * (1000 * 512) per the NVMe specification. */
    u128_t data_units_read;        /* bytes 47:32 */
    u128_t data_units_written;     /* bytes 63:48 */
    u128_t host_read_commands;     /* bytes 79:64 */
    u128_t host_write_commands;    /* bytes 95:80 */
    u128_t controller_busy_minutes;/* bytes 111:96 */
    u128_t power_cycles;           /* bytes 127:112 */
    u128_t power_on_hours;         /* bytes 143:128 */
    u128_t unsafe_shutdowns;       /* bytes 159:144 */
    u128_t media_errors;           /* bytes 175:160 */
    u128_t num_error_log_entries;  /* bytes 191:176 */

    U32 warning_temp_time_min;     /* bytes 195:192 */
    U32 critical_temp_time_min;    /* bytes 199:196 */
    U16 temp_sensors_kelvin[8];    /* bytes 215:200, 0 = not reported */
    U32 thermal_mgmt_temp1_trans_count; /* bytes 219:216 */
    U32 thermal_mgmt_temp2_trans_count; /* bytes 223:220 */
    U32 thermal_mgmt_temp1_total_sec;   /* bytes 227:224 */
    U32 thermal_mgmt_temp2_total_sec;   /* bytes 231:228 */
};

/* Parse a 512-byte SMART/Health log page. Returns 0 on success,
 * -1 on NULL arguments or len < SMART_LOG_LEN. */
int parse_smart_health(const U8 *buf, size_t len, struct smart_health *out);

/* Convert a Data Units counter (512,000-byte units) to bytes,
 * saturating at 2^128-1 instead of wrapping. */
u128_t smart_data_units_to_bytes(u128_t units);

/* ---- health assessment ---------------------------------------------- */

enum health_verdict
{
    HEALTH_PASS = 0,
    HEALTH_WARN = 1,
    HEALTH_FAIL = 2
};

/* Reason bits recorded in struct health_assessment. FAIL reasons and
 * WARN reasons are kept in separate masks so the report can show
 * exactly which rule fired at which severity. */
#define HEALTH_REASON_CRITICAL_WARNING   (1U << 0U) /* FAIL */
#define HEALTH_REASON_SPARE_BELOW_THRESH (1U << 1U) /* FAIL */
#define HEALTH_REASON_TEMP_CRITICAL      (1U << 2U) /* FAIL */
#define HEALTH_REASON_SPARE_NEAR_THRESH  (1U << 3U) /* WARN */
#define HEALTH_REASON_PCT_USED_EXHAUSTED (1U << 4U) /* WARN */
#define HEALTH_REASON_PCT_USED_ELEVATED  (1U << 5U) /* WARN */
#define HEALTH_REASON_MEDIA_ERRORS       (1U << 6U) /* WARN */
#define HEALTH_REASON_TEMP_ELEVATED      (1U << 7U) /* WARN */
#define HEALTH_REASON_TEMP_NOT_REPORTED  (1U << 8U) /* WARN */

/* Assessment thresholds. The spare and critical-warning rules come
 * straight from the NVMe specification (the threshold byte is set by
 * the vendor; critical warning bit 0 mirrors the spare rule). The
 * temperature and percentage-used cutoffs are engineering heuristics,
 * not spec values:
 *  - 70 C / 85 C: typical NVMe operating range tops out around
 *    70 C (WCTEMP is commonly 70-85 C, CCTEMP 85-95 C). Crossing
 *    70 C warrants attention; 85 C is at or beyond most vendors'
 *    warning thresholds. Where a device reports WCTEMP/CCTEMP in
 *    Identify Controller those values are preferable; this tool
 *    currently uses fixed cutoffs and says so in its output.
 *  - Percentage Used >= 100 means the vendor's rated endurance
 *    estimate is consumed. The spec explicitly allows values above
 *    100 and the drive may keep working, so this is WARN (plan
 *    replacement), not FAIL. >= 90 is an early WARN.
 *  - Media Errors is a lifetime cumulative counter that never
 *    resets; a non-zero value proves integrity events happened but
 *    not that the drive is failing now, so it is WARN. Active
 *    reliability degradation is separately signalled by critical
 *    warning bit 2, which is FAIL.
 *  - Spare within SPARE_NEAR_MARGIN points above the vendor
 *    threshold is an early WARN before the FAIL line is crossed.
 *  - Available Spare 0% with threshold 0% is treated as "not
 *    reported" (some devices and emulators leave both bytes zero)
 *    and both spare rules are skipped. A genuine 0% spare with a
 *    non-zero threshold still FAILs, and Critical Warning bit 0
 *    still FAILs independently of the spare bytes. */
#define HEALTH_TEMP_WARN_CELSIUS   70
#define HEALTH_TEMP_FAIL_CELSIUS   85
#define HEALTH_PCT_USED_WARN       90U
#define HEALTH_PCT_USED_EXHAUSTED  100U
#define HEALTH_SPARE_NEAR_MARGIN   10U

struct health_assessment
{
    enum health_verdict verdict;
    U32 fail_reasons; /* HEALTH_REASON_* mask */
    U32 warn_reasons; /* HEALTH_REASON_* mask */
};

/* Assess parsed SMART data. Returns 0 on success, -1 on NULL args.
 * FAIL dominates WARN dominates PASS. */
int assess_smart_health(const struct smart_health *smart,
                        struct health_assessment *out);

/* Process exit codes for the health verdict. Execution errors (the
 * tool could not complete its checks) use exit code 1 and take
 * precedence over the verdict; see README for the full table. */
#define NVME_CHECKER_EXIT_PASS 0
#define NVME_CHECKER_EXIT_EXEC_ERROR 1
#define NVME_CHECKER_EXIT_WARN 2
#define NVME_CHECKER_EXIT_FAIL 3

int health_verdict_exit_code(enum health_verdict verdict);
const char *health_verdict_name(enum health_verdict verdict);

/* Print the parsed SMART fields, the per-bit Critical Warning
 * decode, every assessment reason that fired, and the verdict.
 * Temperature reason lines quote the fixed 70/85 C heuristics;
 * print_smart_health_ex() (declared with the extended assessment
 * below) quotes the thresholds actually applied. */
void print_smart_health(FILE *out, const struct smart_health *smart,
                        const struct health_assessment *assessment);

/* =====================================================================
 * Persistent Event Log (LID 0Dh)
 *
 * Header (512 bytes): LID @0, Total Number of Events (TNEV) @4,
 * Total Log Length (TLL) @8, Log Revision @16, Log Header Length
 * (LHL) @18, Timestamp @20, Power on Hours @28 (128-bit), Power
 * Cycle Count @44, VID @52, SSVID @54, SN @56, MN @76, SUBNQN @116,
 * Generation Number @372, Reporting Context Information @374,
 * Supported Events Bitmap @480.
 *
 * Each event starts with a 24-byte header: Event Type @0, Event
 * Type Revision @1, Event Header Length (EHL) @2, Event Header
 * Additional Info @3, Controller ID @4, Event Timestamp @6, Port
 * Identifier @14, Vendor Specific Information Length @20, Event
 * Length (EL) @22. The total header size is EHL + 3 bytes (EHL
 * counts the bytes after the EHL byte itself); the event data of
 * EL bytes follows the header. Per-type event payloads are not
 * decoded by this tool; events are counted and listed by type and
 * length.
 * ===================================================================== */

#define PEL_HEADER_LEN 512U
#define PEL_EVENT_HEADER_MIN 24U
#define PEL_MAX_LISTED_EVENTS 16U

struct pel_header
{
    U8  lid;
    U32 total_number_of_events; /* TNEV */
    U64 total_log_length;       /* TLL, bytes including the header */
    U8  log_revision;
    U16 log_header_length;      /* LHL */
    U64 timestamp;
    u128_t power_on_hours;
    U64 power_cycle_count;
    U16 vid;
    U16 ssvid;
    char sn[21];
    char mn[41];
    U16 generation_number;
    U32 reporting_context_info;
};

struct pel_event_info
{
    U8  event_type;
    U8  event_type_revision;
    U8  event_header_length;    /* raw EHL value */
    U8  event_header_additional_info;
    U16 controller_id;
    U64 event_timestamp;
    U16 port_identifier;
    U16 vendor_specific_info_length;
    U16 event_length;           /* EL: payload bytes after the header */
    U32 total_length;           /* header (EHL+3) + EL */
    size_t payload_offset;      /* byte offset of the payload in the log buffer */
};

struct pel_summary
{
    U32 type_counts[256];
    U32 events_parsed;
    bool truncated;  /* buffer ended in the middle of an event */
    bool malformed;  /* an event header was structurally invalid */
    struct pel_event_info listed[PEL_MAX_LISTED_EVENTS];
    U32 listed_count;
};

/* Buffer size needed to fetch a PEL of total_log_length bytes.
 * Log page transfers are dword-granular, so the final chunk is
 * rounded up to a 4-byte multiple; the allocation must cover that
 * rounded length or the last transfer writes past the buffer. */
static inline size_t pel_buffer_size(U64 total_log_length)
{
    return (size_t)((total_log_length + 3U) & ~(U64)3U);
}

/* Parse the 512-byte PEL header. Returns 0 on success, -1 on NULL
 * args or len < PEL_HEADER_LEN. */
int parse_pel_header(const U8 *buf, size_t len, struct pel_header *out);

/* Walk the events in a PEL buffer (header included). header_len is
 * the byte offset of the first event (normally the LHL value, 512);
 * max_events caps the walk (pass TNEV; 0 means no cap). Stops at
 * the first truncated or malformed event and flags it instead of
 * guessing. Returns 0 on success, -1 on NULL args. */
int parse_pel_events(const U8 *buf, size_t len, size_t header_len,
                     U32 max_events, struct pel_summary *out);

/* Human-readable name for a PEL event type, "Reserved/Unknown" for
 * values this tool does not name. */
const char *pel_event_type_name(U8 event_type);

void print_pel_summary(FILE *out, const struct pel_header *header,
                       const struct pel_summary *summary, size_t bytes_fetched);

/* =====================================================================
 * OCP SMART / Health Information Extended (LID C0h), 512 bytes
 * OCP Datacenter NVMe SSD Specification v2.5, section 4.8.6.
 * ===================================================================== */

#define OCP_SMART_EXT_LEN 512U

struct ocp_smart_ext
{
    u128_t physical_media_units_written; /* bytes 15:0, in bytes */
    u128_t physical_media_units_read;    /* bytes 31:16, in bytes */

    /* Bad NAND blocks: 6-byte raw count + 2-byte normalized value
     * (100 = factory state, 1 = minimum reliable, 0 = unreliable).
     * A Bad System field of all FFh means the Bad User field covers
     * all blocks and the system values are invalid. */
    U64 bad_user_nand_blocks_raw;       /* bytes 37:32 */
    U16 bad_user_nand_blocks_norm;      /* bytes 39:38 */
    bool bad_system_nand_blocks_valid;
    U64 bad_system_nand_blocks_raw;     /* bytes 45:40 */
    U16 bad_system_nand_blocks_norm;    /* bytes 47:46 */

    U64 xor_recovery_count;             /* bytes 55:48 */
    U64 uncorrectable_read_error_count; /* bytes 63:56 */
    U64 soft_ecc_error_count;           /* bytes 71:64 */
    U32 e2e_detected_errors;            /* bytes 75:72 */
    U32 e2e_corrected_errors;           /* bytes 79:76 */
    U8  system_data_pct_used;           /* byte 80 */
    U64 refresh_counts;                 /* bytes 87:81, 7 bytes */
    U32 user_data_erase_count_max;      /* bytes 91:88 */
    U32 user_data_erase_count_min;      /* bytes 95:92 */
    U8  thermal_throttling_event_count; /* byte 96 */
    U8  thermal_throttling_status;      /* byte 97: 0=unthrottled, 1-3=level */
    U8  dssd_spec_major;                /* byte 103 */
    U16 dssd_spec_minor;                /* bytes 102:101 */
    U16 dssd_spec_point;                /* bytes 100:99 */
    U8  dssd_spec_errata;               /* byte 98 */
    U64 pcie_correctable_error_count;   /* bytes 111:104 */
    U32 incomplete_shutdowns;           /* bytes 115:112 */
    U8  pct_free_blocks;                /* byte 120 */
    U16 capacitor_health;               /* bytes 129:128, FFFFh = no PLP */
    U64 unaligned_io_count;             /* bytes 143:136 */
    U64 security_version_number;        /* bytes 151:144 */
    U64 total_nuse;                     /* bytes 159:152 */
    u128_t plp_start_count;  /* bytes 175:160 */
    u128_t endurance_estimate_bytes; /* bytes 191:176 */
    U64 pcie_link_retraining_count;     /* bytes 199:192 */
    U64 power_state_change_count;       /* bytes 207:200 */
    U16 log_page_version;               /* bytes 495:494 */
    U8  log_page_guid[16];              /* bytes 511:496 */
    bool guid_matches_ocp;              /* equals the OCP C0h GUID */
};

/* Parse a 512-byte OCP SMART Extended log page. Returns 0 on
 * success, -1 on NULL args or len < OCP_SMART_EXT_LEN. */
int parse_ocp_smart_ext(const U8 *buf, size_t len, struct ocp_smart_ext *out);

void print_ocp_smart_ext(FILE *out, const struct ocp_smart_ext *ext);

/* =====================================================================
 * Completion status decoding (SC/SCT)
 *
 * The Linux passthru ioctl returns the completion status with the
 * phase bit stripped: SC in bits [7:0], SCT in bits [10:8], More
 * (M) at bit 13 and Do Not Retry (DNR) at bit 14 of the returned
 * value (the kernel shifts the raw Status Field right by one).
 * The name tables below follow the NVMe Base Specification status
 * code tables; unknown values decode to a generic string instead
 * of being guessed.
 * ===================================================================== */

#define NVME_SCT_COMMAND_SPECIFIC  (1U)
#define NVME_SCT_MEDIA_DATA_INTEGRITY (2U)
#define NVME_SCT_PATH_RELATED      (3U)
#define NVME_SCT_VENDOR_SPECIFIC   (7U)

bool nvme_status_more(int status);
bool nvme_status_dnr(int status);
const char *nvme_sct_name(U8 sct);
const char *nvme_sc_name(U8 sct, U8 sc);

/* Write a one-line description such as
 * "Generic / Invalid Field in Command (SCT=0 SC=0x02)" into buf.
 * Returns the number of bytes written (excluding the NUL), or -1
 * on bad arguments. status must be >= 0 (a negative ioctl result
 * is a transport failure, not a device status). */
int nvme_status_describe(int status, char *buf, size_t buf_len);

/* =====================================================================
 * Identify Controller (CNS 01h), 4096 bytes
 *
 * Offsets follow the NVMe Base Specification Identify Controller
 * data structure. Note three regions where older revisions of this
 * tool's private struct copy disagreed with the specification and
 * this parser follows the specification: FGUID is at bytes
 * 127:112 (CRDT1/2/3 at 129:128, 131:130, 133:132), the ANA block
 * starts at ANATT byte 342 (HMMINDS 335:332, HMMAXD 337:336,
 * NSETIDMAX 339:338, ENDGIDMAX 341:340, ANAGRPMAX 347:344,
 * NANAGRPID 351:348, PELS 355:352), and SUBNQN is at bytes
 * 1023:768 (bytes 767:544 are reserved).
 * ===================================================================== */

#define IDENTIFY_CTRL_LEN 4096U
#define IDENTIFY_NS_LEN   4096U

struct identify_controller
{
    U16 vid;                    /* 01:00 */
    U16 ssvid;                  /* 03:02 */
    char sn[21];                /* 23:04, space-padded ASCII */
    char mn[41];                /* 63:24 */
    char fr[9];                 /* 71:64 */
    U8  rab;                    /* 72 */
    U8  ieee[3];                /* 75:73 */
    U8  cmic;                   /* 76 */
    U8  mdts;                   /* 77, max transfer = 2^MDTS * page size */
    U16 cntlid;                 /* 79:78 */
    U32 ver;                    /* 83:80, bits 31:16 major, 15:8 minor, 7:0 tertiary */
    U32 rtd3r;                  /* 87:84, microseconds */
    U32 rtd3e;                  /* 91:88, microseconds */
    U32 oaes;                   /* 95:92 */
    U32 ctratt;                 /* 99:96 */
    U16 rrls;                   /* 101:100 */
    U8  bpcap;                  /* 102 */
    U32 nssl;                   /* 107:104, microseconds */
    U8  plsi;                   /* 108 */
    U8  cntrltype;              /* 111: 1=I/O, 2=Discovery, 3=Admin */
    U8  fguid[16];              /* 127:112 */
    U16 crdt1;                  /* 129:128 */
    U16 crdt2;                  /* 131:130 */
    U16 crdt3;                  /* 133:132 */
    U16 nvmsr;                  /* 253:252 */
    U8  vwci;                   /* 254 */
    U8  mec;                    /* 255 */
    U16 oacs;                   /* 257:256 */
    U8  acl;                    /* 258, zero-based: limit = ACL + 1 */
    U8  aerl;                   /* 259, zero-based */
    U8  frmw;                   /* 260 */
    U8  lpa;                    /* 261 */
    U8  elpe;                   /* 262, zero-based error log entries */
    U8  npss;                   /* 263, zero-based power states */
    U8  avscc;                  /* 264 */
    U8  apsta;                  /* 265 */
    U16 wctemp_kelvin;          /* 267:266 */
    U16 cctemp_kelvin;          /* 269:268 */
    U16 mtfa;                   /* 271:270, 100 ms units */
    U32 hmpre;                  /* 275:272, 4 KiB units */
    U32 hmmin;                  /* 279:276, 4 KiB units */
    u128_t tnvmcap;             /* 295:280 */
    u128_t unvmcap;             /* 311:296 */
    U32 rpmbs;                  /* 315:312 */
    U16 edstt;                  /* 317:316, minutes */
    U8  dsto;                   /* 318 */
    U8  fwug;                   /* 319, 4 KiB units, FFh = no granularity */
    U16 kas;                    /* 321:320, 100 ms units */
    U16 hctma;                  /* 323:322 */
    U16 mntmt_kelvin;           /* 325:324 */
    U16 mxtmt_kelvin;           /* 327:326 */
    U32 sanicap;                /* 331:328 */
    U32 hmminds;                /* 335:332, 4 KiB units */
    U16 hmmaxd;                 /* 337:336 */
    U16 nsetidmax;              /* 339:338 */
    U16 endgidmax;              /* 341:340 */
    U8  anatt;                  /* 342, seconds */
    U8  anacap;                 /* 343 */
    U32 anagrpmax;              /* 347:344 */
    U32 nanagrpid;              /* 351:348 */
    U32 pels;                   /* 355:352, 64 KiB units */
    U16 domainid;               /* 357:356 */
    u128_t megcap;              /* 381:366 */
    U8  sqes;                   /* 512: bits 7:4 max, 3:0 required (2^n) */
    U8  cqes;                   /* 513 */
    U16 maxcmd;                 /* 515:514 */
    U32 nn;                     /* 519:516 */
    U16 oncs;                   /* 521:520 */
    U16 fuses;                  /* 523:522 */
    U8  fna;                    /* 524 */
    U8  vwc;                    /* 525 */
    U16 awun;                   /* 527:526, zero-based LBAs */
    U16 awupf;                  /* 529:528, zero-based LBAs */
    U8  nvscc;                  /* 530 */
    U8  nwpc;                   /* 531 */
    U16 acwu;                   /* 533:532, zero-based LBAs */
    U16 ocfs;                   /* 535:534 */
    U32 sgls;                   /* 539:536 */
    U32 mnan;                   /* 543:540 */
    char subnqn[257];           /* 1023:768, NUL/space padded */
    U32 ioccsz;                 /* 1795:1792, 16-byte units */
    U32 iorcsz;                 /* 1799:1796, 16-byte units */
    U16 icdoff;                 /* 1801:1800, 16-byte units */
    U8  fcatt;                  /* 1802 */
    U8  msdbd;                  /* 1803 */
    U16 ofc;                    /* 1805:1804 */
    /* Power State Descriptors: 32 entries of 32 bytes at 2048.
     * Only the fields most tools display are decoded. */
    U16 ps_max_power[32];       /* PSD bytes 1:0 (MP), units per PS bits */
    U8  ps_flags[32];           /* PSD byte 3: bit0 MPS, bit1 NOPS */
    U32 ps_entry_latency_us[32];/* PSD bytes 7:4 (ENLAT) */
    U32 ps_exit_latency_us[32]; /* PSD bytes 11:8 (EXLAT) */
};

int parse_identify_controller(const U8 *buf, size_t len,
                              struct identify_controller *out);
void print_identify_controller(FILE *out,
                               const struct identify_controller *ctrl,
                               bool verbose);
const char *nvme_controller_type_name(U8 cntrltype);

/* Decode VER into "major.minor.tertiary". */
int format_nvme_version(U32 ver, char *buf, size_t buf_len);

/* =====================================================================
 * Identify Namespace (CNS 00h), 4096 bytes
 * ===================================================================== */

#define IDENTIFY_NS_MAX_LBAF 64U

struct lbaf_entry
{
    U16 metadata_size;      /* MS, bytes 1:0 of the 4-byte entry */
    U8  lbads;              /* LBADS: LBA size = 2^LBADS bytes */
    U8  relative_performance; /* RP, bits 1:0 of byte 3: 0=best */
};

struct identify_namespace
{
    U64 nsze;               /* 07:00, LBAs */
    U64 ncap;               /* 15:08, LBAs */
    U64 nuse;               /* 23:16, LBAs */
    U8  nsfeat;             /* 24 */
    U8  nlbaf;              /* 25, zero-based: formats = NLBAF + 1 */
    U8  flbas;              /* 26 */
    U8  mc;                 /* 27 */
    U8  dpc;                /* 28 */
    U8  dps;                /* 29 */
    U8  nmic;               /* 30 */
    U8  rescap;             /* 31 */
    U8  fpi;                /* 32 */
    U8  dlfeat;             /* 33 */
    U16 nawun;              /* 35:34, zero-based LBAs */
    U16 nawupf;             /* 37:36 */
    U16 nacwu;              /* 39:38 */
    U16 nabsn;              /* 41:40 */
    U16 nabo;               /* 43:42 */
    U16 nabspf;             /* 45:44 */
    U16 noiob;              /* 47:46 */
    u128_t nvmcap;          /* 63:48 */
    U16 npwg;               /* 65:64, zero-based LBAs */
    U16 npwa;               /* 67:66 */
    U16 npdg;               /* 69:68 */
    U16 npda;               /* 71:70 */
    U16 nows;               /* 73:72 */
    U16 mssrl;              /* 75:74 */
    U32 mcl;                /* 79:76 */
    U8  msrc;               /* 80 */
    U32 anagrpid;           /* 95:92 */
    U8  nsattr;             /* 99 */
    U16 nsetid;             /* 101:100 */
    U16 endgid;             /* 103:102 */
    U8  nguid[16];          /* 119:104 */
    U8  eui64[8];           /* 127:120 */
    struct lbaf_entry lbaf[IDENTIFY_NS_MAX_LBAF]; /* 128.., 4 bytes each */
    U32 lbaf_count;         /* min(NLBAF + 1, IDENTIFY_NS_MAX_LBAF) */
    U32 active_lbaf_index;  /* decoded from FLBAS */
    U64 lba_size_bytes;     /* 2^LBADS of the active format, 0 if implausible */
    bool metadata_in_extended_lba; /* FLBAS bit 4 */
};

int parse_identify_namespace(const U8 *buf, size_t len,
                             struct identify_namespace *out);
void print_identify_namespace(FILE *out, U32 nsid,
                              const struct identify_namespace *ns,
                              bool verbose);

/* =====================================================================
 * Identify CNS list variants (4096-byte responses)
 * ===================================================================== */

#define NSID_LIST_MAX 1024U

/* Active Namespace ID List (CNS 02h) and Allocated Namespace ID
 * List (CNS 10h) share a format: 1024 little-endian NSIDs,
 * terminated by a 0 entry. Returns the number of NSIDs stored
 * (capped at max_out), or -1 on bad arguments. */
int parse_nsid_list(const U8 *buf, size_t len, U32 *out, size_t max_out);

#define NS_DESCRIPTOR_MAX 16U

struct ns_descriptor
{
    U8  nid_type;   /* 1=EUI64, 2=NGUID, 3=UUID, 4=CSI */
    U8  nid_length;
    U8  nid[16];
};

/* Namespace Identification Descriptor list (CNS 03h): variable
 * length entries of NIDT(1) + NIDL(1) + reserved(2) + NID(NIDL).
 * Stops at a zero type or a truncated entry. */
int parse_ns_descriptors(const U8 *buf, size_t len,
                         struct ns_descriptor *out, size_t max_out);
const char *ns_descriptor_type_name(U8 nid_type);

#define UUID_LIST_MAX 128U

struct uuid_entry
{
    U8 uuid[16];
    bool present; /* entry is not all zero */
};

/* UUID List (CNS 17h): 128 entries of 32 bytes; the UUID occupies
 * the first 16 bytes of each entry in this parser's reading of the
 * layout (basic support; unverified on hardware). */
int parse_uuid_list(const U8 *buf, size_t len,
                    struct uuid_entry *out, size_t max_out);

/* =====================================================================
 * Supported Log Pages (LID 00h), 1024 bytes
 * ===================================================================== */

#define SUPPORTED_LOG_PAGES_LEN 1024U

struct supported_log_pages
{
    bool supported[256];
    bool io_command_set_specific[256]; /* entry bit 1 */
    U32 supported_count;
};

int parse_supported_log_pages(const U8 *buf, size_t len,
                              struct supported_log_pages *out);
void print_supported_log_pages(FILE *out,
                               const struct supported_log_pages *pages);

/* =====================================================================
 * Error Information log page (LID 01h): 64-byte entries
 * ===================================================================== */

#define NVME_LID_ERROR_INFO        (0x01U)
#define NVME_LID_FW_SLOT_INFO      (0x03U)
#define NVME_LID_CHANGED_NS_LIST   (0x04U)
#define NVME_LID_CMD_SUPPORTED     (0x05U)
#define NVME_LID_DEVICE_SELF_TEST  (0x06U)
#define NVME_LID_TELEMETRY_HOST    (0x07U)
#define NVME_LID_ENDURANCE_GROUP   (0x09U)
#define NVME_LID_PREDICTABLE_LAT   (0x0AU)
#define NVME_LID_ANA               (0x0CU)
#define NVME_LID_LBA_STATUS        (0x0EU)
#define NVME_LID_EG_EVENT_AGG      (0x0FU)
#define NVME_LID_MEDIA_UNIT_STATUS (0x10U)
#define NVME_LID_CAPACITY_CONFIG   (0x11U)
#define NVME_LID_FEATURE_IDS       (0x12U)
#define NVME_LID_MI_CMD_SUPPORTED  (0x13U)
#define NVME_LID_CMD_LOCKDOWN      (0x14U)
#define NVME_LID_SANITIZE_STATUS   (0x81U)

#define ERROR_INFO_ENTRY_LEN 64U
#define ERROR_INFO_MAX_ENTRIES 64U

struct error_info_entry
{
    U64 error_count;        /* 07:00, 0 = empty entry */
    U16 sqid;               /* 09:08 */
    U16 cmdid;              /* 11:10 */
    U16 status_field;       /* 13:12 raw */
    bool phase_tag;         /* status field bit 0 */
    U8  sc;                 /* status field bits 8:1 */
    U8  sct;                /* status field bits 11:9 */
    bool more;              /* status field bit 14 */
    bool dnr;               /* status field bit 15 */
    U16 parm_error_location;/* 15:14 */
    U64 lba;                /* 23:16 */
    U32 nsid;               /* 27:24 */
    U8  vendor_specific;    /* 28 */
    U64 command_specific;   /* 39:32 */
};

struct error_info_log
{
    struct error_info_entry entries[ERROR_INFO_MAX_ENTRIES];
    U32 entry_count;        /* non-empty entries stored */
    U32 slots_scanned;      /* 64-byte slots present in the buffer */
    U64 newest_error_count; /* largest error_count seen */
};

/* Parse as many complete 64-byte entries as the buffer holds.
 * Entries with error_count == 0 are empty slots and are skipped. */
int parse_error_info_log(const U8 *buf, size_t len,
                         struct error_info_log *out);
void print_error_info_log(FILE *out, const struct error_info_log *log);

/* =====================================================================
 * Firmware Slot Information (LID 03h), 512 bytes
 * ===================================================================== */

#define FW_SLOT_INFO_LEN 512U

struct fw_slot_info
{
    U8 active_slot;         /* AFI bits 2:0 */
    U8 next_slot;           /* AFI bits 6:4 */
    char revision[7][9];    /* FRS1..FRS7, 8 bytes each at 8 + 8*n */
    bool slot_populated[7];
};

int parse_fw_slot_info(const U8 *buf, size_t len, struct fw_slot_info *out);
void print_fw_slot_info(FILE *out, const struct fw_slot_info *info);

/* =====================================================================
 * Changed Namespace List (LID 04h), 4096 bytes
 * ===================================================================== */

/* Same wire format as the NSID lists: 1024 little-endian NSIDs.
 * The value FFFFFFFFh means "more than 1024 namespaces changed"
 * and is reported through the overflow flag instead of the list. */
int parse_changed_ns_list(const U8 *buf, size_t len, U32 *out,
                          size_t max_out, bool *overflow);

/* =====================================================================
 * Commands Supported and Effects (LID 05h), 4096 bytes
 * Feature Identifiers Supported (LID 12h) and NVMe-MI Commands
 * Supported (LID 13h) share the 256-entry x 4-byte shape.
 * ===================================================================== */

#define CMD_SUPPORTED_LEN 4096U
#define CMD_EFFECT_CSUPP (1U << 0U)
#define CMD_EFFECT_LBCC  (1U << 1U)
#define CMD_EFFECT_NCC   (1U << 2U)
#define CMD_EFFECT_NIC   (1U << 3U)
#define CMD_EFFECT_CCC   (1U << 4U)

struct commands_supported
{
    U32 admin_effects[256]; /* bytes 0..1023 */
    U32 io_effects[256];    /* bytes 1024..2047 */
    U32 admin_supported_count;
    U32 io_supported_count;
};

int parse_commands_supported(const U8 *buf, size_t len,
                             struct commands_supported *out);
bool commands_supported_admin(const struct commands_supported *cmds, U8 opcode);
bool commands_supported_io(const struct commands_supported *cmds, U8 opcode);
void print_commands_supported(FILE *out,
                              const struct commands_supported *cmds,
                              bool verbose);

/* Generic 256 x 4-byte supported-entry table (LID 12h / 13h):
 * bit 0 of each entry means "supported". */
struct supported_entries
{
    U32 raw[256];
    U32 supported_count;
};

int parse_supported_entries(const U8 *buf, size_t len,
                            struct supported_entries *out);
bool supported_entries_has(const struct supported_entries *entries, U8 id);

/* =====================================================================
 * Device Self-test log page (LID 06h), 564 bytes
 * ===================================================================== */

#define DEVICE_SELF_TEST_LEN 564U
#define SELF_TEST_MAX_RESULTS 20U

struct self_test_result
{
    U8  result_code;        /* entry byte 0 bits 3:0 */
    U8  test_code;          /* entry byte 0 bits 7:4 */
    U8  segment_number;     /* byte 1 */
    U8  valid_diag_info;    /* byte 2 */
    U64 power_on_hours;     /* bytes 11:4 */
    U32 nsid;               /* bytes 15:12 */
    U64 failing_lba;        /* bytes 23:16 */
    U8  status_code_type;   /* byte 24 bits 2:0 */
    U8  status_code;        /* byte 25 */
    U16 vendor_specific;    /* bytes 27:26 */
    bool populated;         /* test_code != 0 */
};

struct device_self_test_log
{
    U8 current_operation;   /* byte 0 bits 3:0: 0=none,1=short,2=extended */
    U8 completion_pct;      /* byte 1 bits 6:0 */
    struct self_test_result results[SELF_TEST_MAX_RESULTS];
    U32 result_count;       /* populated results */
};

int parse_device_self_test(const U8 *buf, size_t len,
                           struct device_self_test_log *out);
const char *self_test_result_name(U8 result_code);
void print_device_self_test(FILE *out,
                            const struct device_self_test_log *log);

/* =====================================================================
 * Telemetry Host-Initiated log page header (LID 07h), 512 bytes
 * ===================================================================== */

#define TELEMETRY_HEADER_LEN 512U

struct telemetry_header
{
    U8  lid;
    U8  ieee[3];
    U16 data_area1_last_block;
    U16 data_area2_last_block;
    U16 data_area3_last_block;
    U32 data_area4_last_block;
    U16 generation_number;
};

int parse_telemetry_header(const U8 *buf, size_t len,
                           struct telemetry_header *out);
void print_telemetry_header(FILE *out, const struct telemetry_header *hdr);

/* =====================================================================
 * Endurance Group Information (LID 09h), 512 bytes
 * ===================================================================== */

#define ENDURANCE_GROUP_INFO_LEN 512U

struct endurance_group_info
{
    U8  critical_warning_summary; /* byte 0 */
    U16 endurance_group_id;       /* bytes 4:3 */
    U8  available_spare_pct;      /* byte 5 */
    U8  available_spare_threshold;/* byte 6 */
    U8  percentage_used;          /* byte 7 */
    u128_t endurance_estimate;    /* bytes 47:32, 512000-byte units */
    u128_t data_units_read;       /* bytes 63:48 */
    u128_t data_units_written;    /* bytes 79:64 */
    u128_t media_units_written;   /* bytes 95:80 */
    u128_t host_read_commands;    /* bytes 111:96 */
    u128_t host_write_commands;   /* bytes 127:112 */
    u128_t media_errors;          /* bytes 143:128 */
    u128_t num_error_log_entries; /* bytes 159:144 */
};

int parse_endurance_group_info(const U8 *buf, size_t len,
                               struct endurance_group_info *out);
void print_endurance_group_info(FILE *out,
                                const struct endurance_group_info *info);

/* =====================================================================
 * Predictable Latency NVM Set log page (LID 0Ah) - basic header
 * ===================================================================== */

#define PREDICTABLE_LATENCY_MIN_LEN 512U

struct predictable_latency
{
    U8  status;             /* byte 0: 0=DTWIN, 1=NDWIN */
    U8  event_type;         /* byte 1 */
    U64 dtwin_reads_threshold;
    U64 dtwin_writes_threshold;
    U64 dtwin_time_threshold;
    U64 ndwin_time_threshold_min;
    U64 ndwin_time_threshold_high;
};

int parse_predictable_latency(const U8 *buf, size_t len,
                              struct predictable_latency *out);

/* =====================================================================
 * Asymmetric Namespace Access log page (LID 0Ch)
 * ===================================================================== */

#define ANA_MAX_GROUPS 16U
#define ANA_MAX_NSIDS_PER_GROUP 64U

struct ana_group
{
    U32 group_id;
    U32 nsid_count;         /* as reported by the device */
    U64 change_count;
    U8  ana_state;          /* 1=Optimized,2=Non-Optimized,3=Inaccessible,
                               4=Persistent Loss,15=Change */
    U32 nsids[ANA_MAX_NSIDS_PER_GROUP];
    U32 nsids_stored;
    bool truncated;         /* descriptor ran past the buffer */
};

struct ana_log
{
    U64 change_count;
    U16 group_count;        /* as reported by the device */
    struct ana_group groups[ANA_MAX_GROUPS];
    U32 groups_stored;
    bool truncated;
};

int parse_ana_log(const U8 *buf, size_t len, struct ana_log *out);
const char *ana_state_name(U8 state);
void print_ana_log(FILE *out, const struct ana_log *log);

/* =====================================================================
 * LBA Status Information log page (LID 0Eh) - basic
 * ===================================================================== */

#define LBA_STATUS_MAX_DESCRIPTORS 64U

struct lba_status_descriptor
{
    U64 start_lba;
    U32 num_lbas;
    U8  status;             /* 0=tracked,1=untracked */
};

struct lba_status_log
{
    U32 log_update_counter; /* LSLUD */
    U32 descriptor_count;   /* NLSD, as reported */
    U32 estimated_lbas;     /* ESTULB */
    struct lba_status_descriptor descriptors[LBA_STATUS_MAX_DESCRIPTORS];
    U32 descriptors_stored;
    bool truncated;
};

int parse_lba_status_log(const U8 *buf, size_t len,
                         struct lba_status_log *out);

/* =====================================================================
 * Endurance Group Event Aggregate (LID 0Fh)
 * ===================================================================== */

#define EG_EVENT_AGG_MAX 256U

struct eg_event_aggregate
{
    U64 entry_count;        /* as reported */
    U16 group_ids[EG_EVENT_AGG_MAX];
    U32 stored;
    bool truncated;
};

int parse_eg_event_aggregate(const U8 *buf, size_t len,
                             struct eg_event_aggregate *out);

/* =====================================================================
 * Media Unit Status (LID 10h) and Supported Capacity Configuration
 * List (LID 11h) - basic header/entry decoding. Entry layouts for
 * these two pages are decoded at the header level plus the leading
 * identifier fields; treat deeper fields as unverified until a
 * device that implements them is available.
 * ===================================================================== */

#define MEDIA_UNIT_MAX 32U

struct media_unit_entry
{
    U16 media_unit_id;
    U16 domain_id;
    u128_t capacity_bytes;
};

struct media_unit_status
{
    U16 entry_count;
    struct media_unit_entry entries[MEDIA_UNIT_MAX];
    U32 stored;
    bool truncated;
};

int parse_media_unit_status(const U8 *buf, size_t len,
                            struct media_unit_status *out);

#define CAPACITY_CONFIG_MAX 32U

struct capacity_config_entry
{
    U16 identifier;
    u128_t capacity_bytes;
};

struct capacity_config_list
{
    U16 entry_count;
    struct capacity_config_entry entries[CAPACITY_CONFIG_MAX];
    U32 stored;
    bool truncated;
};

int parse_capacity_config_list(const U8 *buf, size_t len,
                               struct capacity_config_list *out);

/* =====================================================================
 * Command and Feature Lockdown log page (LID 14h) - basic
 * ===================================================================== */

#define LOCKDOWN_MAX_ENTRIES 64U

struct lockdown_entry
{
    U8 opcode;
    U8 feature_id;
    U8 state;               /* 0=not locked, 1=locked (basic decode) */
};

struct lockdown_log
{
    U16 entry_count;
    struct lockdown_entry entries[LOCKDOWN_MAX_ENTRIES];
    U32 stored;
    bool truncated;
};

int parse_lockdown_log(const U8 *buf, size_t len,
                       struct lockdown_log *out);

/* =====================================================================
 * Sanitize Status log page (LID 81h), 512 bytes (read-only status;
 * this tool never issues a Sanitize command)
 * ===================================================================== */

#define SANITIZE_STATUS_LEN 512U

struct sanitize_status
{
    U16 progress;           /* SPROG: 0..65535, 65535 = complete */
    U16 status_raw;         /* SSTAT */
    U8  status_code;        /* SSTAT bits 2:0 */
    U16 passes_completed;   /* SSTAT bits 15:3 */
    U32 sanitize_cdw10;     /* SCDW10 of the last sanitize */
    U32 est_time_overwrite_sec;
    U32 est_time_block_erase_sec;
    U32 est_time_crypto_erase_sec;
    U32 est_time_overwrite_no_dealloc_sec;
    U32 est_time_block_erase_no_dealloc_sec;
    U32 est_time_crypto_erase_no_dealloc_sec;
};

int parse_sanitize_status(const U8 *buf, size_t len,
                          struct sanitize_status *out);
const char *sanitize_status_name(U8 status_code);
void print_sanitize_status(FILE *out, const struct sanitize_status *st);

/* =====================================================================
 * Extended health assessment
 *
 * assess_smart_health() keeps its original fixed-threshold
 * behaviour for compatibility. assess_smart_health_ex() adds:
 *  - device-reported WCTEMP/CCTEMP thresholds from Identify
 *    Controller (falling back to the fixed 70/85 C heuristics when
 *    the device reports 0 or no thresholds are supplied),
 *  - per-sensor temperature checks,
 *  - Endurance Group Critical Warning, temperature-time,
 *    unsafe-shutdown-rate and error-log-entry rules,
 *  - lifetime estimates (TBW so far, annualized write rate,
 *    linear remaining-life extrapolation). Estimates are labelled
 *    as estimates: Percentage Used is a vendor estimate and the
 *    extrapolation assumes the historical average wear rate
 *    continues, which real workloads rarely do.
 * ===================================================================== */

#define HEALTH_REASON_SENSOR_TEMP_CRITICAL (1U << 9U)  /* FAIL */
#define HEALTH_REASON_EG_CRITICAL_WARNING  (1U << 10U) /* FAIL */
#define HEALTH_REASON_SENSOR_TEMP_ELEVATED (1U << 11U) /* WARN */
#define HEALTH_REASON_TEMP_TIME            (1U << 12U) /* WARN */
#define HEALTH_REASON_UNSAFE_SHUTDOWN_RATE (1U << 13U) /* WARN */
#define HEALTH_REASON_ERROR_LOG_ENTRIES    (1U << 14U) /* WARN */

struct health_thresholds
{
    U16 wctemp_kelvin; /* 0 = use HEALTH_TEMP_WARN_CELSIUS */
    U16 cctemp_kelvin; /* 0 = use HEALTH_TEMP_FAIL_CELSIUS */
};

struct health_estimates
{
    u128_t tbw_bytes;              /* Data Units Written x 512000 */
    u128_t tbr_bytes;              /* Data Units Read x 512000 */
    U64 power_on_hours;            /* capped at 2^64-1 for arithmetic */
    bool power_on_hours_capped;
    /* Years powered on, x100 (8765 h -> 100). Valid if hours > 0. */
    U64 power_on_years_x100;
    bool annualized_valid;
    u128_t annualized_write_bytes; /* TBW / years powered on */
    /* DWPD x100; valid only when capacity_bytes > 0 was supplied. */
    U64 dwpd_x100;
    bool dwpd_valid;
    /* Linear extrapolation from Percentage Used. Valid only when
     * percentage_used > 0 and power_on_hours > 0. */
    bool remaining_life_valid;
    U64 estimated_total_life_hours;
    U64 estimated_remaining_hours;
    U64 estimated_remaining_days;
};

struct health_assessment_ex
{
    struct health_assessment base;
    struct health_estimates estimates;
    int warn_temp_celsius;  /* thresholds actually applied */
    int fail_temp_celsius;
    bool thresholds_from_device;
};

int assess_smart_health_ex(const struct smart_health *smart,
                           const struct health_thresholds *thresholds,
                           u128_t capacity_bytes,
                           struct health_assessment_ex *out);
void print_health_estimates(FILE *out,
                            const struct health_assessment_ex *assessment);

/* print_smart_health() with temperature reason lines quoting the
 * thresholds in the extended assessment. */
void print_smart_health_ex(FILE *out, const struct smart_health *smart,
                           const struct health_assessment_ex *assessment);

/* Print the reason lines for the extended rules only (the base
 * reasons are printed by print_smart_health). */
void print_health_reasons_ex(FILE *out, const struct smart_health *smart,
                             const struct health_assessment_ex *assessment);

/* =====================================================================
 * Watch-mode change detection (pure; the polling loop is in main.c)
 * ===================================================================== */

#define WATCH_CHANGE_CRITICAL_WARNING (1U << 0U)
#define WATCH_CHANGE_VERDICT          (1U << 1U)
#define WATCH_CHANGE_MEDIA_ERRORS     (1U << 2U)
#define WATCH_CHANGE_SPARE            (1U << 3U)
#define WATCH_CHANGE_PCT_USED         (1U << 4U)
#define WATCH_CHANGE_TEMPERATURE      (1U << 5U)
#define WATCH_CHANGE_UNSAFE_SHUTDOWNS (1U << 6U)

/* Bitmask of meaningful changes between two SMART samples.
 * Temperature counts as changed when it moves by at least
 * temp_delta_c degrees (pass 5 for a sane default) or crosses
 * into/out of the not-reported state. */
U32 smart_watch_diff(const struct smart_health *prev,
                     const struct health_assessment *prev_assessment,
                     const struct smart_health *curr,
                     const struct health_assessment *curr_assessment,
                     int temp_delta_c);

/* =====================================================================
 * PEL event payload decoding (selected types)
 * ===================================================================== */

/* Thermal Excursion (0x0Ch) payload: byte 0 = 1 for over-temperature,
 * 0 for under-temperature; bytes 2:1 = temperature in Kelvin.
 * Returns 0 on success, -1 when the payload is too short. */
int pel_decode_thermal_excursion(const U8 *payload, size_t len,
                                 bool *over_temperature, U16 *temp_kelvin);

/* SMART/Health Log Snapshot (0x00h) payloads embed a SMART log
 * page when at least SMART_LOG_LEN bytes are present. */
int pel_decode_smart_snapshot(const U8 *payload, size_t len,
                              struct smart_health *out);

/* =====================================================================
 * JSON output (stable schema, documented in README)
 *
 * 128-bit counters are emitted as JSON strings so no precision is
 * lost in consumers limited to 53-bit integers; small values are
 * plain numbers. Functions write one JSON object (no trailing
 * comma) to the stream.
 * ===================================================================== */

void json_write_escaped(FILE *out, const char *s);
void print_smart_json(FILE *out, const struct smart_health *smart,
                      const struct health_assessment_ex *assessment);
void print_identify_controller_json(FILE *out,
                                    const struct identify_controller *ctrl);
void print_identify_namespace_json(FILE *out, U32 nsid,
                                   const struct identify_namespace *ns);

/* =====================================================================
 * History records (trend tracking)
 *
 * Pure formatting: the caller supplies the timestamp string (main.c
 * uses UTC ISO-8601). CSV header:
 *   timestamp,device,nsid,verdict,critical_warning,temp_c,spare_pct,
 *   spare_threshold,pct_used,tbw_bytes,power_on_hours,media_errors,
 *   unsafe_shutdowns,error_log_entries
 * ===================================================================== */

enum history_format
{
    HISTORY_FORMAT_CSV = 0,
    HISTORY_FORMAT_JSONL = 1
};

extern const char history_csv_header[];

int format_history_record(char *buf, size_t buf_len,
                          enum history_format format,
                          const char *timestamp, const char *device,
                          U32 nsid, const struct smart_health *smart,
                          const struct health_assessment *assessment);

#endif /* NVME_PARSE_H */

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

/* 128-bit fields use unsigned __int128 (GCC/Clang, 64-bit targets). */
#if !defined(__SIZEOF_INT128__)
#error "nvme_parse requires a 64-bit GCC/Clang target with unsigned __int128 support"
#endif

/* ---- little-endian helpers (shared with main.c) --------------------- */

U16 le16_from_bytes(const U8 *p);
U32 le32_from_bytes(const U8 *p);
U64 le64_from_bytes(const U8 *p);
unsigned __int128 le128_from_bytes(const U8 *p);

/* Format an unsigned __int128 as a decimal string. buf_len >= 40
 * holds every possible value (39 digits + NUL). */
void format_u128(unsigned __int128 value, char *buf, size_t buf_len);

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
    unsigned __int128 data_units_read;        /* bytes 47:32 */
    unsigned __int128 data_units_written;     /* bytes 63:48 */
    unsigned __int128 host_read_commands;     /* bytes 79:64 */
    unsigned __int128 host_write_commands;    /* bytes 95:80 */
    unsigned __int128 controller_busy_minutes;/* bytes 111:96 */
    unsigned __int128 power_cycles;           /* bytes 127:112 */
    unsigned __int128 power_on_hours;         /* bytes 143:128 */
    unsigned __int128 unsafe_shutdowns;       /* bytes 159:144 */
    unsigned __int128 media_errors;           /* bytes 175:160 */
    unsigned __int128 num_error_log_entries;  /* bytes 191:176 */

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
unsigned __int128 smart_data_units_to_bytes(unsigned __int128 units);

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
 * decode, every assessment reason that fired, and the verdict. */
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
    unsigned __int128 power_on_hours;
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
    unsigned __int128 physical_media_units_written; /* bytes 15:0, in bytes */
    unsigned __int128 physical_media_units_read;    /* bytes 31:16, in bytes */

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
    unsigned __int128 plp_start_count;  /* bytes 175:160 */
    unsigned __int128 endurance_estimate_bytes; /* bytes 191:176 */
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

#endif /* NVME_PARSE_H */

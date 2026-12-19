/*
 * NVMeChecker - Linux NVMe health checker.
 *
 * Reads Identify data and log pages through the NVMe Admin
 * Command Passthru ioctl, parses them with the pure parsers in
 * nvme_parse.c, and reports a PASS/WARN/FAIL health verdict whose
 * severity is reflected in the process exit code.
 *
 * The tool is read-only by default: it issues only Identify and
 * Get Log Page commands. The single state-changing operation it
 * can perform is starting/aborting a Device Self-test, and only
 * behind a double confirmation (see --self-test in the usage
 * text and README "Safety"). Sanitize, Format NVM and firmware
 * operations are deliberately not implemented.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <stdbool.h>
#include <stdint.h>
#include <inttypes.h>
#include <string.h>
#include <errno.h>
#include <ctype.h>
#include <dirent.h>
#include <signal.h>
#include <time.h>
#include <linux/nvme_ioctl.h>

#include "nvme_parse.h"

#define NVME_CHECKER_VERSION "2.0.0"
#define DW_IN_BYTES (4U)
#define LC_IN_BYTES (4096U)
#define NSID_BROADCAST (0xFFFFFFFFU)
#define DEFAULT_NSID (1U)

#define IDENTIFY_OPCODE (0x06U)
#define CNS_IDENTIFY_NS (0x00U)
#define CNS_IDENTIFY_CTRL (0x01U)
#define CNS_ACTIVE_NS_LIST (0x02U)
#define CNS_NS_DESCRIPTOR (0x03U)
#define CNS_ALLOCATED_NS_LIST (0x10U)
#define CNS_UUID_LIST (0x17U)

#define GET_LOG_PAGE_OPCODE (0x02U)
#define DEVICE_SELF_TEST_OPCODE (0x14U)

/* ------------------------------------------------------------------ */
/* Options and logging                                                 */
/* ------------------------------------------------------------------ */

struct options
{
    const char *device;
    const char *bdf;
    bool json;
    bool quiet;
    bool verbose;
    bool all_devices;
    bool all_namespaces;
    bool strict_exit_codes;
    bool extra_logs; /* fetch the extended log set when supported */
    U32 nsid;
    bool nsid_set;
    const char *history_path;
    enum history_format history_format;
    long watch_seconds; /* 0 = watch disabled */
    long watch_count;   /* 0 = until interrupted */
    int self_test_code; /* -1 = none, else STC: 1 short, 2 extended, 15 abort */
    bool destructive_ack;
};

static struct options g_opt;

static void info_log(const char *fmt, ...)
{
    va_list ap;

    if (g_opt.json || g_opt.quiet)
    {
        return;
    }
    fputs("[INFO] ", stdout);
    va_start(ap, fmt);
    vfprintf(stdout, fmt, ap);
    va_end(ap);
    fputc('\n', stdout);
}

static void warn_log(const char *fmt, ...)
{
    va_list ap;

    fputs("[WARN] ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

static void error_log(const char *fmt, ...)
{
    va_list ap;

    fputs("[ERROR] ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

#define INFO(...) info_log(__VA_ARGS__)
#define WARN(...) warn_log(__VA_ARGS__)
#define ERROR(...) error_log(__VA_ARGS__)

/* Exit-code mapping. Legacy (default, unchanged since 1.x):
 * PASS 0, execution error 1, WARN 2, FAIL 3. Strict mode
 * (--strict-exit-codes) uses severity order: OK 0, WARN 1,
 * CRITICAL 2, error 3. */
static int exit_code_for(bool exec_error, bool have_verdict,
                         enum health_verdict verdict)
{
    if (g_opt.strict_exit_codes)
    {
        if (exec_error || !have_verdict)
        {
            return 3;
        }
        switch (verdict)
        {
        case HEALTH_PASS: return 0;
        case HEALTH_WARN: return 1;
        case HEALTH_FAIL: return 2;
        default:          return 3;
        }
    }
    if (exec_error || !have_verdict)
    {
        return NVME_CHECKER_EXIT_EXEC_ERROR;
    }
    return health_verdict_exit_code(verdict);
}

/* ------------------------------------------------------------------ */
/* Command plumbing                                                    */
/* ------------------------------------------------------------------ */

/* Returns 0 on success, the NVMe status (non-zero) when the device
 * completed the command with an error, or -1 when the ioctl itself
 * failed or the arguments are invalid. */
static int send_admin_cmd(int fd, struct nvme_passthru_cmd *cmd, U8 opcode,
                          U32 nsid, void *payload, U32 data_len,
                          U32 dw10, U32 dw11, U32 dw12, U32 dw13,
                          U32 timeout_ms)
{
    int status;

    if (fd < 0 || cmd == NULL || (data_len > 0U && payload == NULL))
    {
        ERROR("send_admin_cmd: invalid parameters (fd=%d, cmd=%p, payload=%p, data_len=%u)",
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
    cmd->timeout_ms = (timeout_ms == 0U) ? 5000U : timeout_ms;

    status = ioctl(fd, NVME_IOCTL_ADMIN_CMD, cmd);
    if (status < 0)
    {
        int saved_errno = errno;

        if (saved_errno == EACCES || saved_errno == EPERM)
        {
            ERROR("ioctl(NVME_IOCTL_ADMIN_CMD) denied (opcode=0x%02x): %s. "
                  "NVMe passthru needs root/sudo or suitable device permissions",
                  cmd->opcode, strerror(saved_errno));
        }
        else if (saved_errno == ENODEV || saved_errno == ENOENT ||
                 saved_errno == ENXIO)
        {
            ERROR("ioctl(NVME_IOCTL_ADMIN_CMD) failed (opcode=0x%02x): %s. "
                  "The device may have disappeared during the run",
                  cmd->opcode, strerror(saved_errno));
        }
        else
        {
            ERROR("ioctl(NVME_IOCTL_ADMIN_CMD) failed: opcode=0x%02x, dw10=0x%08x, nsid=0x%08x: %s",
                  cmd->opcode, cmd->cdw10, cmd->nsid, strerror(saved_errno));
        }
        return -1;
    }
    if (status != 0)
    {
        char desc[160];

        if (nvme_status_describe(status, desc, sizeof(desc)) > 0)
        {
            WARN("CMD failed! opcode 0x%02x, dw10 0x%08x, status: %s",
                 cmd->opcode, cmd->cdw10, desc);
        }
        else
        {
            WARN("CMD failed! opcode 0x%02x, dw10 0x%08x, SCT 0x%01x, SC 0x%02x",
                 cmd->opcode, cmd->cdw10,
                 (unsigned int)nvme_status_sct(status),
                 (unsigned int)nvme_status_sc(status));
        }
    }
    else if (g_opt.verbose)
    {
        INFO("CMD succeeded! opcode 0x%02x, dw10 0x%08x", cmd->opcode, cmd->cdw10);
    }
    return status;
}

static int get_log_page(int fd, struct nvme_passthru_cmd *cmd, U8 lid, U32 nsid,
                        void *buf, U32 len, U64 offset)
{
    U32 numd;
    U32 dw10;
    U32 dw11;

    if (len == 0U || (len % DW_IN_BYTES) != 0U)
    {
        ERROR("get_log_page: length %u is not a positive multiple of 4", len);
        return -1;
    }
    numd = len / DW_IN_BYTES - 1U;
    dw10 = ((numd & 0xFFFFU) << 16U) | (U32)lid;
    dw11 = (numd >> 16U) & 0xFFFFU;
    return send_admin_cmd(fd, cmd, GET_LOG_PAGE_OPCODE, nsid, buf, len,
                          dw10, dw11, (U32)(offset & 0xFFFFFFFFU),
                          (U32)(offset >> 32U), 0U);
}

static int identify(int fd, struct nvme_passthru_cmd *cmd, U32 nsid, U8 cns,
                    void *buf, U32 len)
{
    return send_admin_cmd(fd, cmd, IDENTIFY_OPCODE, nsid, buf, len,
                          (U32)cns, 0U, 0U, 0U, 0U);
}

/* Optional-log-page fetch policy for the extended log set: when the
 * device advertised support, an SC=02h answer is contradictory and
 * counts as an execution error; when support is unknown (no
 * Supported Log Pages page), SC=02h means "not implemented" and is
 * skipped. Returns true when the fetch may be skipped quietly. */
static bool optional_fetch_skippable(int status, bool support_advertised)
{
    if (status <= 0 || support_advertised)
    {
        return false;
    }
    return nvme_status_sct(status) == NVME_SCT_GENERIC &&
           nvme_status_sc(status) == NVME_SC_INVALID_FIELD;
}

/* ------------------------------------------------------------------ */
/* Persistent Event Log fetch (header + chunked body)                  */
/* ------------------------------------------------------------------ */

#define PEL_MAX_LOG_BYTES (16U * 1024U * 1024U)
#define PEL_FETCH_CHUNK 4096U

/* Returns 0 when the header was fetched, 1 when the device does
 * not support the PEL (skipped, not an error), -1 on failure. */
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
        ERROR("failed to allocate PEL header buffer: %s", strerror(errno));
        return -1;
    }
    {
        int pel_status = get_log_page(fd, cmd, NVME_LID_PERSISTENT_EVENT_LOG,
                                      0U, log_buf, PEL_HEADER_LEN, 0U);

        if (pel_status != 0)
        {
            if (classify_log_page_fetch(NVME_LID_PERSISTENT_EVENT_LOG,
                                        pel_status) ==
                LOG_PAGE_FETCH_SKIPPED_UNSUPPORTED)
            {
                INFO("Persistent Event Log (LID 0x%02x) not supported by device (SC=0x02), skipped",
                     NVME_LID_PERSISTENT_EVENT_LOG);
                free(log_buf);
                return 1;
            }
            ERROR("Get Persistent Event Log header (LID 0x%02x) failed",
                  NVME_LID_PERSISTENT_EVENT_LOG);
            free(log_buf);
            return -1;
        }
    }
    if (parse_pel_header(log_buf, PEL_HEADER_LEN, &header) != 0)
    {
        ERROR("failed to parse Persistent Event Log header");
        free(log_buf);
        return -1;
    }

    if (header.total_log_length > PEL_HEADER_LEN &&
        header.total_log_length <= PEL_MAX_LOG_BYTES)
    {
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
                U32 chunk = (remaining > PEL_FETCH_CHUNK) ? PEL_FETCH_CHUNK
                                                          : (U32)remaining;

                chunk = (chunk + DW_IN_BYTES - 1U) & ~(DW_IN_BYTES - 1U);
                if (get_log_page(fd, cmd, NVME_LID_PERSISTENT_EVENT_LOG, 0U,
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
        ERROR("failed to parse Persistent Event Log events");
        free(log_buf);
        return -1;
    }
    if (!g_opt.json && !g_opt.quiet)
    {
        U32 i;

        print_pel_summary(stdout, &header, &summary, fetched);
        /* Decode selected event payloads. */
        for (i = 0U; i < summary.listed_count; i++)
        {
            const struct pel_event_info *ev = &summary.listed[i];
            const U8 *payload = log_buf + ev->payload_offset;

            if (ev->event_type == 0x0CU)
            {
                bool over = false;
                U16 kelvin = 0U;

                if (pel_decode_thermal_excursion(payload, ev->event_length,
                                                 &over, &kelvin) == 0)
                {
                    INFO("Event %u thermal excursion: %s-temperature, %d C (%u K)",
                         i, over ? "over" : "under", (int)kelvin - 273,
                         (unsigned int)kelvin);
                }
            }
            else if (ev->event_type == 0x00U &&
                     ev->event_length >= SMART_LOG_LEN)
            {
                struct smart_health snap;

                if (pel_decode_smart_snapshot(payload, ev->event_length,
                                              &snap) == 0)
                {
                    INFO("Event %u SMART snapshot: spare %u%%, used %u%%, temp %d C",
                         i, (unsigned int)snap.available_spare_pct,
                         (unsigned int)snap.percentage_used,
                         snap.composite_temp_celsius);
                }
            }
        }
    }
    free(log_buf);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Per-device check                                                    */
/* ------------------------------------------------------------------ */

struct device_result
{
    bool exec_error;
    bool have_verdict;
    enum health_verdict verdict;
    bool ctrl_valid;
    struct identify_controller ctrl;
    bool ns_valid;
    U32 nsid;
    struct identify_namespace ns;
    bool smart_valid;
    struct smart_health smart;
    struct health_assessment_ex assessment;
};

static void aggregate_verdict(struct device_result *result,
                              enum health_verdict verdict)
{
    if (!result->have_verdict || verdict > result->verdict)
    {
        result->verdict = verdict;
    }
    result->have_verdict = true;
}

static void timestamp_utc(char *buf, size_t buf_len)
{
    time_t now = time(NULL);
    struct tm tm_utc;

    if (gmtime_r(&now, &tm_utc) == NULL ||
        strftime(buf, buf_len, "%Y-%m-%dT%H:%M:%SZ", &tm_utc) == 0U)
    {
        snprintf(buf, buf_len, "unknown-time");
    }
}

static void append_history(const char *device, U32 nsid,
                           const struct smart_health *smart,
                           const struct health_assessment *assessment)
{
    char record[1024];
    char stamp[32];
    FILE *fp;
    long size;

    if (g_opt.history_path == NULL)
    {
        return;
    }
    timestamp_utc(stamp, sizeof(stamp));
    if (format_history_record(record, sizeof(record), g_opt.history_format,
                              stamp, device, nsid, smart, assessment) < 0)
    {
        WARN("history record formatting failed; record not appended");
        return;
    }
    fp = fopen(g_opt.history_path, "a");
    if (fp == NULL)
    {
        WARN("cannot open history file '%s': %s", g_opt.history_path,
             strerror(errno));
        return;
    }
    size = ftell(fp);
    if (size == 0L && g_opt.history_format == HISTORY_FORMAT_CSV)
    {
        fprintf(fp, "%s\n", history_csv_header);
    }
    fprintf(fp, "%s\n", record);
    fclose(fp);
}

/* Fetch one optional extended log page and hand the buffer to a
 * print callback. Returns 0 on success/skip, -1 on execution
 * error. support_advertised follows optional_fetch_skippable(). */
typedef void (*log_print_fn)(const U8 *buf, size_t len, void *ctx);

static int fetch_optional_log(int fd, struct nvme_passthru_cmd *cmd, U8 lid,
                              U32 nsid, U32 len, const char *name,
                              bool support_advertised, log_print_fn print_fn,
                              void *ctx)
{
    U8 *buf;
    int status;

    buf = malloc(len);
    if (buf == NULL)
    {
        ERROR("failed to allocate %u-byte buffer for %s: %s", len, name,
              strerror(errno));
        return -1;
    }
    status = get_log_page(fd, cmd, lid, nsid, buf, len, 0U);
    if (status != 0)
    {
        if (optional_fetch_skippable(status, support_advertised))
        {
            INFO("%s (LID 0x%02x) not supported by device (SC=0x02), skipped",
                 name, lid);
            free(buf);
            return 0;
        }
        ERROR("Get %s log page (LID 0x%02x) failed", name, lid);
        free(buf);
        return -1;
    }
    if (!g_opt.json && !g_opt.quiet && print_fn != NULL)
    {
        print_fn(buf, len, ctx);
    }
    free(buf);
    return 0;
}

static void print_error_info_cb(const U8 *buf, size_t len, void *ctx)
{
    struct error_info_log log;

    (void)ctx;
    if (parse_error_info_log(buf, len, &log) == 0)
    {
        print_error_info_log(stdout, &log);
    }
    else
    {
        WARN("failed to parse Error Information log page");
    }
}

static void print_fw_slot_cb(const U8 *buf, size_t len, void *ctx)
{
    struct fw_slot_info info;

    (void)ctx;
    if (parse_fw_slot_info(buf, len, &info) == 0)
    {
        print_fw_slot_info(stdout, &info);
    }
    else
    {
        WARN("failed to parse Firmware Slot Information log page");
    }
}

static void print_changed_ns_cb(const U8 *buf, size_t len, void *ctx)
{
    U32 ids[64];
    bool overflow = false;
    int n;
    int i;

    (void)ctx;
    n = parse_changed_ns_list(buf, len, ids, 64U, &overflow);
    if (n < 0)
    {
        WARN("failed to parse Changed Namespace List");
        return;
    }
    INFO("--- Changed Namespace List (LID 04h): %d namespaces%s ---", n,
         overflow ? " (list overflowed: more than 1024 changed)" : "");
    for (i = 0; i < n; i++)
    {
        INFO("Changed NSID: %u", ids[i]);
    }
}

static void print_cmd_supported_cb(const U8 *buf, size_t len, void *ctx)
{
    struct commands_supported cmds;

    (void)ctx;
    if (parse_commands_supported(buf, len, &cmds) == 0)
    {
        print_commands_supported(stdout, &cmds, g_opt.verbose);
    }
    else
    {
        WARN("failed to parse Commands Supported and Effects log page");
    }
}

static void print_self_test_cb(const U8 *buf, size_t len, void *ctx)
{
    struct device_self_test_log log;

    (void)ctx;
    if (parse_device_self_test(buf, len, &log) == 0)
    {
        print_device_self_test(stdout, &log);
    }
    else
    {
        WARN("failed to parse Device Self-test log page");
    }
}

static void print_telemetry_cb(const U8 *buf, size_t len, void *ctx)
{
    struct telemetry_header hdr;

    (void)ctx;
    if (parse_telemetry_header(buf, len, &hdr) == 0)
    {
        print_telemetry_header(stdout, &hdr);
    }
    else
    {
        WARN("failed to parse Telemetry Host-Initiated header");
    }
}

static void print_eg_info_cb(const U8 *buf, size_t len, void *ctx)
{
    struct endurance_group_info info;

    (void)ctx;
    if (parse_endurance_group_info(buf, len, &info) == 0)
    {
        print_endurance_group_info(stdout, &info);
    }
    else
    {
        WARN("failed to parse Endurance Group Information log page");
    }
}

static void print_ana_cb(const U8 *buf, size_t len, void *ctx)
{
    struct ana_log log;

    (void)ctx;
    if (parse_ana_log(buf, len, &log) == 0)
    {
        print_ana_log(stdout, &log);
    }
    else
    {
        WARN("failed to parse ANA log page");
    }
}

static void print_sanitize_cb(const U8 *buf, size_t len, void *ctx)
{
    struct sanitize_status st;

    (void)ctx;
    if (parse_sanitize_status(buf, len, &st) == 0)
    {
        print_sanitize_status(stdout, &st);
    }
    else
    {
        WARN("failed to parse Sanitize Status log page");
    }
}

static void print_feature_ids_cb(const U8 *buf, size_t len, void *ctx)
{
    struct supported_entries entries;
    unsigned int i;

    (void)ctx;
    if (parse_supported_entries(buf, len, &entries) == 0)
    {
        INFO("--- Feature Identifiers Supported (LID 12h): %u supported ---",
             entries.supported_count);
        if (g_opt.verbose)
        {
            for (i = 0U; i < 256U; i++)
            {
                if (supported_entries_has(&entries, (U8)i))
                {
                    INFO("Feature ID 0x%02x supported", i);
                }
            }
        }
    }
    else
    {
        WARN("failed to parse Feature Identifiers Supported log page");
    }
}

/* Check SMART for one namespace and fold the verdict into result. */
static void check_smart_for_nsid(int fd, struct nvme_passthru_cmd *cmd,
                                 const char *device, U32 nsid,
                                 struct device_result *result)
{
    U8 buf[SMART_LOG_LEN];
    struct smart_health smart;
    struct health_thresholds thresholds;
    u128_t capacity = 0;

    if (get_log_page(fd, cmd, NVME_LID_SMART_HEALTH, nsid, buf,
                     SMART_LOG_LEN, 0U) != 0)
    {
        ERROR("Get SMART/Health log page (LID 0x%02x, NSID %u) failed",
              NVME_LID_SMART_HEALTH, nsid);
        result->exec_error = true;
        return;
    }
    if (parse_smart_health(buf, SMART_LOG_LEN, &smart) != 0)
    {
        ERROR("failed to parse SMART/Health log page data (NSID %u)", nsid);
        result->exec_error = true;
        return;
    }
    thresholds.wctemp_kelvin = result->ctrl_valid
                                   ? result->ctrl.wctemp_kelvin : 0U;
    thresholds.cctemp_kelvin = result->ctrl_valid
                                   ? result->ctrl.cctemp_kelvin : 0U;
    if (result->ctrl_valid)
    {
        capacity = result->ctrl.tnvmcap;
    }
    if (assess_smart_health_ex(&smart, &thresholds, capacity,
                               &result->assessment) != 0)
    {
        ERROR("failed to assess SMART/Health data (NSID %u)", nsid);
        result->exec_error = true;
        return;
    }
    result->smart = smart;
    result->smart_valid = true;
    aggregate_verdict(result, result->assessment.base.verdict);
    append_history(device, nsid, &smart, &result->assessment.base);

    if (!g_opt.json && !g_opt.quiet)
    {
        print_smart_health_ex(stdout, &smart, &result->assessment);
        print_health_reasons_ex(stdout, &smart, &result->assessment);
        print_health_estimates(stdout, &result->assessment);
    }
}

/* Open one device and run the full check set. */
static void check_device(const char *device, struct device_result *result)
{
    int fd;
    struct nvme_passthru_cmd cmd;
    U8 *payload;
    struct supported_log_pages supported;
    bool supported_known = false;
    U32 target_nsid;
    U32 nsids[64];
    int nsid_count = 0;
    int i;

    memset(result, 0, sizeof(*result));
    result->verdict = HEALTH_PASS;

    fd = open(device, O_RDWR);
    if (fd < 0)
    {
        if (errno == EACCES || errno == EPERM)
        {
            ERROR("failed to open device '%s': %s. NVMe passthru needs root/sudo",
                  device, strerror(errno));
        }
        else
        {
            ERROR("failed to open device '%s': %s", device, strerror(errno));
        }
        result->exec_error = true;
        return;
    }
    INFO("Device opened successfully: %s%s%s%s", device,
         (g_opt.bdf != NULL) ? " (BDF " : "",
         (g_opt.bdf != NULL) ? g_opt.bdf : "",
         (g_opt.bdf != NULL) ? ")" : "");
    if (g_opt.bdf != NULL && !g_opt.json && !g_opt.quiet)
    {
        INFO("BDF is informational only; the device path selects the device");
    }

    payload = malloc(LC_IN_BYTES);
    if (payload == NULL)
    {
        ERROR("failed to allocate %u-byte payload buffer: %s", LC_IN_BYTES,
              strerror(errno));
        close(fd);
        result->exec_error = true;
        return;
    }

    /* Identify Controller (fatal without it: NN and the temperature
     * thresholds come from here). */
    if (identify(fd, &cmd, 0U, CNS_IDENTIFY_CTRL, payload, LC_IN_BYTES) != 0 ||
        parse_identify_controller(payload, LC_IN_BYTES, &result->ctrl) != 0)
    {
        ERROR("Identify Controller (CNS 0x%02x) failed; cannot continue",
              CNS_IDENTIFY_CTRL);
        free(payload);
        close(fd);
        result->exec_error = true;
        return;
    }
    result->ctrl_valid = true;
    if (!g_opt.json && !g_opt.quiet)
    {
        print_identify_controller(stdout, &result->ctrl, g_opt.verbose);
    }

    /* Namespace selection: explicit --namespace, all active
     * namespaces, or the default NSID 1. */
    target_nsid = g_opt.nsid_set ? g_opt.nsid : DEFAULT_NSID;
    if (result->ctrl.nn == 0U)
    {
        WARN("Controller reports NN=0; SMART will use broadcast NSID 0x%08x",
             NSID_BROADCAST);
        nsids[0] = NSID_BROADCAST;
        nsid_count = 1;
    }
    else if (g_opt.all_namespaces)
    {
        if (identify(fd, &cmd, 0U, CNS_ACTIVE_NS_LIST, payload,
                     LC_IN_BYTES) == 0)
        {
            nsid_count = parse_nsid_list(payload, LC_IN_BYTES, nsids, 64U);
        }
        if (nsid_count <= 0)
        {
            WARN("Active Namespace List unavailable; falling back to NSID %u",
                 target_nsid);
            nsids[0] = target_nsid;
            nsid_count = 1;
        }
    }
    else
    {
        nsids[0] = target_nsid;
        nsid_count = 1;
    }
    result->nsid = nsids[0];

    /* Identify Namespace for the primary target. */
    if (result->ctrl.nn > 0U && nsids[0] != NSID_BROADCAST)
    {
        if (identify(fd, &cmd, nsids[0], CNS_IDENTIFY_NS, payload,
                     LC_IN_BYTES) == 0 &&
            parse_identify_namespace(payload, LC_IN_BYTES, &result->ns) == 0)
        {
            result->ns_valid = true;
            if (!g_opt.json && !g_opt.quiet)
            {
                print_identify_namespace(stdout, nsids[0], &result->ns,
                                         g_opt.verbose);
            }
        }
        else
        {
            ERROR("Identify Namespace (NSID %u) failed", nsids[0]);
            result->exec_error = true;
        }
    }

    /* Verbose CNS extras: namespace descriptors and UUID list. */
    if (g_opt.verbose && result->ctrl.nn > 0U && nsids[0] != NSID_BROADCAST)
    {
        if (identify(fd, &cmd, nsids[0], CNS_NS_DESCRIPTOR, payload,
                     LC_IN_BYTES) == 0)
        {
            struct ns_descriptor descs[NS_DESCRIPTOR_MAX];
            int n = parse_ns_descriptors(payload, LC_IN_BYTES, descs,
                                         NS_DESCRIPTOR_MAX);
            int d;

            INFO("Namespace descriptors for NSID %u: %d", nsids[0], n);
            for (d = 0; d < n; d++)
            {
                unsigned int b;

                INFO("Descriptor %d: %s (%u bytes)", d,
                     ns_descriptor_type_name(descs[d].nid_type),
                     (unsigned int)descs[d].nid_length);
                if (!g_opt.json && !g_opt.quiet)
                {
                    fputs("[INFO]   NID: ", stdout);
                    for (b = 0U; b < descs[d].nid_length && b < 16U; b++)
                    {
                        fprintf(stdout, "%02x", (unsigned int)descs[d].nid[b]);
                    }
                    fputc('\n', stdout);
                }
            }
        }
        if (identify(fd, &cmd, 0U, CNS_UUID_LIST, payload, LC_IN_BYTES) == 0)
        {
            struct uuid_entry uuids[UUID_LIST_MAX];
            int n = parse_uuid_list(payload, LC_IN_BYTES, uuids,
                                    UUID_LIST_MAX);
            int present = 0;
            int u;

            for (u = 0; u < n; u++)
            {
                if (uuids[u].present)
                {
                    present++;
                }
            }
            INFO("UUID List: %d entries, %d populated", n, present);
        }
    }

    /* Supported Log Pages (optional page; SC=02h skip semantics). */
    {
        int sup_status = get_log_page(fd, &cmd, NVME_LID_SUPPORTED_LOG_PAGES,
                                      0U, payload, SUPPORTED_LOG_PAGES_LEN,
                                      0U);

        if (sup_status == 0 &&
            parse_supported_log_pages(payload, SUPPORTED_LOG_PAGES_LEN,
                                      &supported) == 0)
        {
            supported_known = true;
            if (g_opt.verbose && !g_opt.json && !g_opt.quiet)
            {
                print_supported_log_pages(stdout, &supported);
            }
        }
        else if (classify_log_page_fetch(NVME_LID_SUPPORTED_LOG_PAGES,
                                         sup_status) ==
                 LOG_PAGE_FETCH_SKIPPED_UNSUPPORTED)
        {
            INFO("Supported Log Pages (LID 0x%02x) not supported by device (SC=0x02), skipped; support checks will be skipped",
                 NVME_LID_SUPPORTED_LOG_PAGES);
        }
        else if (sup_status == 0)
        {
            ERROR("failed to parse Supported Log Pages data");
            result->exec_error = true;
        }
        else
        {
            ERROR("Get Supported Log Pages (LID 0x%02x) failed; support checks will be skipped",
                  NVME_LID_SUPPORTED_LOG_PAGES);
            result->exec_error = true;
        }
    }

    /* SMART per selected namespace (required for the verdict). */
    if (supported_known && !supported.supported[NVME_LID_SMART_HEALTH])
    {
        INFO("SMART/Health log page (LID 0x%02x) is not reported as supported; no health verdict is possible",
             NVME_LID_SMART_HEALTH);
        result->exec_error = true;
    }
    else
    {
        for (i = 0; i < nsid_count; i++)
        {
            if (nsid_count > 1)
            {
                INFO("--- SMART for NSID %u (%d of %d) ---", nsids[i],
                     i + 1, nsid_count);
            }
            check_smart_for_nsid(fd, &cmd, device, nsids[i], result);
        }
    }

    /* Persistent Event Log (optional). */
    if (supported_known &&
        !supported.supported[NVME_LID_PERSISTENT_EVENT_LOG])
    {
        INFO("Persistent Event Log (LID 0x%02x) is not reported as supported; skipping",
             NVME_LID_PERSISTENT_EVENT_LOG);
    }
    else if (check_persistent_event_log(fd, &cmd) < 0)
    {
        result->exec_error = true;
    }

    /* OCP SMART Extended (optional; only when advertised, matching
     * the 1.x behaviour of gating on the Supported Log Pages bit). */
    if (supported_known && supported.supported[NVME_LID_OCP_SMART_EXT])
    {
        int ocp_status = get_log_page(fd, &cmd, NVME_LID_OCP_SMART_EXT, 0U,
                                      payload, OCP_SMART_EXT_LEN, 0U);

        if (ocp_status == 0)
        {
            struct ocp_smart_ext ext;

            if (parse_ocp_smart_ext(payload, OCP_SMART_EXT_LEN, &ext) == 0)
            {
                if (!g_opt.json && !g_opt.quiet)
                {
                    print_ocp_smart_ext(stdout, &ext);
                }
            }
            else
            {
                ERROR("failed to parse OCP SMART Extended log page data");
                result->exec_error = true;
            }
        }
        else if (classify_log_page_fetch(NVME_LID_OCP_SMART_EXT, ocp_status) ==
                 LOG_PAGE_FETCH_SKIPPED_UNSUPPORTED)
        {
            INFO("OCP SMART Extended log page (LID 0x%02x) not supported by device (SC=0x02), skipped",
                 NVME_LID_OCP_SMART_EXT);
        }
        else
        {
            ERROR("Get OCP SMART Extended log page (LID 0x%02x) failed",
                  NVME_LID_OCP_SMART_EXT);
            result->exec_error = true;
        }
    }

    /* Extended log set (read-only). Each page is fetched when the
     * device advertises it, or attempted-and-skipped on SC=02h
     * when support is unknown. */
    if (g_opt.extra_logs)
    {
        static const struct
        {
            U8 lid;
            U32 len;
            const char *name;
            log_print_fn print_fn;
        } extra[] = {
            { NVME_LID_ERROR_INFO, 512U, "Error Information", print_error_info_cb },
            { NVME_LID_FW_SLOT_INFO, FW_SLOT_INFO_LEN, "Firmware Slot Information", print_fw_slot_cb },
            { NVME_LID_CHANGED_NS_LIST, LC_IN_BYTES, "Changed Namespace List", print_changed_ns_cb },
            { NVME_LID_CMD_SUPPORTED, CMD_SUPPORTED_LEN, "Commands Supported and Effects", print_cmd_supported_cb },
            { NVME_LID_DEVICE_SELF_TEST, DEVICE_SELF_TEST_LEN, "Device Self-test", print_self_test_cb },
            { NVME_LID_TELEMETRY_HOST, TELEMETRY_HEADER_LEN, "Telemetry Host-Initiated", print_telemetry_cb },
            { NVME_LID_ENDURANCE_GROUP, ENDURANCE_GROUP_INFO_LEN, "Endurance Group Information", print_eg_info_cb },
            { NVME_LID_ANA, LC_IN_BYTES, "Asymmetric Namespace Access", print_ana_cb },
            { NVME_LID_FEATURE_IDS, 1024U, "Feature Identifiers Supported", print_feature_ids_cb },
            { NVME_LID_SANITIZE_STATUS, SANITIZE_STATUS_LEN, "Sanitize Status", print_sanitize_cb },
        };
        size_t e;

        for (e = 0U; e < sizeof(extra) / sizeof(extra[0]); e++)
        {
            bool advertised = supported_known &&
                              supported.supported[extra[e].lid];

            if (supported_known && !advertised)
            {
                if (g_opt.verbose)
                {
                    INFO("%s (LID 0x%02x) is not reported as supported; skipping",
                         extra[e].name, extra[e].lid);
                }
                continue;
            }
            if (fetch_optional_log(fd, &cmd, extra[e].lid, 0U, extra[e].len,
                                   extra[e].name, advertised,
                                   extra[e].print_fn, NULL) != 0)
            {
                result->exec_error = true;
            }
        }
    }

    free(payload);
    if (close(fd) < 0)
    {
        ERROR("failed to close device '%s': %s", device, strerror(errno));
        result->exec_error = true;
    }
    else
    {
        INFO("Device closed successfully");
    }
}

static void print_device_json(const char *device,
                              const struct device_result *result)
{
    printf("{");
    printf("\"device\":");
    json_write_escaped(stdout, device);
    printf(",\"exec_error\":%s,", result->exec_error ? "true" : "false");
    if (result->ctrl_valid)
    {
        printf("\"identify_controller\":");
        print_identify_controller_json(stdout, &result->ctrl);
        printf(",");
    }
    if (result->ns_valid)
    {
        printf("\"identify_namespace\":");
        print_identify_namespace_json(stdout, result->nsid, &result->ns);
        printf(",");
    }
    if (result->smart_valid)
    {
        printf("\"smart\":");
        print_smart_json(stdout, &result->smart, &result->assessment);
        printf(",");
    }
    printf("\"verdict\":");
    if (result->have_verdict)
    {
        printf("\"%s\"", health_verdict_name(result->verdict));
    }
    else
    {
        printf("null");
    }
    printf(",\"exit_code\":%d}", exit_code_for(result->exec_error,
                                              result->have_verdict,
                                              result->verdict));
}

/* ------------------------------------------------------------------ */
/* Watch mode                                                          */
/* ------------------------------------------------------------------ */

static volatile sig_atomic_t g_watch_stop = 0;

static void watch_signal_handler(int signo)
{
    (void)signo;
    g_watch_stop = 1;
}

static int run_watch(const char *device)
{
    int fd;
    struct nvme_passthru_cmd cmd;
    U8 payload[LC_IN_BYTES];
    struct identify_controller ctrl;
    bool ctrl_valid = false;
    U32 nsid;
    struct smart_health prev_smart;
    struct health_assessment prev_assessment;
    bool have_prev = false;
    long sample = 0L;
    bool exec_error = false;
    enum health_verdict last_verdict = HEALTH_PASS;
    bool have_verdict = false;

    fd = open(device, O_RDWR);
    if (fd < 0)
    {
        ERROR("failed to open device '%s': %s", device, strerror(errno));
        return exit_code_for(true, false, HEALTH_PASS);
    }
    if (identify(fd, &cmd, 0U, CNS_IDENTIFY_CTRL, payload, LC_IN_BYTES) == 0 &&
        parse_identify_controller(payload, LC_IN_BYTES, &ctrl) == 0)
    {
        ctrl_valid = true;
    }
    nsid = g_opt.nsid_set ? g_opt.nsid : DEFAULT_NSID;
    if (ctrl_valid && ctrl.nn == 0U)
    {
        nsid = NSID_BROADCAST;
    }

    signal(SIGINT, watch_signal_handler);
    signal(SIGTERM, watch_signal_handler);
    INFO("Watch mode: sampling SMART every %ld s on %s (NSID %u); Ctrl-C to stop",
         g_opt.watch_seconds, device, nsid);

    while (!g_watch_stop)
    {
        struct smart_health smart;
        struct health_thresholds thresholds;
        struct health_assessment_ex assessment;
        U32 diff;

        sample++;
        if (get_log_page(fd, &cmd, NVME_LID_SMART_HEALTH, nsid, payload,
                         SMART_LOG_LEN, 0U) != 0 ||
            parse_smart_health(payload, SMART_LOG_LEN, &smart) != 0)
        {
            ERROR("watch sample %ld: SMART fetch/parse failed", sample);
            exec_error = true;
            break;
        }
        thresholds.wctemp_kelvin = ctrl_valid ? ctrl.wctemp_kelvin : 0U;
        thresholds.cctemp_kelvin = ctrl_valid ? ctrl.cctemp_kelvin : 0U;
        if (assess_smart_health_ex(&smart, &thresholds,
                                   ctrl_valid ? ctrl.tnvmcap : 0,
                                   &assessment) != 0)
        {
            ERROR("watch sample %ld: SMART assessment failed", sample);
            exec_error = true;
            break;
        }
        last_verdict = assessment.base.verdict;
        have_verdict = true;
        append_history(device, nsid, &smart, &assessment.base);

        diff = have_prev
                   ? smart_watch_diff(&prev_smart, &prev_assessment, &smart,
                                      &assessment.base, 5)
                   : 0xFFFFFFFFU;
        if (diff != 0U)
        {
            char stamp[32];

            timestamp_utc(stamp, sizeof(stamp));
            if (g_opt.json)
            {
                printf("{\"timestamp\":\"%s\",\"device\":", stamp);
                json_write_escaped(stdout, device);
                printf(",\"nsid\":%u,\"sample\":%ld,\"smart\":", nsid, sample);
                print_smart_json(stdout, &smart, &assessment);
                printf("}\n");
                fflush(stdout);
            }
            else
            {
                printf("[INFO] %s sample %ld: verdict %s, temp %d C, spare %u%%, used %u%%, media errors ",
                       stamp, sample, health_verdict_name(last_verdict),
                       smart.composite_temp_celsius,
                       (unsigned int)smart.available_spare_pct,
                       (unsigned int)smart.percentage_used);
                {
                    char dec[64];

                    format_u128(smart.media_errors, dec, sizeof(dec));
                    printf("%s\n", dec);
                }
                if (have_prev && !g_opt.quiet)
                {
                    print_health_reasons_ex(stdout, &smart, &assessment);
                }
                fflush(stdout);
            }
        }
        prev_smart = smart;
        prev_assessment = assessment.base;
        have_prev = true;

        if (g_opt.watch_count > 0L && sample >= g_opt.watch_count)
        {
            break;
        }
        {
            long slept = 0L;

            while (slept < g_opt.watch_seconds && !g_watch_stop)
            {
                sleep(1U);
                slept++;
            }
        }
    }

    close(fd);
    INFO("Watch mode stopped after %ld samples", sample);
    return exit_code_for(exec_error, have_verdict, last_verdict);
}

/* ------------------------------------------------------------------ */
/* Device Self-test start (the only state-changing operation)          */
/* ------------------------------------------------------------------ */

static int run_self_test(const char *device)
{
    int fd;
    struct nvme_passthru_cmd cmd;
    char line[64];
    int status;
    U32 dw10;

    /* Double confirmation gate: the explicit flag plus typing YES.
     * Neither alone is enough, and there is no --yes bypass. */
    if (!g_opt.destructive_ack)
    {
        ERROR("--self-test changes device state and requires "
              "--i-understand-this-is-destructive plus interactive confirmation");
        return exit_code_for(true, false, HEALTH_PASS);
    }
    if (!isatty(STDIN_FILENO))
    {
        /* The YES confirmation only counts as a human decision
         * when a human can actually be typing it; piped stdin
         * (echo YES | ...) must not satisfy the gate. */
        ERROR("--self-test requires an interactive terminal for "
              "confirmation; stdin is not a TTY");
        return exit_code_for(true, false, HEALTH_PASS);
    }
    printf("This will start/abort a Device Self-test on %s (STC %d).\n",
           device, g_opt.self_test_code);
    printf("A self-test loads the device and an extended test can run for "
           "a long time. Type YES to continue: ");
    fflush(stdout);
    if (fgets(line, sizeof(line), stdin) == NULL ||
        strncmp(line, "YES", 3U) != 0)
    {
        ERROR("confirmation not received; self-test not started");
        return exit_code_for(true, false, HEALTH_PASS);
    }

    fd = open(device, O_RDWR);
    if (fd < 0)
    {
        ERROR("failed to open device '%s': %s", device, strerror(errno));
        return exit_code_for(true, false, HEALTH_PASS);
    }
    dw10 = (U32)(g_opt.self_test_code & 0x0F);
    status = send_admin_cmd(fd, &cmd, DEVICE_SELF_TEST_OPCODE, NSID_BROADCAST,
                            NULL, 0U, dw10, 0U, 0U, 0U, 0U);
    close(fd);
    if (status != 0)
    {
        ERROR("Device Self-test command failed");
        return exit_code_for(true, false, HEALTH_PASS);
    }
    INFO("Device Self-test command accepted (STC %d). Poll progress with a "
         "normal run (Device Self-test log, LID 06h)", g_opt.self_test_code);
    return exit_code_for(false, true, HEALTH_PASS);
}

/* ------------------------------------------------------------------ */
/* Device enumeration                                                  */
/* ------------------------------------------------------------------ */

static int compare_strings(const void *a, const void *b)
{
    return strcmp((const char *)a, (const char *)b);
}

static int enumerate_devices(char (*devices)[64], int max_devices)
{
    DIR *dir;
    struct dirent *entry;
    int count = 0;

    dir = opendir("/dev");
    if (dir == NULL)
    {
        ERROR("failed to open /dev: %s", strerror(errno));
        return -1;
    }
    while ((entry = readdir(dir)) != NULL)
    {
        const char *name = entry->d_name;
        size_t i;

        if (strncmp(name, "nvme", 4U) != 0 || name[4] == '\0')
        {
            continue;
        }
        for (i = 4U; name[i] != '\0'; i++)
        {
            if (!isdigit((unsigned char)name[i]))
            {
                break;
            }
        }
        if (name[i] != '\0')
        {
            continue; /* namespace nodes (nvme0n1) and partitions: skip */
        }
        if (count < max_devices)
        {
            size_t name_len = strlen(name);

            if (name_len > 58U)
            {
                continue;
            }
            memcpy(devices[count], "/dev/", 5U);
            memcpy(devices[count] + 5U, name, name_len + 1U);
        }
        count++;
    }
    closedir(dir);
    if (count > max_devices)
    {
        count = max_devices;
    }
    qsort(devices, (size_t)count, 64U, compare_strings);
    return count;
}

/* ------------------------------------------------------------------ */
/* Argument parsing                                                    */
/* ------------------------------------------------------------------ */

static void print_usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s [options] <nvme-device> [bdf]\n"
            "       %s [options] --all-devices\n"
            "\n"
            "Legacy form (unchanged):  %s /dev/nvme0n1 00:03.0\n"
            "\n"
            "Options:\n"
            "  --json                 Emit one JSON object per device (schema in README)\n"
            "  --quiet                Suppress [INFO] output; verdict and errors remain\n"
            "  --verbose              Full Identify decode, supported log list, command list\n"
            "  --namespace <nsid>     Namespace to check (default 1; alias --nsid)\n"
            "  --all-namespaces       Check SMART for every active namespace\n"
            "  --all-devices          Enumerate /dev/nvme* controllers and check each\n"
            "  --no-extra-logs        Skip the extended log set (Error Info, FW Slot, ...)\n"
            "  --history <file>       Append a trend record (CSV) per SMART sample\n"
            "  --history-jsonl <file> Append trend records as JSON Lines instead\n"
            "  --watch <seconds>      Poll SMART; print only on meaningful change\n"
            "  --watch-count <n>      Stop watch mode after n samples (default: until Ctrl-C)\n"
            "  --strict-exit-codes    Exit codes 0=OK 1=WARN 2=CRITICAL 3=error\n"
            "                         (default legacy: 0=PASS 1=exec error 2=WARN 3=FAIL)\n"
            "  --self-test <short|extended|abort>\n"
            "                         Start/abort a Device Self-test (state-changing;\n"
            "                         requires the flag below plus typing YES)\n"
            "  --i-understand-this-is-destructive\n"
            "                         Required acknowledgement for --self-test\n"
            "  --version              Print version and exit\n"
            "  -h, --help             This help\n"
            "\n"
            "Sanitize, Format NVM and firmware operations are not implemented\n"
            "by design; this tool never issues them.\n",
            prog, prog, prog);
}

static bool parse_u32_arg(const char *text, U32 *out)
{
    char *end = NULL;
    unsigned long value;

    if (text == NULL || *text == '\0')
    {
        return false;
    }
    value = strtoul(text, &end, 0);
    if (end == text || *end != '\0' || value > 0xFFFFFFFFUL)
    {
        return false;
    }
    *out = (U32)value;
    return true;
}

static bool parse_long_arg(const char *text, long *out)
{
    char *end = NULL;
    long value;

    if (text == NULL || *text == '\0')
    {
        return false;
    }
    value = strtol(text, &end, 10);
    if (end == text || *end != '\0')
    {
        return false;
    }
    *out = value;
    return true;
}

static int parse_args(int argc, char *argv[])
{
    int i;
    int positional = 0;

    memset(&g_opt, 0, sizeof(g_opt));
    g_opt.extra_logs = true;
    g_opt.history_format = HISTORY_FORMAT_CSV;
    g_opt.self_test_code = -1;
    g_opt.nsid = DEFAULT_NSID;

    for (i = 1; i < argc; i++)
    {
        const char *arg = argv[i];

        if (strcmp(arg, "--json") == 0)
        {
            g_opt.json = true;
        }
        else if (strcmp(arg, "--quiet") == 0)
        {
            g_opt.quiet = true;
        }
        else if (strcmp(arg, "--verbose") == 0)
        {
            g_opt.verbose = true;
        }
        else if (strcmp(arg, "--all-devices") == 0)
        {
            g_opt.all_devices = true;
        }
        else if (strcmp(arg, "--all-namespaces") == 0)
        {
            g_opt.all_namespaces = true;
        }
        else if (strcmp(arg, "--no-extra-logs") == 0)
        {
            g_opt.extra_logs = false;
        }
        else if (strcmp(arg, "--strict-exit-codes") == 0)
        {
            g_opt.strict_exit_codes = true;
        }
        else if (strcmp(arg, "--i-understand-this-is-destructive") == 0)
        {
            g_opt.destructive_ack = true;
        }
        else if (strcmp(arg, "--version") == 0)
        {
            printf("nvme_checker %s\n", NVME_CHECKER_VERSION);
            return 1;
        }
        else if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0)
        {
            print_usage(argv[0]);
            return 1;
        }
        else if (strcmp(arg, "--namespace") == 0 || strcmp(arg, "--nsid") == 0)
        {
            if (i + 1 >= argc || !parse_u32_arg(argv[i + 1], &g_opt.nsid) ||
                g_opt.nsid == 0U)
            {
                ERROR("--namespace requires a non-zero NSID");
                return -1;
            }
            g_opt.nsid_set = true;
            i++;
        }
        else if (strcmp(arg, "--history") == 0)
        {
            if (i + 1 >= argc)
            {
                ERROR("--history requires a file path");
                return -1;
            }
            g_opt.history_path = argv[++i];
            g_opt.history_format = HISTORY_FORMAT_CSV;
        }
        else if (strcmp(arg, "--history-jsonl") == 0)
        {
            if (i + 1 >= argc)
            {
                ERROR("--history-jsonl requires a file path");
                return -1;
            }
            g_opt.history_path = argv[++i];
            g_opt.history_format = HISTORY_FORMAT_JSONL;
        }
        else if (strcmp(arg, "--watch") == 0)
        {
            if (i + 1 >= argc || !parse_long_arg(argv[i + 1], &g_opt.watch_seconds) ||
                g_opt.watch_seconds <= 0L)
            {
                ERROR("--watch requires a positive interval in seconds");
                return -1;
            }
            i++;
        }
        else if (strcmp(arg, "--watch-count") == 0)
        {
            if (i + 1 >= argc || !parse_long_arg(argv[i + 1], &g_opt.watch_count) ||
                g_opt.watch_count <= 0L)
            {
                ERROR("--watch-count requires a positive sample count");
                return -1;
            }
            i++;
        }
        else if (strcmp(arg, "--self-test") == 0)
        {
            const char *mode;

            if (i + 1 >= argc)
            {
                ERROR("--self-test requires short, extended, or abort");
                return -1;
            }
            mode = argv[++i];
            if (strcmp(mode, "short") == 0)
            {
                g_opt.self_test_code = 1;
            }
            else if (strcmp(mode, "extended") == 0)
            {
                g_opt.self_test_code = 2;
            }
            else if (strcmp(mode, "abort") == 0)
            {
                g_opt.self_test_code = 15;
            }
            else
            {
                ERROR("--self-test requires short, extended, or abort");
                return -1;
            }
        }
        else if (strcmp(arg, "--sanitize") == 0 || strcmp(arg, "--format") == 0 ||
                 strcmp(arg, "--firmware") == 0)
        {
            ERROR("%s is not implemented by design: NVMeChecker never issues "
                  "destructive commands. Use nvme-cli under change control instead",
                  arg);
            return -1;
        }
        else if (arg[0] == '-' && arg[1] != '\0')
        {
            ERROR("unknown option: %s", arg);
            return -1;
        }
        else if (positional == 0)
        {
            g_opt.device = arg;
            positional++;
        }
        else if (positional == 1)
        {
            g_opt.bdf = arg;
            positional++;
        }
        else
        {
            ERROR("unexpected extra argument: %s", arg);
            return -1;
        }
    }

    if (!g_opt.all_devices && g_opt.device == NULL)
    {
        ERROR("no device given (pass a device path or --all-devices)");
        return -1;
    }
    if (g_opt.all_devices && g_opt.device != NULL)
    {
        ERROR("--all-devices cannot be combined with a device path");
        return -1;
    }
    if (g_opt.self_test_code >= 0 && g_opt.all_devices)
    {
        ERROR("--self-test requires an explicit single device");
        return -1;
    }
    if (g_opt.watch_seconds > 0L && g_opt.all_devices)
    {
        ERROR("--watch requires an explicit single device");
        return -1;
    }
    return 0;
}

int main(int argc, char *argv[])
{
    int parse_result;
    struct device_result result;
    bool exec_error = false;
    bool have_verdict = false;
    enum health_verdict worst = HEALTH_PASS;
    int final_code;

    parse_result = parse_args(argc, argv);
    if (parse_result > 0)
    {
        return 0; /* --help / --version already printed */
    }
    if (parse_result < 0)
    {
        print_usage(argv[0]);
        return exit_code_for(true, false, HEALTH_PASS);
    }

    if (g_opt.self_test_code >= 0)
    {
        return run_self_test(g_opt.device);
    }
    if (g_opt.watch_seconds > 0L)
    {
        return run_watch(g_opt.device);
    }

    if (g_opt.all_devices)
    {
        static char devices[64][64];
        int count;
        int i;

        count = enumerate_devices(devices, 64);
        if (count < 0)
        {
            return exit_code_for(true, false, HEALTH_PASS);
        }
        if (count == 0)
        {
            ERROR("no NVMe controllers found under /dev (looked for /dev/nvme<N>)");
            return exit_code_for(true, false, HEALTH_PASS);
        }
        INFO("Found %d NVMe controller(s)", count);
        if (g_opt.json)
        {
            printf("[");
        }
        for (i = 0; i < count; i++)
        {
            check_device(devices[i], &result);
            if (result.exec_error)
            {
                exec_error = true;
            }
            if (result.have_verdict)
            {
                if (!have_verdict || result.verdict > worst)
                {
                    worst = result.verdict;
                }
                have_verdict = true;
            }
            if (g_opt.json)
            {
                if (i > 0)
                {
                    printf(",");
                }
                print_device_json(devices[i], &result);
            }
            else if (g_opt.quiet)
            {
                printf("%s: %s\n", devices[i],
                       result.exec_error ? "ERROR"
                                         : health_verdict_name(result.verdict));
            }
        }
        if (g_opt.json)
        {
            printf("]\n");
        }
    }
    else
    {
        check_device(g_opt.device, &result);
        exec_error = result.exec_error;
        have_verdict = result.have_verdict;
        worst = result.verdict;
        if (g_opt.json)
        {
            print_device_json(g_opt.device, &result);
            printf("\n");
        }
        else if (g_opt.quiet)
        {
            printf("%s: %s\n", g_opt.device,
                   exec_error ? "ERROR" : health_verdict_name(worst));
        }
    }

    final_code = exit_code_for(exec_error, have_verdict, worst);
    if (!g_opt.json && !g_opt.quiet)
    {
        if (exec_error || !have_verdict)
        {
            INFO("Overall result: execution error (exit code %d); checks are incomplete",
                 final_code);
        }
        else
        {
            INFO("Overall result: health %s (exit code %d)",
                 health_verdict_name(worst), final_code);
        }
    }
    return final_code;
}

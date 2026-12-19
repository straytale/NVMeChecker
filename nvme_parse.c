/*
 * nvme_parse.c - see nvme_parse.h for layouts and design notes.
 */
#include "nvme_parse.h"

#include <string.h>

/* ---- little-endian helpers ------------------------------------------ */

U16 le16_from_bytes(const U8 *p)
{
    return (U16)(((U16)p[0]) | ((U16)p[1] << 8U));
}

U32 le32_from_bytes(const U8 *p)
{
    U32 value = 0U;
    int i;

    for (i = 3; i >= 0; i--)
    {
        value = (U32)((value << 8U) | (U32)p[i]);
    }
    return value;
}

U64 le64_from_bytes(const U8 *p)
{
    U64 value = 0U;
    int i;

    for (i = 7; i >= 0; i--)
    {
        value = (value << 8U) | (U64)p[i];
    }
    return value;
}

u128_t le128_from_bytes(const U8 *p)
{
    u128_t value = 0;
    int i;

    for (i = 15; i >= 0; i--)
    {
        value = (value << 8U) | (u128_t)p[i];
    }
    return value;
}

/* Little-endian unsigned integer of n bytes (1..8) at p. */
static U64 le_n_from_bytes(const U8 *p, unsigned int n)
{
    U64 value = 0U;
    unsigned int i;

    for (i = n; i > 0U; i--)
    {
        value = (value << 8U) | (U64)p[i - 1U];
    }
    return value;
}

void format_u128(u128_t value, char *buf, size_t buf_len)
{
    char tmp[48];
    size_t pos = 0U;
    size_t out = 0U;

    if (buf == NULL || buf_len == 0U)
    {
        return;
    }
    if (value == 0)
    {
        snprintf(buf, buf_len, "0");
        return;
    }
    while (value > 0 && pos < sizeof(tmp))
    {
        tmp[pos] = (char)('0' + (int)(value % 10U));
        pos++;
        value /= 10U;
    }
    while (pos > 0U && out + 1U < buf_len)
    {
        pos--;
        buf[out] = tmp[pos];
        out++;
    }
    buf[out] = '\0';
}

/* Print a 128-bit counter as "label: N" and, for byte quantities,
 * also a GiB approximation. */
static void print_u128_line(FILE *out, const char *label, u128_t value)
{
    char dec[64];

    format_u128(value, dec, sizeof(dec));
    fprintf(out, "[INFO] %s: %s\n", label, dec);
}

static void print_u128_bytes_line(FILE *out, const char *label, u128_t value)
{
    char dec[64];
    char gib_whole[64];
    u128_t gib_frac;

    format_u128(value, dec, sizeof(dec));
    format_u128(value >> 30U, gib_whole, sizeof(gib_whole));
    gib_frac = ((value & ((((u128_t)1U) << 30U) - 1U)) * 100U) >> 30U;
    fprintf(out, "[INFO] %s: %s bytes (~%s.%02u GiB)\n", label, dec, gib_whole,
            (unsigned int)gib_frac);
}

/* =====================================================================
 * Log page fetch-outcome classification
 * ===================================================================== */

U8 nvme_status_sc(int status)
{
    return (U8)((U32)status & 0xFFU); /* bits [7:0] */
}

U8 nvme_status_sct(int status)
{
    return (U8)(((U32)status >> 8U) & 0x07U); /* bits [10:8] */
}

/* Log pages whose absence does not block the health verdict: the
 * Supported Log Pages list itself, the Persistent Event Log, and
 * the OCP SMART Extended page. SMART/Health (02h) is deliberately
 * not optional - without it there is no verdict. */
static bool log_page_is_optional(U8 lid)
{
    return lid == NVME_LID_SUPPORTED_LOG_PAGES ||
           lid == NVME_LID_PERSISTENT_EVENT_LOG ||
           lid == NVME_LID_OCP_SMART_EXT;
}

enum log_page_fetch_outcome classify_log_page_fetch(U8 lid, int status)
{
    if (status == 0)
    {
        return LOG_PAGE_FETCH_OK;
    }
    if (status < 0)
    {
        /* ioctl/transport failure (errno, timeout, invalid args):
         * the device never answered, so this is never a skip. */
        return LOG_PAGE_FETCH_EXEC_ERROR;
    }
    /* Compare the SC field only (with SCT Generic, the only SCT
     * under which SC=02h means Invalid Field in Command): the
     * whole status may carry extra bits such as DNR (e.g. 0x4002)
     * and must not be compared as a unit. */
    if (log_page_is_optional(lid) &&
        nvme_status_sct(status) == NVME_SCT_GENERIC &&
        nvme_status_sc(status) == NVME_SC_INVALID_FIELD)
    {
        return LOG_PAGE_FETCH_SKIPPED_UNSUPPORTED;
    }
    return LOG_PAGE_FETCH_EXEC_ERROR;
}

/* =====================================================================
 * SMART / Health Information (LID 02h)
 * ===================================================================== */

int parse_smart_health(const U8 *buf, size_t len, struct smart_health *out)
{
    unsigned int i;

    if (buf == NULL || out == NULL || len < SMART_LOG_LEN)
    {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    out->critical_warning = buf[0];
    out->composite_temp_kelvin = le16_from_bytes(&buf[1]);
    out->composite_temp_celsius = (int)out->composite_temp_kelvin - 273;
    out->available_spare_pct = buf[3];
    out->available_spare_threshold = buf[4];
    out->percentage_used = buf[5];
    out->endurance_group_cw = buf[6];

    out->data_units_read = le128_from_bytes(&buf[32]);
    out->data_units_written = le128_from_bytes(&buf[48]);
    out->host_read_commands = le128_from_bytes(&buf[64]);
    out->host_write_commands = le128_from_bytes(&buf[80]);
    out->controller_busy_minutes = le128_from_bytes(&buf[96]);
    out->power_cycles = le128_from_bytes(&buf[112]);
    out->power_on_hours = le128_from_bytes(&buf[128]);
    out->unsafe_shutdowns = le128_from_bytes(&buf[144]);
    out->media_errors = le128_from_bytes(&buf[160]);
    out->num_error_log_entries = le128_from_bytes(&buf[176]);

    out->warning_temp_time_min = le32_from_bytes(&buf[192]);
    out->critical_temp_time_min = le32_from_bytes(&buf[196]);
    for (i = 0U; i < 8U; i++)
    {
        out->temp_sensors_kelvin[i] = le16_from_bytes(&buf[200U + i * 2U]);
    }
    out->thermal_mgmt_temp1_trans_count = le32_from_bytes(&buf[216]);
    out->thermal_mgmt_temp2_trans_count = le32_from_bytes(&buf[220]);
    out->thermal_mgmt_temp1_total_sec = le32_from_bytes(&buf[224]);
    out->thermal_mgmt_temp2_total_sec = le32_from_bytes(&buf[228]);
    return 0;
}

u128_t smart_data_units_to_bytes(u128_t units)
{
    const u128_t unit_bytes = 512000U;
    const u128_t max128 = ~(u128_t)0;

    if (units > max128 / unit_bytes)
    {
        return max128;
    }
    return units * unit_bytes;
}

int assess_smart_health(const struct smart_health *smart,
                        struct health_assessment *out)
{
    if (smart == NULL || out == NULL)
    {
        return -1;
    }
    out->fail_reasons = 0U;
    out->warn_reasons = 0U;

    /* FAIL rules. Any Critical Warning bit means the controller
     * itself is reporting a critical condition (spare exhausted,
     * temperature out of range, degraded reliability, read-only
     * media, volatile backup failure, or a newer/reserved bit this
     * tool does not decode) - all are treated as FAIL. */
    if (smart->critical_warning != 0U)
    {
        out->fail_reasons |= HEALTH_REASON_CRITICAL_WARNING;
    }
    /* Spare 0% with threshold 0% means the device did not report
     * the spare fields (observed on emulators and some real
     * devices): 0 <= 0 + margin would otherwise always WARN and
     * carries no information. Skip both spare rules in that case
     * only - a 0% spare against a non-zero threshold still FAILs
     * below, and Critical Warning bit 0 FAILs above regardless. */
    {
        bool spare_reported = !(smart->available_spare_pct == 0U &&
                                smart->available_spare_threshold == 0U);

        if (spare_reported &&
            smart->available_spare_pct < smart->available_spare_threshold)
        {
            out->fail_reasons |= HEALTH_REASON_SPARE_BELOW_THRESH;
        }
        if (spare_reported &&
            smart->available_spare_pct >= smart->available_spare_threshold &&
            (U32)smart->available_spare_pct <=
                (U32)smart->available_spare_threshold + HEALTH_SPARE_NEAR_MARGIN)
        {
            out->warn_reasons |= HEALTH_REASON_SPARE_NEAR_THRESH;
        }
    }
    if (smart->composite_temp_kelvin != 0U &&
        smart->composite_temp_celsius > HEALTH_TEMP_FAIL_CELSIUS)
    {
        out->fail_reasons |= HEALTH_REASON_TEMP_CRITICAL;
    }

    /* WARN rules. (The spare-near-threshold WARN is evaluated with
     * the spare FAIL rule above so both share the 0/0 skip.) */
    if (smart->percentage_used >= HEALTH_PCT_USED_EXHAUSTED)
    {
        out->warn_reasons |= HEALTH_REASON_PCT_USED_EXHAUSTED;
    }
    else if (smart->percentage_used >= HEALTH_PCT_USED_WARN)
    {
        out->warn_reasons |= HEALTH_REASON_PCT_USED_ELEVATED;
    }
    if (smart->media_errors > 0)
    {
        out->warn_reasons |= HEALTH_REASON_MEDIA_ERRORS;
    }
    if (smart->composite_temp_kelvin == 0U)
    {
        /* 0 K is not a plausible reading; the spec uses 0 for
         * "not reported" on the per-sensor fields, and a missing
         * composite temperature means thermal state is unverified. */
        out->warn_reasons |= HEALTH_REASON_TEMP_NOT_REPORTED;
    }
    else if (smart->composite_temp_celsius > HEALTH_TEMP_WARN_CELSIUS &&
             smart->composite_temp_celsius <= HEALTH_TEMP_FAIL_CELSIUS)
    {
        out->warn_reasons |= HEALTH_REASON_TEMP_ELEVATED;
    }

    if (out->fail_reasons != 0U)
    {
        out->verdict = HEALTH_FAIL;
    }
    else if (out->warn_reasons != 0U)
    {
        out->verdict = HEALTH_WARN;
    }
    else
    {
        out->verdict = HEALTH_PASS;
    }
    return 0;
}

int health_verdict_exit_code(enum health_verdict verdict)
{
    switch (verdict)
    {
    case HEALTH_PASS:
        return NVME_CHECKER_EXIT_PASS;
    case HEALTH_WARN:
        return NVME_CHECKER_EXIT_WARN;
    case HEALTH_FAIL:
        return NVME_CHECKER_EXIT_FAIL;
    default:
        return NVME_CHECKER_EXIT_EXEC_ERROR;
    }
}

const char *health_verdict_name(enum health_verdict verdict)
{
    switch (verdict)
    {
    case HEALTH_PASS:
        return "PASS";
    case HEALTH_WARN:
        return "WARN";
    case HEALTH_FAIL:
        return "FAIL";
    default:
        return "UNKNOWN";
    }
}

static void print_critical_warning_decode(FILE *out, U8 cw)
{
    static const struct
    {
        U8 mask;
        const char *text;
    } bits[] = {
        { SMART_CW_SPARE_BELOW_THRESHOLD, "available spare below threshold" },
        { SMART_CW_TEMPERATURE,           "temperature above over-temp or below under-temp threshold" },
        { SMART_CW_RELIABILITY_DEGRADED,  "NVM subsystem reliability degraded (media/internal errors)" },
        { SMART_CW_READ_ONLY,             "media placed in read-only mode" },
        { SMART_CW_VOLATILE_BACKUP_FAIL,  "volatile memory backup device failed" },
        { SMART_CW_PMR_UNRELIABLE,        "persistent memory region read-only or unreliable" },
    };
    size_t i;
    U8 known = 0U;

    for (i = 0U; i < sizeof(bits) / sizeof(bits[0]); i++)
    {
        known = (U8)(known | bits[i].mask);
        if ((cw & bits[i].mask) != 0U)
        {
            fprintf(out, "[FAIL] Critical Warning bit %zu set: %s\n", i, bits[i].text);
        }
    }
    if ((cw & (U8)~known) != 0U)
    {
        fprintf(out, "[FAIL] Critical Warning reserved bits set: 0x%02x\n",
                (unsigned int)(cw & (U8)~known));
    }
}

static void print_smart_health_impl(FILE *out, const struct smart_health *smart,
                                    const struct health_assessment *assessment,
                                    int warn_temp_c, int fail_temp_c)
{
    unsigned int i;
    char dec[64];

    if (out == NULL || smart == NULL || assessment == NULL)
    {
        return;
    }

    fprintf(out, "[INFO] --- SMART/Health Information (LID 02h) ---\n");
    fprintf(out, "[INFO] Critical Warning: 0x%02x\n", (unsigned int)smart->critical_warning);
    if (smart->critical_warning != 0U)
    {
        print_critical_warning_decode(out, smart->critical_warning);
    }
    if (smart->composite_temp_kelvin != 0U)
    {
        fprintf(out, "[INFO] Composite Temperature: %d C (%u K)\n",
                smart->composite_temp_celsius,
                (unsigned int)smart->composite_temp_kelvin);
    }
    else
    {
        fprintf(out, "[WARN] Composite Temperature: not reported (0 K)\n");
    }
    if (smart->available_spare_pct == 0U &&
        smart->available_spare_threshold == 0U)
    {
        /* Matches the assessment: 0/0 is "not reported", so no
         * spare FAIL/WARN reason can follow from these bytes. */
        fprintf(out, "[INFO] Available Spare: not reported (spare 0%%, threshold 0%%); spare checks skipped\n");
    }
    else
    {
        fprintf(out, "[INFO] Available Spare: %u%% (threshold %u%%)\n",
                (unsigned int)smart->available_spare_pct,
                (unsigned int)smart->available_spare_threshold);
    }
    fprintf(out, "[INFO] Percentage Used: %u%%\n", (unsigned int)smart->percentage_used);
    if (smart->endurance_group_cw != 0U)
    {
        fprintf(out, "[INFO] Endurance Group Critical Warning Summary: 0x%02x\n",
                (unsigned int)smart->endurance_group_cw);
    }

    print_u128_line(out, "Data Units Read", smart->data_units_read);
    print_u128_bytes_line(out, "Data Read (Data Units x 512000)",
                          smart_data_units_to_bytes(smart->data_units_read));
    print_u128_line(out, "Data Units Written", smart->data_units_written);
    print_u128_bytes_line(out, "Data Written (Data Units x 512000)",
                          smart_data_units_to_bytes(smart->data_units_written));
    print_u128_line(out, "Host Read Commands", smart->host_read_commands);
    print_u128_line(out, "Host Write Commands", smart->host_write_commands);
    print_u128_line(out, "Controller Busy Time (minutes)", smart->controller_busy_minutes);
    print_u128_line(out, "Power Cycles", smart->power_cycles);
    print_u128_line(out, "Power On Hours", smart->power_on_hours);
    print_u128_line(out, "Unsafe Shutdowns", smart->unsafe_shutdowns);
    print_u128_line(out, "Media and Data Integrity Errors", smart->media_errors);
    print_u128_line(out, "Number of Error Information Log Entries",
                    smart->num_error_log_entries);

    fprintf(out, "[INFO] Warning Temperature Time: %u minutes\n", smart->warning_temp_time_min);
    fprintf(out, "[INFO] Critical Temperature Time: %u minutes\n", smart->critical_temp_time_min);
    for (i = 0U; i < 8U; i++)
    {
        if (smart->temp_sensors_kelvin[i] != 0U)
        {
            fprintf(out, "[INFO] Temperature Sensor %u: %d C (%u K)\n", i + 1U,
                    (int)smart->temp_sensors_kelvin[i] - 273,
                    (unsigned int)smart->temp_sensors_kelvin[i]);
        }
    }
    fprintf(out, "[INFO] Thermal Mgmt Temp 1 Transition Count: %u\n",
            smart->thermal_mgmt_temp1_trans_count);
    fprintf(out, "[INFO] Thermal Mgmt Temp 2 Transition Count: %u\n",
            smart->thermal_mgmt_temp2_trans_count);
    fprintf(out, "[INFO] Thermal Mgmt Temp 1 Total Time: %u seconds\n",
            smart->thermal_mgmt_temp1_total_sec);
    fprintf(out, "[INFO] Thermal Mgmt Temp 2 Total Time: %u seconds\n",
            smart->thermal_mgmt_temp2_total_sec);

    /* Assessment reasons, FAIL first. */
    if ((assessment->fail_reasons & HEALTH_REASON_SPARE_BELOW_THRESH) != 0U)
    {
        fprintf(out, "[FAIL] Available Spare %u%% is below the vendor threshold %u%%\n",
                (unsigned int)smart->available_spare_pct,
                (unsigned int)smart->available_spare_threshold);
    }
    if ((assessment->fail_reasons & HEALTH_REASON_TEMP_CRITICAL) != 0U)
    {
        fprintf(out, "[FAIL] Composite Temperature %d C exceeds the %d C failure cutoff\n",
                smart->composite_temp_celsius, fail_temp_c);
    }
    if ((assessment->warn_reasons & HEALTH_REASON_SPARE_NEAR_THRESH) != 0U)
    {
        fprintf(out, "[WARN] Available Spare %u%% is within %u points of the threshold %u%%\n",
                (unsigned int)smart->available_spare_pct, HEALTH_SPARE_NEAR_MARGIN,
                (unsigned int)smart->available_spare_threshold);
    }
    if ((assessment->warn_reasons & HEALTH_REASON_PCT_USED_EXHAUSTED) != 0U)
    {
        fprintf(out, "[WARN] Percentage Used %u%%: rated endurance estimate consumed; plan replacement\n",
                (unsigned int)smart->percentage_used);
    }
    if ((assessment->warn_reasons & HEALTH_REASON_PCT_USED_ELEVATED) != 0U)
    {
        fprintf(out, "[WARN] Percentage Used %u%% is at or above %u%% of rated endurance\n",
                (unsigned int)smart->percentage_used, HEALTH_PCT_USED_WARN);
    }
    if ((assessment->warn_reasons & HEALTH_REASON_MEDIA_ERRORS) != 0U)
    {
        format_u128(smart->media_errors, dec, sizeof(dec));
        fprintf(out, "[WARN] Media and Data Integrity Errors: %s (lifetime cumulative counter)\n",
                dec);
    }
    if ((assessment->warn_reasons & HEALTH_REASON_TEMP_ELEVATED) != 0U)
    {
        fprintf(out, "[WARN] Composite Temperature %d C exceeds the %d C warning cutoff\n",
                smart->composite_temp_celsius, warn_temp_c);
    }
    if ((assessment->warn_reasons & HEALTH_REASON_TEMP_NOT_REPORTED) != 0U)
    {
        fprintf(out, "[WARN] Composite Temperature not reported; thermal state unverified\n");
    }

    fprintf(out, "[INFO] Health verdict: %s (exit code %d)\n",
            health_verdict_name(assessment->verdict),
            health_verdict_exit_code(assessment->verdict));
}

void print_smart_health(FILE *out, const struct smart_health *smart,
                        const struct health_assessment *assessment)
{
    print_smart_health_impl(out, smart, assessment,
                            HEALTH_TEMP_WARN_CELSIUS,
                            HEALTH_TEMP_FAIL_CELSIUS);
}

void print_smart_health_ex(FILE *out, const struct smart_health *smart,
                           const struct health_assessment_ex *assessment)
{
    if (assessment == NULL)
    {
        return;
    }
    print_smart_health_impl(out, smart, &assessment->base,
                            assessment->warn_temp_celsius,
                            assessment->fail_temp_celsius);
}

/* =====================================================================
 * Persistent Event Log (LID 0Dh)
 * ===================================================================== */

static void copy_trimmed_ascii(char *dst, size_t dst_len, const U8 *src, size_t src_len)
{
    size_t n = src_len;

    while (n > 0U && (src[n - 1U] == ' ' || src[n - 1U] == '\0'))
    {
        n--;
    }
    if (n >= dst_len)
    {
        n = dst_len - 1U;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

int parse_pel_header(const U8 *buf, size_t len, struct pel_header *out)
{
    if (buf == NULL || out == NULL || len < PEL_HEADER_LEN)
    {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    out->lid = buf[0];
    out->total_number_of_events = le32_from_bytes(&buf[4]);
    out->total_log_length = le64_from_bytes(&buf[8]);
    out->log_revision = buf[16];
    out->log_header_length = le16_from_bytes(&buf[18]);
    out->timestamp = le64_from_bytes(&buf[20]);
    out->power_on_hours = le128_from_bytes(&buf[28]);
    out->power_cycle_count = le64_from_bytes(&buf[44]);
    out->vid = le16_from_bytes(&buf[52]);
    out->ssvid = le16_from_bytes(&buf[54]);
    copy_trimmed_ascii(out->sn, sizeof(out->sn), &buf[56], 20U);
    copy_trimmed_ascii(out->mn, sizeof(out->mn), &buf[76], 40U);
    out->generation_number = le16_from_bytes(&buf[372]);
    out->reporting_context_info = le32_from_bytes(&buf[374]);
    return 0;
}

int parse_pel_events(const U8 *buf, size_t len, size_t header_len,
                     U32 max_events, struct pel_summary *out)
{
    size_t offset;

    if (buf == NULL || out == NULL)
    {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    offset = header_len;

    while (offset < len)
    {
        struct pel_event_info ev;
        U32 header_total;

        if (max_events != 0U && out->events_parsed >= max_events)
        {
            break;
        }
        if (len - offset < PEL_EVENT_HEADER_MIN)
        {
            out->truncated = true;
            break;
        }
        memset(&ev, 0, sizeof(ev));
        ev.event_type = buf[offset + 0U];
        ev.event_type_revision = buf[offset + 1U];
        ev.event_header_length = buf[offset + 2U];
        ev.event_header_additional_info = buf[offset + 3U];
        ev.controller_id = le16_from_bytes(&buf[offset + 4U]);
        ev.event_timestamp = le64_from_bytes(&buf[offset + 6U]);
        ev.port_identifier = le16_from_bytes(&buf[offset + 14U]);
        ev.vendor_specific_info_length = le16_from_bytes(&buf[offset + 20U]);
        ev.event_length = le16_from_bytes(&buf[offset + 22U]);

        /* EHL counts the header bytes after the EHL byte itself, so
         * the total header size is EHL + 3. The fixed fields occupy
         * 24 bytes, so anything smaller is structurally invalid. */
        header_total = (U32)ev.event_header_length + 3U;
        if (header_total < PEL_EVENT_HEADER_MIN)
        {
            out->malformed = true;
            break;
        }
        ev.total_length = header_total + (U32)ev.event_length;
        ev.payload_offset = offset + header_total;
        if (ev.total_length > len - offset)
        {
            out->truncated = true;
            break;
        }

        out->type_counts[ev.event_type]++;
        out->events_parsed++;
        if (out->listed_count < PEL_MAX_LISTED_EVENTS)
        {
            out->listed[out->listed_count] = ev;
            out->listed_count++;
        }
        offset += ev.total_length;
    }
    return 0;
}

const char *pel_event_type_name(U8 event_type)
{
    switch (event_type)
    {
    case 0x00U: return "SMART/Health Log Snapshot";
    case 0x01U: return "Firmware Commit";
    case 0x02U: return "Timestamp Change";
    case 0x03U: return "Power-on or Reset";
    case 0x04U: return "NVM Subsystem Hardware Error";
    case 0x05U: return "Change Namespace";
    case 0x06U: return "Format NVM Start";
    case 0x07U: return "Format NVM Completion";
    case 0x08U: return "Sanitize Start";
    case 0x09U: return "Sanitize Completion";
    case 0x0AU: return "Set Feature";
    case 0x0BU: return "Telemetry Log Create";
    case 0x0CU: return "Thermal Excursion";
    case 0x0DU: return "Sanitize Media Verification";
    case 0xDEU: return "Vendor Specific Event";
    case 0xDFU: return "TCG Event";
    default:    return "Reserved/Unknown";
    }
}

void print_pel_summary(FILE *out, const struct pel_header *header,
                       const struct pel_summary *summary, size_t bytes_fetched)
{
    unsigned int t;
    U32 i;
    char dec[64];

    if (out == NULL || header == NULL || summary == NULL)
    {
        return;
    }
    fprintf(out, "[INFO] --- Persistent Event Log (LID 0Dh) ---\n");
    fprintf(out, "[INFO] Log Revision: %u\n", (unsigned int)header->log_revision);
    fprintf(out, "[INFO] Total Number of Events (TNEV): %u\n", header->total_number_of_events);
    fprintf(out, "[INFO] Total Log Length (TLL): %llu bytes\n",
            (unsigned long long)header->total_log_length);
    fprintf(out, "[INFO] Log Header Length (LHL): %u bytes\n",
            (unsigned int)header->log_header_length);
    fprintf(out, "[INFO] Generation Number: %u\n", (unsigned int)header->generation_number);
    format_u128(header->power_on_hours, dec, sizeof(dec));
    fprintf(out, "[INFO] Power On Hours at log snapshot: %s\n", dec);
    fprintf(out, "[INFO] Power Cycle Count at log snapshot: %llu\n",
            (unsigned long long)header->power_cycle_count);
    fprintf(out, "[INFO] Bytes fetched: %zu\n", bytes_fetched);
    fprintf(out, "[INFO] Events parsed: %u\n", summary->events_parsed);
    if (summary->truncated)
    {
        fprintf(out, "[WARN] Event walk stopped: buffer ends inside an event (truncated fetch)\n");
    }
    if (summary->malformed)
    {
        fprintf(out, "[WARN] Event walk stopped: malformed event header (EHL too small)\n");
    }
    for (t = 0U; t < 256U; t++)
    {
        if (summary->type_counts[t] != 0U)
        {
            fprintf(out, "[INFO] Event type 0x%02x (%s): %u\n", t,
                    pel_event_type_name((U8)t), summary->type_counts[t]);
        }
    }
    for (i = 0U; i < summary->listed_count; i++)
    {
        const struct pel_event_info *ev = &summary->listed[i];

        fprintf(out,
                "[INFO] Event %u: type 0x%02x (%s), rev %u, header %u bytes, payload %u bytes, total %u bytes, CNTLID %u\n",
                i, (unsigned int)ev->event_type, pel_event_type_name(ev->event_type),
                (unsigned int)ev->event_type_revision,
                (unsigned int)ev->event_header_length + 3U,
                (unsigned int)ev->event_length, ev->total_length,
                (unsigned int)ev->controller_id);
    }
    if (summary->events_parsed > summary->listed_count)
    {
        fprintf(out, "[INFO] ... %u more events counted but not listed\n",
                summary->events_parsed - summary->listed_count);
    }
}

/* =====================================================================
 * OCP SMART / Health Information Extended (LID C0h)
 * ===================================================================== */

/* OCP C0h Log Page GUID, stored little-endian at bytes 511:496.
 * The spec writes the value as AFD514C97C6F4F9CA4F2BFEA2810AFC5h. */
static const U8 ocp_c0_guid_bytes[16] = {
    0xC5U, 0xAFU, 0x10U, 0x28U, 0xEAU, 0xBFU, 0xF2U, 0xA4U,
    0x9CU, 0x4FU, 0x6FU, 0x7CU, 0xC9U, 0x14U, 0xD5U, 0xAFU
};

int parse_ocp_smart_ext(const U8 *buf, size_t len, struct ocp_smart_ext *out)
{
    if (buf == NULL || out == NULL || len < OCP_SMART_EXT_LEN)
    {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    out->physical_media_units_written = le128_from_bytes(&buf[0]);
    out->physical_media_units_read = le128_from_bytes(&buf[16]);

    out->bad_user_nand_blocks_raw = le_n_from_bytes(&buf[32], 6U);
    out->bad_user_nand_blocks_norm = le16_from_bytes(&buf[38]);
    if (le64_from_bytes(&buf[40]) == ~(U64)0)
    {
        /* All-FFh: Bad User covers every block; system field invalid. */
        out->bad_system_nand_blocks_valid = false;
        out->bad_system_nand_blocks_raw = 0U;
        out->bad_system_nand_blocks_norm = 0U;
    }
    else
    {
        out->bad_system_nand_blocks_valid = true;
        out->bad_system_nand_blocks_raw = le_n_from_bytes(&buf[40], 6U);
        out->bad_system_nand_blocks_norm = le16_from_bytes(&buf[46]);
    }

    out->xor_recovery_count = le64_from_bytes(&buf[48]);
    out->uncorrectable_read_error_count = le64_from_bytes(&buf[56]);
    out->soft_ecc_error_count = le64_from_bytes(&buf[64]);
    out->e2e_detected_errors = le32_from_bytes(&buf[72]);
    out->e2e_corrected_errors = le32_from_bytes(&buf[76]);
    out->system_data_pct_used = buf[80];
    out->refresh_counts = le_n_from_bytes(&buf[81], 7U);
    out->user_data_erase_count_max = le32_from_bytes(&buf[88]);
    out->user_data_erase_count_min = le32_from_bytes(&buf[92]);
    out->thermal_throttling_event_count = buf[96];
    out->thermal_throttling_status = buf[97];
    out->dssd_spec_errata = buf[98];
    out->dssd_spec_point = le16_from_bytes(&buf[99]);
    out->dssd_spec_minor = le16_from_bytes(&buf[101]);
    out->dssd_spec_major = buf[103];
    out->pcie_correctable_error_count = le64_from_bytes(&buf[104]);
    out->incomplete_shutdowns = le32_from_bytes(&buf[112]);
    out->pct_free_blocks = buf[120];
    out->capacitor_health = le16_from_bytes(&buf[128]);
    out->unaligned_io_count = le64_from_bytes(&buf[136]);
    out->security_version_number = le64_from_bytes(&buf[144]);
    out->total_nuse = le64_from_bytes(&buf[152]);
    out->plp_start_count = le128_from_bytes(&buf[160]);
    out->endurance_estimate_bytes = le128_from_bytes(&buf[176]);
    out->pcie_link_retraining_count = le64_from_bytes(&buf[192]);
    out->power_state_change_count = le64_from_bytes(&buf[200]);
    out->log_page_version = le16_from_bytes(&buf[494]);
    memcpy(out->log_page_guid, &buf[496], sizeof(out->log_page_guid));
    out->guid_matches_ocp =
        (memcmp(out->log_page_guid, ocp_c0_guid_bytes, sizeof(ocp_c0_guid_bytes)) == 0);
    return 0;
}

void print_ocp_smart_ext(FILE *out, const struct ocp_smart_ext *ext)
{
    unsigned int i;

    if (out == NULL || ext == NULL)
    {
        return;
    }
    fprintf(out, "[INFO] --- OCP SMART/Health Extended (LID C0h) ---\n");
    fprintf(out, "[INFO] Log Page Version: %u\n", (unsigned int)ext->log_page_version);
    fprintf(out, "[INFO] Log Page GUID: ");
    for (i = 0U; i < 16U; i++)
    {
        fprintf(out, "%02x", (unsigned int)ext->log_page_guid[15U - i]);
    }
    fprintf(out, "%s\n", ext->guid_matches_ocp ? " (matches OCP C0h GUID)"
                                               : " (does NOT match OCP C0h GUID)");
    if (!ext->guid_matches_ocp)
    {
        fprintf(out, "[WARN] GUID mismatch: fields below follow the OCP C0h layout but this page may use a vendor layout\n");
    }
    fprintf(out, "[INFO] DSSD Specification Version: %u.%u.%u errata %u\n",
            (unsigned int)ext->dssd_spec_major, (unsigned int)ext->dssd_spec_minor,
            (unsigned int)ext->dssd_spec_point, (unsigned int)ext->dssd_spec_errata);

    print_u128_bytes_line(out, "Physical Media Units Written", ext->physical_media_units_written);
    print_u128_bytes_line(out, "Physical Media Units Read", ext->physical_media_units_read);
    fprintf(out, "[INFO] Bad User NAND Blocks: raw %llu, normalized %u%%\n",
            (unsigned long long)ext->bad_user_nand_blocks_raw,
            (unsigned int)ext->bad_user_nand_blocks_norm);
    if (ext->bad_system_nand_blocks_valid)
    {
        fprintf(out, "[INFO] Bad System NAND Blocks: raw %llu, normalized %u%%\n",
                (unsigned long long)ext->bad_system_nand_blocks_raw,
                (unsigned int)ext->bad_system_nand_blocks_norm);
    }
    else
    {
        fprintf(out, "[INFO] Bad System NAND Blocks: not reported separately (field is all FFh; Bad User covers all blocks)\n");
    }
    fprintf(out, "[INFO] XOR Recovery Count: %llu\n",
            (unsigned long long)ext->xor_recovery_count);
    fprintf(out, "[INFO] Uncorrectable Read Error Count: %llu\n",
            (unsigned long long)ext->uncorrectable_read_error_count);
    fprintf(out, "[INFO] Soft ECC Error Count: %llu\n",
            (unsigned long long)ext->soft_ecc_error_count);
    fprintf(out, "[INFO] End-to-End Correction Counts: detected %u, corrected %u\n",
            ext->e2e_detected_errors, ext->e2e_corrected_errors);
    fprintf(out, "[INFO] System Data %% Used: %u%%\n", (unsigned int)ext->system_data_pct_used);
    fprintf(out, "[INFO] Refresh Counts: %llu\n", (unsigned long long)ext->refresh_counts);
    fprintf(out, "[INFO] User Data Erase Counts: max %u, min %u\n",
            ext->user_data_erase_count_max, ext->user_data_erase_count_min);
    fprintf(out, "[INFO] Thermal Throttling: status %u (0=unthrottled, 1-3=throttle level), events %u\n",
            (unsigned int)ext->thermal_throttling_status,
            (unsigned int)ext->thermal_throttling_event_count);
    fprintf(out, "[INFO] PCIe Correctable Error Count: %llu\n",
            (unsigned long long)ext->pcie_correctable_error_count);
    fprintf(out, "[INFO] Incomplete Shutdowns: %u\n", ext->incomplete_shutdowns);
    fprintf(out, "[INFO] %% Free Blocks: %u%%\n", (unsigned int)ext->pct_free_blocks);
    if (ext->capacitor_health == 0xFFFFU)
    {
        fprintf(out, "[INFO] Capacitor Health: no PLP protection reported (FFFFh)\n");
    }
    else
    {
        fprintf(out, "[INFO] Capacitor Health: %u%%\n", (unsigned int)ext->capacitor_health);
    }
    fprintf(out, "[INFO] Unaligned I/O Count: %llu\n",
            (unsigned long long)ext->unaligned_io_count);
    fprintf(out, "[INFO] Security Version Number: %llu\n",
            (unsigned long long)ext->security_version_number);
    fprintf(out, "[INFO] Total NUSE: %llu LBA\n", (unsigned long long)ext->total_nuse);
    print_u128_line(out, "PLP Start Count", ext->plp_start_count);
    print_u128_bytes_line(out, "Endurance Estimate", ext->endurance_estimate_bytes);
    fprintf(out, "[INFO] PCIe Link Retraining Count: %llu\n",
            (unsigned long long)ext->pcie_link_retraining_count);
    fprintf(out, "[INFO] Power State Change Count: %llu\n",
            (unsigned long long)ext->power_state_change_count);
}

/* =====================================================================
 * Completion status decoding
 * ===================================================================== */

bool nvme_status_more(int status)
{
    return (((U32)status >> 13U) & 1U) != 0U;
}

bool nvme_status_dnr(int status)
{
    return (((U32)status >> 14U) & 1U) != 0U;
}

const char *nvme_sct_name(U8 sct)
{
    switch (sct)
    {
    case NVME_SCT_GENERIC:            return "Generic";
    case NVME_SCT_COMMAND_SPECIFIC:   return "Command Specific";
    case NVME_SCT_MEDIA_DATA_INTEGRITY: return "Media and Data Integrity";
    case NVME_SCT_PATH_RELATED:       return "Path Related";
    case 4U:                          return "Vendor Specific (SCT 4h)";
    case NVME_SCT_VENDOR_SPECIFIC:    return "Vendor Specific";
    default:                          return "Reserved SCT";
    }
}

static const char *sc_name_generic(U8 sc)
{
    switch (sc)
    {
    case 0x00U: return "Successful Completion";
    case 0x01U: return "Invalid Command Opcode";
    case 0x02U: return "Invalid Field in Command";
    case 0x03U: return "Command ID Conflict";
    case 0x04U: return "Data Transfer Error";
    case 0x05U: return "Commands Aborted due to Power Loss Notification";
    case 0x06U: return "Internal Error";
    case 0x07U: return "Command Abort Requested";
    case 0x08U: return "Command Aborted due to SQ Deletion";
    case 0x09U: return "Command Aborted due to Failed Fused Command";
    case 0x0AU: return "Command Aborted due to Missing Fused Command";
    case 0x0BU: return "Invalid Namespace or Format";
    case 0x0CU: return "Command Sequence Error";
    case 0x0DU: return "Invalid SGL Segment Descriptor";
    case 0x0EU: return "Invalid Number of SGL Descriptors";
    case 0x0FU: return "Data SGL Length Invalid";
    case 0x10U: return "Metadata SGL Length Invalid";
    case 0x11U: return "SGL Descriptor Type Invalid";
    case 0x12U: return "Invalid Use of Controller Memory Buffer";
    case 0x13U: return "PRP Offset Invalid";
    case 0x14U: return "Atomic Write Unit Exceeded";
    case 0x15U: return "Operation Denied";
    case 0x16U: return "SGL Offset Invalid";
    case 0x17U: return "Host Identifier Inconsistent Format";
    case 0x18U: return "Keep Alive Timer Expired";
    case 0x19U: return "Keep Alive Timeout Invalid";
    case 0x1AU: return "Command Aborted due to Preempt and Abort";
    case 0x1BU: return "Sanitize Failed";
    case 0x1CU: return "Sanitize In Progress";
    case 0x1DU: return "SGL Data Block Granularity Invalid";
    case 0x1EU: return "Command Not Supported for Queue in CMB";
    case 0x1FU: return "Namespace is Write Protected";
    case 0x20U: return "Command Interrupted";
    case 0x21U: return "Transient Transport Error";
    case 0x22U: return "Invalid Command for Namespace";
    case 0x23U: return "Command Prohibited By Command and Feature Lockdown";
    case 0x24U: return "Invalid Key Tag";
    default:    return "Reserved/Command-Set Specific Generic SC";
    }
}

static const char *sc_name_command_specific(U8 sc)
{
    switch (sc)
    {
    case 0x00U: return "Completion Queue Invalid";
    case 0x01U: return "Invalid Queue Identifier";
    case 0x02U: return "Invalid Queue Size";
    case 0x03U: return "Abort Command Limit Exceeded";
    case 0x05U: return "Asynchronous Event Request Limit Exceeded";
    case 0x06U: return "Invalid Firmware Slot";
    case 0x07U: return "Invalid Firmware Image";
    case 0x08U: return "Invalid Interrupt Vector";
    case 0x09U: return "Invalid Log Page";
    case 0x0AU: return "Invalid Format";
    case 0x0BU: return "Firmware Activation Requires Conventional Reset";
    case 0x0CU: return "Invalid Queue Deletion";
    case 0x0DU: return "Feature Identifier Not Saveable";
    case 0x0EU: return "Feature Not Changeable";
    case 0x0FU: return "Feature Not Namespace Specific";
    case 0x10U: return "Firmware Activation Requires NVM Subsystem Reset";
    case 0x11U: return "Firmware Activation Requires Controller Level Reset";
    case 0x12U: return "Firmware Activation Requires Maximum Time Violation";
    case 0x13U: return "Firmware Activation Prohibited";
    case 0x14U: return "Overlapping Range";
    case 0x15U: return "Namespace Insufficient Capacity";
    case 0x16U: return "Namespace Identifier Unavailable";
    case 0x17U: return "Namespace Already Attached";
    case 0x18U: return "Namespace Is Private";
    case 0x19U: return "Namespace Not Attached";
    case 0x1AU: return "Thin Provisioning Not Supported";
    case 0x1BU: return "Controller List Invalid";
    case 0x1CU: return "Device Self-test In Progress";
    case 0x1DU: return "Boot Partition Write Prohibited";
    case 0x1EU: return "Invalid Controller Identifier";
    case 0x1FU: return "Invalid Secondary Controller State";
    case 0x20U: return "Invalid Number of Controller Resources";
    case 0x21U: return "Invalid Resource Identifier";
    case 0x22U: return "Sanitize Prohibited While Persistent Memory Region Enabled";
    case 0x23U: return "ANA Group Identifier Invalid";
    case 0x24U: return "ANA Attach Failed";
    case 0x25U: return "Insufficient Capacity";
    case 0x26U: return "Namespace Attachment Limit Exceeded";
    case 0x80U: return "LBA Out of Range";
    case 0x81U: return "Capacity Exceeded";
    case 0x82U: return "Namespace Access Denied";
    case 0x83U: return "Namespace Not Ready";
    case 0x84U: return "Reservation Conflict";
    case 0x85U: return "Format In Progress";
    default:    return "Reserved Command Specific SC";
    }
}

static const char *sc_name_media(U8 sc)
{
    switch (sc)
    {
    case 0x80U: return "Write Fault";
    case 0x81U: return "Unrecovered Read Error";
    case 0x82U: return "End-to-End Guard Check Error";
    case 0x83U: return "End-to-End Application Tag Check Error";
    case 0x84U: return "End-to-End Reference Tag Check Error";
    case 0x85U: return "Compare Failure";
    case 0x86U: return "Access Denied";
    case 0x87U: return "Deallocated or Unwritten Logical Block";
    case 0x88U: return "End-to-End Storage Tag Check Error";
    default:    return "Reserved Media SC";
    }
}

static const char *sc_name_path(U8 sc)
{
    switch (sc)
    {
    case 0x00U: return "Internal Path Error";
    case 0x01U: return "Asymmetric Access Persistent Loss";
    case 0x02U: return "Asymmetric Access Inaccessible";
    case 0x03U: return "Asymmetric Access Transition";
    case 0x04U: return "Controller Pathing Error";
    case 0x05U: return "Host Pathing Error";
    case 0x06U: return "Command Aborted By Host";
    default:    return "Reserved Path SC";
    }
}

const char *nvme_sc_name(U8 sct, U8 sc)
{
    switch (sct)
    {
    case NVME_SCT_GENERIC:              return sc_name_generic(sc);
    case NVME_SCT_COMMAND_SPECIFIC:     return sc_name_command_specific(sc);
    case NVME_SCT_MEDIA_DATA_INTEGRITY: return sc_name_media(sc);
    case NVME_SCT_PATH_RELATED:         return sc_name_path(sc);
    case NVME_SCT_VENDOR_SPECIFIC:      return "Vendor Specific SC";
    default:                            return "Reserved SCT SC";
    }
}

int nvme_status_describe(int status, char *buf, size_t buf_len)
{
    int written;

    if (buf == NULL || buf_len == 0U || status < 0)
    {
        return -1;
    }
    written = snprintf(buf, buf_len, "%s / %s (SCT=%u SC=0x%02x%s%s)",
                       nvme_sct_name(nvme_status_sct(status)),
                       nvme_sc_name(nvme_status_sct(status),
                                    nvme_status_sc(status)),
                       (unsigned int)nvme_status_sct(status),
                       (unsigned int)nvme_status_sc(status),
                       nvme_status_more(status) ? " M" : "",
                       nvme_status_dnr(status) ? " DNR" : "");
    if (written < 0)
    {
        return -1;
    }
    return written;
}

/* =====================================================================
 * Identify Controller / Namespace
 * ===================================================================== */

int format_nvme_version(U32 ver, char *buf, size_t buf_len)
{
    int written;

    if (buf == NULL || buf_len == 0U)
    {
        return -1;
    }
    written = snprintf(buf, buf_len, "%u.%u.%u",
                       (unsigned int)((ver >> 16U) & 0xFFFFU),
                       (unsigned int)((ver >> 8U) & 0xFFU),
                       (unsigned int)(ver & 0xFFU));
    return (written < 0) ? -1 : written;
}

const char *nvme_controller_type_name(U8 cntrltype)
{
    switch (cntrltype)
    {
    case 0U: return "Not reported";
    case 1U: return "I/O controller";
    case 2U: return "Discovery controller";
    case 3U: return "Administrative controller";
    default: return "Reserved";
    }
}

int parse_identify_controller(const U8 *buf, size_t len,
                              struct identify_controller *out)
{
    unsigned int i;

    if (buf == NULL || out == NULL || len < IDENTIFY_CTRL_LEN)
    {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    out->vid = le16_from_bytes(&buf[0]);
    out->ssvid = le16_from_bytes(&buf[2]);
    copy_trimmed_ascii(out->sn, sizeof(out->sn), &buf[4], 20U);
    copy_trimmed_ascii(out->mn, sizeof(out->mn), &buf[24], 40U);
    copy_trimmed_ascii(out->fr, sizeof(out->fr), &buf[64], 8U);
    out->rab = buf[72];
    memcpy(out->ieee, &buf[73], 3U);
    out->cmic = buf[76];
    out->mdts = buf[77];
    out->cntlid = le16_from_bytes(&buf[78]);
    out->ver = le32_from_bytes(&buf[80]);
    out->rtd3r = le32_from_bytes(&buf[84]);
    out->rtd3e = le32_from_bytes(&buf[88]);
    out->oaes = le32_from_bytes(&buf[92]);
    out->ctratt = le32_from_bytes(&buf[96]);
    out->rrls = le16_from_bytes(&buf[100]);
    out->bpcap = buf[102];
    out->nssl = le32_from_bytes(&buf[104]);
    out->plsi = buf[108];
    out->cntrltype = buf[111];
    memcpy(out->fguid, &buf[112], 16U);
    out->crdt1 = le16_from_bytes(&buf[128]);
    out->crdt2 = le16_from_bytes(&buf[130]);
    out->crdt3 = le16_from_bytes(&buf[132]);
    out->nvmsr = le16_from_bytes(&buf[252]);
    out->vwci = buf[254];
    out->mec = buf[255];
    out->oacs = le16_from_bytes(&buf[256]);
    out->acl = buf[258];
    out->aerl = buf[259];
    out->frmw = buf[260];
    out->lpa = buf[261];
    out->elpe = buf[262];
    out->npss = buf[263];
    out->avscc = buf[264];
    out->apsta = buf[265];
    out->wctemp_kelvin = le16_from_bytes(&buf[266]);
    out->cctemp_kelvin = le16_from_bytes(&buf[268]);
    out->mtfa = le16_from_bytes(&buf[270]);
    out->hmpre = le32_from_bytes(&buf[272]);
    out->hmmin = le32_from_bytes(&buf[276]);
    out->tnvmcap = le128_from_bytes(&buf[280]);
    out->unvmcap = le128_from_bytes(&buf[296]);
    out->rpmbs = le32_from_bytes(&buf[312]);
    out->edstt = le16_from_bytes(&buf[316]);
    out->dsto = buf[318];
    out->fwug = buf[319];
    out->kas = le16_from_bytes(&buf[320]);
    out->hctma = le16_from_bytes(&buf[322]);
    out->mntmt_kelvin = le16_from_bytes(&buf[324]);
    out->mxtmt_kelvin = le16_from_bytes(&buf[326]);
    out->sanicap = le32_from_bytes(&buf[328]);
    out->hmminds = le32_from_bytes(&buf[332]);
    out->hmmaxd = le16_from_bytes(&buf[336]);
    out->nsetidmax = le16_from_bytes(&buf[338]);
    out->endgidmax = le16_from_bytes(&buf[340]);
    out->anatt = buf[342];
    out->anacap = buf[343];
    out->anagrpmax = le32_from_bytes(&buf[344]);
    out->nanagrpid = le32_from_bytes(&buf[348]);
    out->pels = le32_from_bytes(&buf[352]);
    out->domainid = le16_from_bytes(&buf[356]);
    out->megcap = le128_from_bytes(&buf[366]);
    out->sqes = buf[512];
    out->cqes = buf[513];
    out->maxcmd = le16_from_bytes(&buf[514]);
    out->nn = le32_from_bytes(&buf[516]);
    out->oncs = le16_from_bytes(&buf[520]);
    out->fuses = le16_from_bytes(&buf[522]);
    out->fna = buf[524];
    out->vwc = buf[525];
    out->awun = le16_from_bytes(&buf[526]);
    out->awupf = le16_from_bytes(&buf[528]);
    out->nvscc = buf[530];
    out->nwpc = buf[531];
    out->acwu = le16_from_bytes(&buf[532]);
    out->ocfs = le16_from_bytes(&buf[534]);
    out->sgls = le32_from_bytes(&buf[536]);
    out->mnan = le32_from_bytes(&buf[540]);
    copy_trimmed_ascii(out->subnqn, sizeof(out->subnqn), &buf[768], 256U);
    out->ioccsz = le32_from_bytes(&buf[1792]);
    out->iorcsz = le32_from_bytes(&buf[1796]);
    out->icdoff = le16_from_bytes(&buf[1800]);
    out->fcatt = buf[1802];
    out->msdbd = buf[1803];
    out->ofc = le16_from_bytes(&buf[1804]);
    for (i = 0U; i < 32U; i++)
    {
        const U8 *psd = &buf[2048U + i * 32U];

        out->ps_max_power[i] = le16_from_bytes(&psd[0]);
        out->ps_flags[i] = psd[3];
        out->ps_entry_latency_us[i] = le32_from_bytes(&psd[4]);
        out->ps_exit_latency_us[i] = le32_from_bytes(&psd[8]);
    }
    return 0;
}

static void print_kelvin_field(FILE *out, const char *label, U16 kelvin)
{
    if (kelvin == 0U)
    {
        fprintf(out, "[INFO] %s: not reported\n", label);
    }
    else
    {
        fprintf(out, "[INFO] %s: %d C (%u K)\n", label,
                (int)kelvin - 273, (unsigned int)kelvin);
    }
}

void print_identify_controller(FILE *out,
                               const struct identify_controller *ctrl,
                               bool verbose)
{
    char ver[32];
    unsigned int i;

    if (out == NULL || ctrl == NULL)
    {
        return;
    }
    fprintf(out, "[INFO] --- Identify Controller (CNS 01h) ---\n");
    fprintf(out, "[INFO] PCI Vendor ID: 0x%04x\n", (unsigned int)ctrl->vid);
    fprintf(out, "[INFO] PCI Subsystem Vendor ID: 0x%04x\n", (unsigned int)ctrl->ssvid);
    fprintf(out, "[INFO] Serial Number: %s\n", ctrl->sn);
    fprintf(out, "[INFO] Model Number: %s\n", ctrl->mn);
    fprintf(out, "[INFO] Firmware Revision: %s\n", ctrl->fr);
    format_nvme_version(ctrl->ver, ver, sizeof(ver));
    fprintf(out, "[INFO] NVMe Version: %s (raw 0x%08x)\n", ver, ctrl->ver);
    fprintf(out, "[INFO] Controller ID: %u\n", (unsigned int)ctrl->cntlid);
    fprintf(out, "[INFO] Controller Type: %u (%s)\n",
            (unsigned int)ctrl->cntrltype,
            nvme_controller_type_name(ctrl->cntrltype));
    fprintf(out, "[INFO] Number of Namespaces (NN): %u\n", ctrl->nn);
    print_u128_bytes_line(out, "Total NVM Capacity (TNVMCAP)", ctrl->tnvmcap);
    print_u128_bytes_line(out, "Unallocated NVM Capacity (UNVMCAP)", ctrl->unvmcap);
    print_kelvin_field(out, "Warning Composite Temperature Threshold (WCTEMP)",
                       ctrl->wctemp_kelvin);
    print_kelvin_field(out, "Critical Composite Temperature Threshold (CCTEMP)",
                       ctrl->cctemp_kelvin);
    if (!verbose)
    {
        return;
    }
    fprintf(out, "[INFO] RAB: %u, IEEE OUI: %02x%02x%02x, CMIC: 0x%02x, MDTS: %u\n",
            (unsigned int)ctrl->rab, ctrl->ieee[0], ctrl->ieee[1], ctrl->ieee[2],
            (unsigned int)ctrl->cmic, (unsigned int)ctrl->mdts);
    fprintf(out, "[INFO] RTD3 Resume/Entry Latency: %u / %u us\n",
            ctrl->rtd3r, ctrl->rtd3e);
    fprintf(out, "[INFO] OAES: 0x%08x, CTRATT: 0x%08x, RRLS: 0x%04x\n",
            ctrl->oaes, ctrl->ctratt, (unsigned int)ctrl->rrls);
    fprintf(out, "[INFO] BPCAP: 0x%02x, NSSL: %u us, PLSI: 0x%02x\n",
            (unsigned int)ctrl->bpcap, ctrl->nssl, (unsigned int)ctrl->plsi);
    fprintf(out, "[INFO] FGUID: ");
    for (i = 0U; i < 16U; i++)
    {
        fprintf(out, "%02x", (unsigned int)ctrl->fguid[i]);
    }
    fprintf(out, "\n");
    fprintf(out, "[INFO] CRDT1/2/3: %u / %u / %u (100 ms units)\n",
            (unsigned int)ctrl->crdt1, (unsigned int)ctrl->crdt2,
            (unsigned int)ctrl->crdt3);
    fprintf(out, "[INFO] NVMSR: 0x%04x, VWCI: 0x%02x, MEC: 0x%02x\n",
            (unsigned int)ctrl->nvmsr, (unsigned int)ctrl->vwci,
            (unsigned int)ctrl->mec);
    fprintf(out, "[INFO] OACS: 0x%04x, ACL: %u (limit %u), AERL: %u (limit %u)\n",
            (unsigned int)ctrl->oacs, (unsigned int)ctrl->acl,
            (unsigned int)ctrl->acl + 1U, (unsigned int)ctrl->aerl,
            (unsigned int)ctrl->aerl + 1U);
    fprintf(out, "[INFO] FRMW: 0x%02x (slots: %u), LPA: 0x%02x, ELPE: %u (entries %u)\n",
            (unsigned int)ctrl->frmw, ((unsigned int)ctrl->frmw & 0x07U) + 1U,
            (unsigned int)ctrl->lpa, (unsigned int)ctrl->elpe,
            (unsigned int)ctrl->elpe + 1U);
    fprintf(out, "[INFO] NPSS: %u (power states %u), AVSCC: 0x%02x, APSTA: 0x%02x\n",
            (unsigned int)ctrl->npss, (unsigned int)ctrl->npss + 1U,
            (unsigned int)ctrl->avscc, (unsigned int)ctrl->apsta);
    fprintf(out, "[INFO] MTFA: %u (100 ms units), HMPRE: %u, HMMIN: %u (4 KiB units)\n",
            (unsigned int)ctrl->mtfa, ctrl->hmpre, ctrl->hmmin);
    fprintf(out, "[INFO] RPMBS: 0x%08x, EDSTT: %u min, DSTO: 0x%02x, FWUG: %u\n",
            ctrl->rpmbs, (unsigned int)ctrl->edstt, (unsigned int)ctrl->dsto,
            (unsigned int)ctrl->fwug);
    fprintf(out, "[INFO] KAS: %u, HCTMA: 0x%04x\n",
            (unsigned int)ctrl->kas, (unsigned int)ctrl->hctma);
    print_kelvin_field(out, "Minimum Thermal Management Temperature (MNTMT)",
                       ctrl->mntmt_kelvin);
    print_kelvin_field(out, "Maximum Thermal Management Temperature (MXTMT)",
                       ctrl->mxtmt_kelvin);
    fprintf(out, "[INFO] SANICAP: 0x%08x (crypto erase %s, block erase %s, overwrite %s)\n",
            ctrl->sanicap,
            (ctrl->sanicap & 1U) ? "yes" : "no",
            (ctrl->sanicap & 2U) ? "yes" : "no",
            (ctrl->sanicap & 4U) ? "yes" : "no");
    fprintf(out, "[INFO] HMMINDS: %u, HMMAXD: %u, NSETIDMAX: %u, ENDGIDMAX: %u\n",
            ctrl->hmminds, (unsigned int)ctrl->hmmaxd,
            (unsigned int)ctrl->nsetidmax, (unsigned int)ctrl->endgidmax);
    fprintf(out, "[INFO] ANATT: %u s, ANACAP: 0x%02x, ANAGRPMAX: %u, NANAGRPID: %u\n",
            (unsigned int)ctrl->anatt, (unsigned int)ctrl->anacap,
            ctrl->anagrpmax, ctrl->nanagrpid);
    fprintf(out, "[INFO] PELS: %u (64 KiB units), Domain ID: %u\n",
            ctrl->pels, (unsigned int)ctrl->domainid);
    print_u128_bytes_line(out, "Max Endurance Group Capacity (MEGCAP)", ctrl->megcap);
    fprintf(out, "[INFO] SQES: 0x%02x, CQES: 0x%02x, MAXCMD: %u\n",
            (unsigned int)ctrl->sqes, (unsigned int)ctrl->cqes, ctrl->maxcmd);
    fprintf(out, "[INFO] ONCS: 0x%04x, FUSES: 0x%04x, FNA: 0x%02x, VWC: 0x%02x\n",
            (unsigned int)ctrl->oncs, (unsigned int)ctrl->fuses,
            (unsigned int)ctrl->fna, (unsigned int)ctrl->vwc);
    fprintf(out, "[INFO] AWUN: %u, AWUPF: %u, ACWU: %u (zero-based LBAs)\n",
            (unsigned int)ctrl->awun, (unsigned int)ctrl->awupf,
            (unsigned int)ctrl->acwu);
    fprintf(out, "[INFO] NVSCC: 0x%02x, NWPC: 0x%02x, OCFS: 0x%04x\n",
            (unsigned int)ctrl->nvscc, (unsigned int)ctrl->nwpc,
            (unsigned int)ctrl->ocfs);
    fprintf(out, "[INFO] SGLS: 0x%08x, MNAN: %u\n", ctrl->sgls, ctrl->mnan);
    fprintf(out, "[INFO] SUBNQN: %s\n", ctrl->subnqn);
    fprintf(out, "[INFO] IOCCSZ: %u, IORCSZ: %u, ICDOFF: %u, FCATT: 0x%02x, MSDBD: %u, OFC: 0x%04x\n",
            ctrl->ioccsz, ctrl->iorcsz, (unsigned int)ctrl->icdoff,
            (unsigned int)ctrl->fcatt, (unsigned int)ctrl->msdbd,
            (unsigned int)ctrl->ofc);
    for (i = 0U; i < 32U && i <= (unsigned int)ctrl->npss; i++)
    {
        fprintf(out, "[INFO] Power State %u: max power %u, flags 0x%02x, entry %u us, exit %u us\n",
                i, (unsigned int)ctrl->ps_max_power[i],
                (unsigned int)ctrl->ps_flags[i],
                ctrl->ps_entry_latency_us[i], ctrl->ps_exit_latency_us[i]);
    }
}

int parse_identify_namespace(const U8 *buf, size_t len,
                             struct identify_namespace *out)
{
    U32 count;
    U32 i;
    U32 index;

    if (buf == NULL || out == NULL || len < IDENTIFY_NS_LEN)
    {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    out->nsze = le64_from_bytes(&buf[0]);
    out->ncap = le64_from_bytes(&buf[8]);
    out->nuse = le64_from_bytes(&buf[16]);
    out->nsfeat = buf[24];
    out->nlbaf = buf[25];
    out->flbas = buf[26];
    out->mc = buf[27];
    out->dpc = buf[28];
    out->dps = buf[29];
    out->nmic = buf[30];
    out->rescap = buf[31];
    out->fpi = buf[32];
    out->dlfeat = buf[33];
    out->nawun = le16_from_bytes(&buf[34]);
    out->nawupf = le16_from_bytes(&buf[36]);
    out->nacwu = le16_from_bytes(&buf[38]);
    out->nabsn = le16_from_bytes(&buf[40]);
    out->nabo = le16_from_bytes(&buf[42]);
    out->nabspf = le16_from_bytes(&buf[44]);
    out->noiob = le16_from_bytes(&buf[46]);
    out->nvmcap = le128_from_bytes(&buf[48]);
    out->npwg = le16_from_bytes(&buf[64]);
    out->npwa = le16_from_bytes(&buf[66]);
    out->npdg = le16_from_bytes(&buf[68]);
    out->npda = le16_from_bytes(&buf[70]);
    out->nows = le16_from_bytes(&buf[72]);
    out->mssrl = le16_from_bytes(&buf[74]);
    out->mcl = le32_from_bytes(&buf[76]);
    out->msrc = buf[80];
    out->anagrpid = le32_from_bytes(&buf[92]);
    out->nsattr = buf[99];
    out->nsetid = le16_from_bytes(&buf[100]);
    out->endgid = le16_from_bytes(&buf[102]);
    memcpy(out->nguid, &buf[104], 16U);
    memcpy(out->eui64, &buf[120], 8U);

    count = (U32)out->nlbaf + 1U;
    if (count > IDENTIFY_NS_MAX_LBAF)
    {
        count = IDENTIFY_NS_MAX_LBAF;
    }
    out->lbaf_count = count;
    for (i = 0U; i < count; i++)
    {
        const U8 *entry = &buf[128U + i * 4U];

        out->lbaf[i].metadata_size = le16_from_bytes(&entry[0]);
        out->lbaf[i].lbads = entry[2];
        out->lbaf[i].relative_performance = (U8)(entry[3] & 0x03U);
    }
    index = (U32)(out->flbas & 0x0FU);
    if ((U32)out->nlbaf >= 16U)
    {
        index |= ((U32)((out->flbas >> 5U) & 0x03U)) << 4U;
    }
    out->active_lbaf_index = index;
    out->metadata_in_extended_lba = ((out->flbas >> 4U) & 1U) != 0U;
    if (index < count)
    {
        U8 lbads = out->lbaf[index].lbads;

        out->lba_size_bytes = (lbads >= 9U && lbads <= 63U)
                                  ? ((U64)1U << lbads)
                                  : 0U;
    }
    return 0;
}

void print_identify_namespace(FILE *out, U32 nsid,
                              const struct identify_namespace *ns,
                              bool verbose)
{
    U32 i;

    if (out == NULL || ns == NULL)
    {
        return;
    }
    fprintf(out, "[INFO] --- Identify Namespace (NSID %u) ---\n", nsid);
    fprintf(out, "[INFO] Namespace Size (NSZE): %llu LBA\n",
            (unsigned long long)ns->nsze);
    fprintf(out, "[INFO] Namespace Capacity (NCAP): %llu LBA\n",
            (unsigned long long)ns->ncap);
    fprintf(out, "[INFO] Namespace Utilization (NUSE): %llu LBA\n",
            (unsigned long long)ns->nuse);
    if (ns->lba_size_bytes > 0U)
    {
        fprintf(out, "[INFO] LBA size: %llu bytes (LBAF %u)\n",
                (unsigned long long)ns->lba_size_bytes, ns->active_lbaf_index);
        print_u128_bytes_line(out, "Namespace capacity (NSZE x LBA size)",
                              (u128_t)ns->nsze * (u128_t)ns->lba_size_bytes);
    }
    else
    {
        fprintf(out, "[INFO] LBA size: unknown (active LBADS out of plausible range)\n");
    }
    print_u128_bytes_line(out, "NVM Capacity (NVMCAP)", ns->nvmcap);
    if (!verbose)
    {
        return;
    }
    fprintf(out, "[INFO] NSFEAT: 0x%02x, NLBAF: %u (formats %u), FLBAS: 0x%02x\n",
            (unsigned int)ns->nsfeat, (unsigned int)ns->nlbaf,
            (unsigned int)ns->nlbaf + 1U, (unsigned int)ns->flbas);
    fprintf(out, "[INFO] MC: 0x%02x, DPC: 0x%02x, DPS: 0x%02x, NMIC: 0x%02x\n",
            (unsigned int)ns->mc, (unsigned int)ns->dpc,
            (unsigned int)ns->dps, (unsigned int)ns->nmic);
    fprintf(out, "[INFO] RESCAP: 0x%02x, FPI: 0x%02x, DLFEAT: 0x%02x\n",
            (unsigned int)ns->rescap, (unsigned int)ns->fpi,
            (unsigned int)ns->dlfeat);
    fprintf(out, "[INFO] NAWUN: %u, NAWUPF: %u, NACWU: %u (zero-based LBAs)\n",
            (unsigned int)ns->nawun, (unsigned int)ns->nawupf,
            (unsigned int)ns->nacwu);
    fprintf(out, "[INFO] NABSN: %u, NABO: %u, NABSPF: %u, NOIOB: %u\n",
            (unsigned int)ns->nabsn, (unsigned int)ns->nabo,
            (unsigned int)ns->nabspf, (unsigned int)ns->noiob);
    fprintf(out, "[INFO] NPWG: %u, NPWA: %u, NPDG: %u, NPDA: %u, NOWS: %u\n",
            (unsigned int)ns->npwg, (unsigned int)ns->npwa,
            (unsigned int)ns->npdg, (unsigned int)ns->npda,
            (unsigned int)ns->nows);
    fprintf(out, "[INFO] MSSRL: %u, MCL: %u, MSRC: %u\n",
            (unsigned int)ns->mssrl, ns->mcl, (unsigned int)ns->msrc);
    fprintf(out, "[INFO] ANAGRPID: %u, NSATTR: 0x%02x, NSETID: %u, ENDGID: %u\n",
            ns->anagrpid, (unsigned int)ns->nsattr,
            (unsigned int)ns->nsetid, (unsigned int)ns->endgid);
    fprintf(out, "[INFO] NGUID: ");
    for (i = 0U; i < 16U; i++)
    {
        fprintf(out, "%02x", (unsigned int)ns->nguid[i]);
    }
    fprintf(out, "\n[INFO] EUI64: ");
    for (i = 0U; i < 8U; i++)
    {
        fprintf(out, "%02x", (unsigned int)ns->eui64[i]);
    }
    fprintf(out, "\n");
    for (i = 0U; i < ns->lbaf_count; i++)
    {
        fprintf(out, "[INFO] LBAF %u%s: MS %u bytes, LBADS %u (LBA %llu bytes), RP %u\n",
                i, (i == ns->active_lbaf_index) ? " (active)" : "",
                (unsigned int)ns->lbaf[i].metadata_size,
                (unsigned int)ns->lbaf[i].lbads,
                (ns->lbaf[i].lbads <= 63U)
                    ? (unsigned long long)((U64)1U << ns->lbaf[i].lbads)
                    : 0ULL,
                (unsigned int)ns->lbaf[i].relative_performance);
    }
    fprintf(out, "[INFO] Metadata in extended LBA: %s\n",
            ns->metadata_in_extended_lba ? "yes" : "no");
}

/* =====================================================================
 * CNS list variants and Supported Log Pages
 * ===================================================================== */

int parse_nsid_list(const U8 *buf, size_t len, U32 *out, size_t max_out)
{
    size_t i;
    size_t count = 0U;
    size_t slots;

    if (buf == NULL || out == NULL)
    {
        return -1;
    }
    slots = len / 4U;
    if (slots > NSID_LIST_MAX)
    {
        slots = NSID_LIST_MAX;
    }
    for (i = 0U; i < slots; i++)
    {
        U32 nsid = le32_from_bytes(&buf[i * 4U]);

        if (nsid == 0U)
        {
            break;
        }
        if (count < max_out)
        {
            out[count] = nsid;
        }
        count++;
    }
    return (int)((count < max_out) ? count : max_out);
}

const char *ns_descriptor_type_name(U8 nid_type)
{
    switch (nid_type)
    {
    case 1U: return "EUI64";
    case 2U: return "NGUID";
    case 3U: return "UUID";
    case 4U: return "CSI";
    default: return "Reserved/Unknown";
    }
}

int parse_ns_descriptors(const U8 *buf, size_t len,
                         struct ns_descriptor *out, size_t max_out)
{
    size_t offset = 0U;
    size_t count = 0U;

    if (buf == NULL || out == NULL)
    {
        return -1;
    }
    while (offset + 4U <= len && count < max_out)
    {
        U8 type = buf[offset];
        U8 nid_len = buf[offset + 1U];

        if (type == 0U)
        {
            break;
        }
        if (offset + 4U + nid_len > len)
        {
            break;
        }
        memset(&out[count], 0, sizeof(out[count]));
        out[count].nid_type = type;
        out[count].nid_length = nid_len;
        memcpy(out[count].nid, &buf[offset + 4U],
               (nid_len <= 16U) ? nid_len : 16U);
        count++;
        offset += 4U + nid_len;
    }
    return (int)count;
}

int parse_uuid_list(const U8 *buf, size_t len,
                    struct uuid_entry *out, size_t max_out)
{
    size_t i;
    size_t count = 0U;
    size_t slots = len / 32U;

    if (buf == NULL || out == NULL)
    {
        return -1;
    }
    if (slots > UUID_LIST_MAX)
    {
        slots = UUID_LIST_MAX;
    }
    for (i = 0U; i < slots && count < max_out; i++)
    {
        unsigned int j;
        bool any = false;

        memcpy(out[count].uuid, &buf[i * 32U], 16U);
        for (j = 0U; j < 16U; j++)
        {
            if (out[count].uuid[j] != 0U)
            {
                any = true;
            }
        }
        out[count].present = any;
        count++;
    }
    return (int)count;
}

int parse_supported_log_pages(const U8 *buf, size_t len,
                              struct supported_log_pages *out)
{
    unsigned int i;

    if (buf == NULL || out == NULL || len < SUPPORTED_LOG_PAGES_LEN)
    {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    for (i = 0U; i < 256U; i++)
    {
        U32 entry = le32_from_bytes(&buf[i * 4U]);

        out->supported[i] = (entry & 1U) != 0U;
        out->io_command_set_specific[i] = (entry & 2U) != 0U;
        if (out->supported[i])
        {
            out->supported_count++;
        }
    }
    return 0;
}

void print_supported_log_pages(FILE *out,
                               const struct supported_log_pages *pages)
{
    unsigned int i;

    if (out == NULL || pages == NULL)
    {
        return;
    }
    fprintf(out, "[INFO] --- Supported Log Pages (LID 00h): %u supported ---\n",
            pages->supported_count);
    for (i = 0U; i < 256U; i++)
    {
        if (pages->supported[i])
        {
            fprintf(out, "[INFO] LID 0x%02x supported%s\n", i,
                    pages->io_command_set_specific[i]
                        ? " (I/O command set specific)"
                        : "");
        }
    }
}

/* =====================================================================
 * Error Information, Firmware Slot, Changed NS, Commands Supported
 * ===================================================================== */

int parse_error_info_log(const U8 *buf, size_t len,
                         struct error_info_log *out)
{
    size_t slots;
    size_t i;

    if (buf == NULL || out == NULL)
    {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    slots = len / ERROR_INFO_ENTRY_LEN;
    out->slots_scanned = (U32)slots;
    for (i = 0U; i < slots; i++)
    {
        const U8 *entry = &buf[i * ERROR_INFO_ENTRY_LEN];
        struct error_info_entry parsed;

        memset(&parsed, 0, sizeof(parsed));
        parsed.error_count = le64_from_bytes(&entry[0]);
        if (parsed.error_count == 0U)
        {
            continue;
        }
        parsed.sqid = le16_from_bytes(&entry[8]);
        parsed.cmdid = le16_from_bytes(&entry[10]);
        parsed.status_field = le16_from_bytes(&entry[12]);
        parsed.phase_tag = (parsed.status_field & 1U) != 0U;
        parsed.sc = (U8)((parsed.status_field >> 1U) & 0xFFU);
        parsed.sct = (U8)((parsed.status_field >> 9U) & 0x07U);
        parsed.more = ((parsed.status_field >> 14U) & 1U) != 0U;
        parsed.dnr = ((parsed.status_field >> 15U) & 1U) != 0U;
        parsed.parm_error_location = le16_from_bytes(&entry[14]);
        parsed.lba = le64_from_bytes(&entry[16]);
        parsed.nsid = le32_from_bytes(&entry[24]);
        parsed.vendor_specific = entry[28];
        parsed.command_specific = le64_from_bytes(&entry[32]);
        if (parsed.error_count > out->newest_error_count)
        {
            out->newest_error_count = parsed.error_count;
        }
        if (out->entry_count < ERROR_INFO_MAX_ENTRIES)
        {
            out->entries[out->entry_count] = parsed;
            out->entry_count++;
        }
    }
    return 0;
}

void print_error_info_log(FILE *out, const struct error_info_log *log)
{
    U32 i;

    if (out == NULL || log == NULL)
    {
        return;
    }
    fprintf(out, "[INFO] --- Error Information Log (LID 01h): %u entries in %u slots ---\n",
            log->entry_count, log->slots_scanned);
    for (i = 0U; i < log->entry_count; i++)
    {
        const struct error_info_entry *e = &log->entries[i];

        fprintf(out,
                "[INFO] Error #%llu: SQID %u CID %u %s / %s (SCT=%u SC=0x%02x%s%s), PEL byte %u bit %u, LBA %llu, NSID %u, CSI 0x%llx\n",
                (unsigned long long)e->error_count,
                (unsigned int)e->sqid, (unsigned int)e->cmdid,
                nvme_sct_name(e->sct), nvme_sc_name(e->sct, e->sc),
                (unsigned int)e->sct, (unsigned int)e->sc,
                e->more ? " M" : "", e->dnr ? " DNR" : "",
                (unsigned int)((e->parm_error_location >> 8U) & 0xFFU),
                (unsigned int)(e->parm_error_location & 0x07U),
                (unsigned long long)e->lba, e->nsid,
                (unsigned long long)e->command_specific);
    }
}

int parse_fw_slot_info(const U8 *buf, size_t len, struct fw_slot_info *out)
{
    unsigned int i;

    if (buf == NULL || out == NULL || len < FW_SLOT_INFO_LEN)
    {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    out->active_slot = (U8)(buf[0] & 0x07U);
    out->next_slot = (U8)((buf[0] >> 4U) & 0x07U);
    for (i = 0U; i < 7U; i++)
    {
        const U8 *frs = &buf[8U + i * 8U];
        unsigned int j;
        bool any = false;

        copy_trimmed_ascii(out->revision[i], sizeof(out->revision[i]), frs, 8U);
        for (j = 0U; j < 8U; j++)
        {
            if (frs[j] != 0U && frs[j] != ' ')
            {
                any = true;
            }
        }
        out->slot_populated[i] = any;
    }
    return 0;
}

void print_fw_slot_info(FILE *out, const struct fw_slot_info *info)
{
    unsigned int i;

    if (out == NULL || info == NULL)
    {
        return;
    }
    fprintf(out, "[INFO] --- Firmware Slot Information (LID 03h) ---\n");
    fprintf(out, "[INFO] Active firmware slot: %u, next active slot: %u\n",
            (unsigned int)info->active_slot, (unsigned int)info->next_slot);
    for (i = 0U; i < 7U; i++)
    {
        fprintf(out, "[INFO] Firmware slot %u: %s%s%s\n", i + 1U,
                info->slot_populated[i] ? info->revision[i] : "(empty)",
                (info->active_slot == i + 1U) ? " [active]" : "",
                (info->next_slot == i + 1U) ? " [next]" : "");
    }
}

int parse_changed_ns_list(const U8 *buf, size_t len, U32 *out,
                          size_t max_out, bool *overflow)
{
    size_t i;
    size_t count = 0U;
    size_t slots;

    if (buf == NULL || out == NULL)
    {
        return -1;
    }
    if (overflow != NULL)
    {
        *overflow = false;
    }
    slots = len / 4U;
    if (slots > NSID_LIST_MAX)
    {
        slots = NSID_LIST_MAX;
    }
    for (i = 0U; i < slots; i++)
    {
        U32 nsid = le32_from_bytes(&buf[i * 4U]);

        if (nsid == 0U)
        {
            break;
        }
        if (nsid == 0xFFFFFFFFU)
        {
            if (overflow != NULL)
            {
                *overflow = true;
            }
            continue;
        }
        if (count < max_out)
        {
            out[count] = nsid;
        }
        count++;
    }
    return (int)((count < max_out) ? count : max_out);
}

int parse_commands_supported(const U8 *buf, size_t len,
                             struct commands_supported *out)
{
    unsigned int i;

    if (buf == NULL || out == NULL || len < CMD_SUPPORTED_LEN)
    {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    for (i = 0U; i < 256U; i++)
    {
        out->admin_effects[i] = le32_from_bytes(&buf[i * 4U]);
        out->io_effects[i] = le32_from_bytes(&buf[1024U + i * 4U]);
        if ((out->admin_effects[i] & CMD_EFFECT_CSUPP) != 0U)
        {
            out->admin_supported_count++;
        }
        if ((out->io_effects[i] & CMD_EFFECT_CSUPP) != 0U)
        {
            out->io_supported_count++;
        }
    }
    return 0;
}

bool commands_supported_admin(const struct commands_supported *cmds, U8 opcode)
{
    if (cmds == NULL)
    {
        return false;
    }
    return (cmds->admin_effects[opcode] & CMD_EFFECT_CSUPP) != 0U;
}

bool commands_supported_io(const struct commands_supported *cmds, U8 opcode)
{
    if (cmds == NULL)
    {
        return false;
    }
    return (cmds->io_effects[opcode] & CMD_EFFECT_CSUPP) != 0U;
}

void print_commands_supported(FILE *out,
                              const struct commands_supported *cmds,
                              bool verbose)
{
    unsigned int i;

    if (out == NULL || cmds == NULL)
    {
        return;
    }
    fprintf(out, "[INFO] --- Commands Supported and Effects (LID 05h) ---\n");
    fprintf(out, "[INFO] Admin commands supported: %u, I/O commands supported: %u\n",
            cmds->admin_supported_count, cmds->io_supported_count);
    if (!verbose)
    {
        return;
    }
    for (i = 0U; i < 256U; i++)
    {
        if ((cmds->admin_effects[i] & CMD_EFFECT_CSUPP) != 0U)
        {
            fprintf(out, "[INFO] Admin opcode 0x%02x supported (effects 0x%08x)\n",
                    i, cmds->admin_effects[i]);
        }
    }
    for (i = 0U; i < 256U; i++)
    {
        if ((cmds->io_effects[i] & CMD_EFFECT_CSUPP) != 0U)
        {
            fprintf(out, "[INFO] I/O opcode 0x%02x supported (effects 0x%08x)\n",
                    i, cmds->io_effects[i]);
        }
    }
}

int parse_supported_entries(const U8 *buf, size_t len,
                            struct supported_entries *out)
{
    unsigned int i;

    if (buf == NULL || out == NULL || len < 1024U)
    {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    for (i = 0U; i < 256U; i++)
    {
        out->raw[i] = le32_from_bytes(&buf[i * 4U]);
        if ((out->raw[i] & 1U) != 0U)
        {
            out->supported_count++;
        }
    }
    return 0;
}

bool supported_entries_has(const struct supported_entries *entries, U8 id)
{
    if (entries == NULL)
    {
        return false;
    }
    return (entries->raw[id] & 1U) != 0U;
}

/* =====================================================================
 * Self-test, Telemetry, Endurance Group, Predictable Latency
 * ===================================================================== */

const char *self_test_result_name(U8 result_code)
{
    switch (result_code)
    {
    case 0U:  return "Completed without error";
    case 1U:  return "Aborted by a Device Self-test command";
    case 2U:  return "Aborted by a Controller Level Reset";
    case 3U:  return "Aborted due to a removal of a namespace";
    case 4U:  return "Aborted due to the processing of a Format NVM command";
    case 5U:  return "A fatal error or unknown test error occurred";
    case 6U:  return "Completed with a segment that failed";
    case 7U:  return "Completed with one or more failed segments";
    case 8U:  return "Aborted for unknown reason";
    case 9U:  return "Aborted due to sanitize operation";
    case 15U: return "Test in progress (entry not yet valid)";
    default:  return "Reserved result code";
    }
}

int parse_device_self_test(const U8 *buf, size_t len,
                           struct device_self_test_log *out)
{
    unsigned int i;

    if (buf == NULL || out == NULL || len < DEVICE_SELF_TEST_LEN)
    {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    out->current_operation = (U8)(buf[0] & 0x0FU);
    out->completion_pct = (U8)(buf[1] & 0x7FU);
    for (i = 0U; i < SELF_TEST_MAX_RESULTS; i++)
    {
        const U8 *entry = &buf[4U + i * 28U];
        struct self_test_result *r = &out->results[i];

        r->result_code = (U8)(entry[0] & 0x0FU);
        r->test_code = (U8)((entry[0] >> 4U) & 0x0FU);
        r->segment_number = entry[1];
        r->valid_diag_info = entry[2];
        r->power_on_hours = le64_from_bytes(&entry[4]);
        r->nsid = le32_from_bytes(&entry[12]);
        r->failing_lba = le64_from_bytes(&entry[16]);
        r->status_code_type = (U8)(entry[24] & 0x07U);
        r->status_code = entry[25];
        r->vendor_specific = le16_from_bytes(&entry[26]);
        r->populated = (r->test_code != 0U);
        if (r->populated)
        {
            out->result_count++;
        }
    }
    return 0;
}

void print_device_self_test(FILE *out,
                            const struct device_self_test_log *log)
{
    unsigned int i;

    if (out == NULL || log == NULL)
    {
        return;
    }
    fprintf(out, "[INFO] --- Device Self-test Log (LID 06h) ---\n");
    if (log->current_operation == 0U)
    {
        fprintf(out, "[INFO] No self-test in progress\n");
    }
    else
    {
        fprintf(out, "[INFO] Self-test in progress: operation %u, %u%% complete\n",
                (unsigned int)log->current_operation,
                (unsigned int)log->completion_pct);
    }
    fprintf(out, "[INFO] Recorded self-test results: %u\n", log->result_count);
    for (i = 0U; i < SELF_TEST_MAX_RESULTS; i++)
    {
        const struct self_test_result *r = &log->results[i];

        if (!r->populated)
        {
            continue;
        }
        fprintf(out,
                "[INFO] Result %u: %s test, %s (segment %u, POH %llu, NSID %u, failing LBA %llu)\n",
                i, (r->test_code == 1U) ? "short" :
                   (r->test_code == 2U) ? "extended" : "vendor",
                self_test_result_name(r->result_code),
                (unsigned int)r->segment_number,
                (unsigned long long)r->power_on_hours, r->nsid,
                (unsigned long long)r->failing_lba);
    }
}

int parse_telemetry_header(const U8 *buf, size_t len,
                           struct telemetry_header *out)
{
    if (buf == NULL || out == NULL || len < TELEMETRY_HEADER_LEN)
    {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    out->lid = buf[0];
    memcpy(out->ieee, &buf[5], 3U);
    out->data_area1_last_block = le16_from_bytes(&buf[8]);
    out->data_area2_last_block = le16_from_bytes(&buf[10]);
    out->data_area3_last_block = le16_from_bytes(&buf[12]);
    out->data_area4_last_block = le32_from_bytes(&buf[16]);
    out->generation_number = le16_from_bytes(&buf[382]);
    return 0;
}

void print_telemetry_header(FILE *out, const struct telemetry_header *hdr)
{
    if (out == NULL || hdr == NULL)
    {
        return;
    }
    fprintf(out, "[INFO] --- Telemetry Host-Initiated Header (LID 07h) ---\n");
    fprintf(out, "[INFO] Log Identifier: 0x%02x, IEEE OUI: %02x%02x%02x\n",
            (unsigned int)hdr->lid, hdr->ieee[0], hdr->ieee[1], hdr->ieee[2]);
    fprintf(out, "[INFO] Data Area last blocks: DA1 %u, DA2 %u, DA3 %u, DA4 %u\n",
            (unsigned int)hdr->data_area1_last_block,
            (unsigned int)hdr->data_area2_last_block,
            (unsigned int)hdr->data_area3_last_block,
            hdr->data_area4_last_block);
    fprintf(out, "[INFO] Telemetry Generation Number: %u\n",
            (unsigned int)hdr->generation_number);
    fprintf(out, "[INFO] Telemetry data areas are vendor-defined and are not decoded\n");
}

int parse_endurance_group_info(const U8 *buf, size_t len,
                               struct endurance_group_info *out)
{
    if (buf == NULL || out == NULL || len < ENDURANCE_GROUP_INFO_LEN)
    {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    out->critical_warning_summary = buf[0];
    out->endurance_group_id = le16_from_bytes(&buf[3]);
    out->available_spare_pct = buf[5];
    out->available_spare_threshold = buf[6];
    out->percentage_used = buf[7];
    out->endurance_estimate = le128_from_bytes(&buf[32]);
    out->data_units_read = le128_from_bytes(&buf[48]);
    out->data_units_written = le128_from_bytes(&buf[64]);
    out->media_units_written = le128_from_bytes(&buf[80]);
    out->host_read_commands = le128_from_bytes(&buf[96]);
    out->host_write_commands = le128_from_bytes(&buf[112]);
    out->media_errors = le128_from_bytes(&buf[128]);
    out->num_error_log_entries = le128_from_bytes(&buf[144]);
    return 0;
}

void print_endurance_group_info(FILE *out,
                                const struct endurance_group_info *info)
{
    if (out == NULL || info == NULL)
    {
        return;
    }
    fprintf(out, "[INFO] --- Endurance Group Information (LID 09h) ---\n");
    fprintf(out, "[INFO] Endurance Group ID: %u, Critical Warning Summary: 0x%02x\n",
            (unsigned int)info->endurance_group_id,
            (unsigned int)info->critical_warning_summary);
    fprintf(out, "[INFO] Available Spare: %u%% (threshold %u%%), Percentage Used: %u%%\n",
            (unsigned int)info->available_spare_pct,
            (unsigned int)info->available_spare_threshold,
            (unsigned int)info->percentage_used);
    print_u128_bytes_line(out, "Endurance Estimate (units x 512000)",
                          smart_data_units_to_bytes(info->endurance_estimate));
    print_u128_bytes_line(out, "Data Written (units x 512000)",
                          smart_data_units_to_bytes(info->data_units_written));
    print_u128_bytes_line(out, "Media Units Written (units x 512000)",
                          smart_data_units_to_bytes(info->media_units_written));
    print_u128_line(out, "Media and Data Integrity Errors", info->media_errors);
    print_u128_line(out, "Number of Error Information Log Entries",
                    info->num_error_log_entries);
}

int parse_predictable_latency(const U8 *buf, size_t len,
                              struct predictable_latency *out)
{
    if (buf == NULL || out == NULL || len < PREDICTABLE_LATENCY_MIN_LEN)
    {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    out->status = buf[0];
    out->event_type = buf[1];
    out->dtwin_reads_threshold = le64_from_bytes(&buf[4]);
    out->dtwin_writes_threshold = le64_from_bytes(&buf[12]);
    out->dtwin_time_threshold = le64_from_bytes(&buf[20]);
    out->ndwin_time_threshold_min = le64_from_bytes(&buf[28]);
    out->ndwin_time_threshold_high = le64_from_bytes(&buf[36]);
    return 0;
}

/* =====================================================================
 * ANA, LBA Status, EG Event Aggregate, Media Unit, Capacity
 * Config, Lockdown, Sanitize Status
 * ===================================================================== */

const char *ana_state_name(U8 state)
{
    switch (state)
    {
    case 1U:  return "ANA Optimized";
    case 2U:  return "ANA Non-Optimized";
    case 3U:  return "ANA Inaccessible";
    case 4U:  return "ANA Persistent Loss";
    case 15U: return "ANA Change";
    default:  return "Reserved ANA state";
    }
}

int parse_ana_log(const U8 *buf, size_t len, struct ana_log *out)
{
    size_t offset = 16U;
    U32 g;

    if (buf == NULL || out == NULL || len < 16U)
    {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    out->change_count = le64_from_bytes(&buf[0]);
    out->group_count = le16_from_bytes(&buf[8]);
    for (g = 0U; g < (U32)out->group_count; g++)
    {
        struct ana_group *group;
        U32 n;

        if (g >= ANA_MAX_GROUPS)
        {
            out->truncated = true;
            break;
        }
        if (offset + 32U > len)
        {
            out->truncated = true;
            break;
        }
        group = &out->groups[out->groups_stored];
        memset(group, 0, sizeof(*group));
        group->group_id = le32_from_bytes(&buf[offset]);
        group->nsid_count = le32_from_bytes(&buf[offset + 4U]);
        group->change_count = le64_from_bytes(&buf[offset + 8U]);
        group->ana_state = buf[offset + 16U];
        offset += 32U;
        for (n = 0U; n < group->nsid_count; n++)
        {
            if (offset + 4U > len)
            {
                group->truncated = true;
                out->truncated = true;
                break;
            }
            if (group->nsids_stored < ANA_MAX_NSIDS_PER_GROUP)
            {
                group->nsids[group->nsids_stored] =
                    le32_from_bytes(&buf[offset]);
                group->nsids_stored++;
            }
            offset += 4U;
        }
        out->groups_stored++;
        if (group->truncated)
        {
            break;
        }
    }
    return 0;
}

void print_ana_log(FILE *out, const struct ana_log *log)
{
    U32 g;
    U32 n;

    if (out == NULL || log == NULL)
    {
        return;
    }
    fprintf(out, "[INFO] --- Asymmetric Namespace Access Log (LID 0Ch) ---\n");
    fprintf(out, "[INFO] Change Count: %llu, ANA groups reported: %u\n",
            (unsigned long long)log->change_count,
            (unsigned int)log->group_count);
    for (g = 0U; g < log->groups_stored; g++)
    {
        const struct ana_group *group = &log->groups[g];

        fprintf(out, "[INFO] ANA Group %u: %s, %u namespaces\n",
                group->group_id, ana_state_name(group->ana_state),
                group->nsid_count);
        for (n = 0U; n < group->nsids_stored; n++)
        {
            fprintf(out, "[INFO]   NSID %u\n", group->nsids[n]);
        }
    }
    if (log->truncated)
    {
        fprintf(out, "[WARN] ANA log truncated: buffer ended inside a group descriptor\n");
    }
}

int parse_lba_status_log(const U8 *buf, size_t len,
                         struct lba_status_log *out)
{
    U32 i;
    size_t offset = 16U;

    if (buf == NULL || out == NULL || len < 16U)
    {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    out->log_update_counter = le32_from_bytes(&buf[0]);
    out->descriptor_count = le32_from_bytes(&buf[4]);
    out->estimated_lbas = le32_from_bytes(&buf[8]);
    for (i = 0U; i < out->descriptor_count; i++)
    {
        if (offset + 16U > len)
        {
            out->truncated = true;
            break;
        }
        if (out->descriptors_stored < LBA_STATUS_MAX_DESCRIPTORS)
        {
            struct lba_status_descriptor *d =
                &out->descriptors[out->descriptors_stored];

            d->start_lba = le64_from_bytes(&buf[offset]);
            d->num_lbas = le32_from_bytes(&buf[offset + 8U]);
            d->status = buf[offset + 12U];
            out->descriptors_stored++;
        }
        offset += 16U;
    }
    return 0;
}

int parse_eg_event_aggregate(const U8 *buf, size_t len,
                             struct eg_event_aggregate *out)
{
    U64 i;

    if (buf == NULL || out == NULL || len < 8U)
    {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    out->entry_count = le64_from_bytes(&buf[0]);
    for (i = 0U; i < out->entry_count; i++)
    {
        size_t offset = 8U + (size_t)i * 2U;

        if (offset + 2U > len)
        {
            out->truncated = true;
            break;
        }
        if (out->stored < EG_EVENT_AGG_MAX)
        {
            out->group_ids[out->stored] = le16_from_bytes(&buf[offset]);
            out->stored++;
        }
    }
    return 0;
}

int parse_media_unit_status(const U8 *buf, size_t len,
                            struct media_unit_status *out)
{
    U32 i;
    size_t offset = 32U; /* header: entry count + reserved */

    if (buf == NULL || out == NULL || len < 32U)
    {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    out->entry_count = le16_from_bytes(&buf[0]);
    for (i = 0U; i < (U32)out->entry_count; i++)
    {
        if (offset + 32U > len)
        {
            out->truncated = true;
            break;
        }
        if (out->stored < MEDIA_UNIT_MAX)
        {
            struct media_unit_entry *e = &out->entries[out->stored];

            e->media_unit_id = le16_from_bytes(&buf[offset]);
            e->domain_id = le16_from_bytes(&buf[offset + 2U]);
            e->capacity_bytes = le128_from_bytes(&buf[offset + 8U]);
            out->stored++;
        }
        offset += 32U;
    }
    return 0;
}

int parse_capacity_config_list(const U8 *buf, size_t len,
                               struct capacity_config_list *out)
{
    U32 i;
    size_t offset = 32U;

    if (buf == NULL || out == NULL || len < 32U)
    {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    out->entry_count = le16_from_bytes(&buf[0]);
    for (i = 0U; i < (U32)out->entry_count; i++)
    {
        if (offset + 32U > len)
        {
            out->truncated = true;
            break;
        }
        if (out->stored < CAPACITY_CONFIG_MAX)
        {
            struct capacity_config_entry *e = &out->entries[out->stored];

            e->identifier = le16_from_bytes(&buf[offset]);
            e->capacity_bytes = le128_from_bytes(&buf[offset + 8U]);
            out->stored++;
        }
        offset += 32U;
    }
    return 0;
}

int parse_lockdown_log(const U8 *buf, size_t len,
                       struct lockdown_log *out)
{
    U32 i;
    size_t offset = 16U;

    if (buf == NULL || out == NULL || len < 16U)
    {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    out->entry_count = le16_from_bytes(&buf[0]);
    for (i = 0U; i < (U32)out->entry_count; i++)
    {
        if (offset + 16U > len)
        {
            out->truncated = true;
            break;
        }
        if (out->stored < LOCKDOWN_MAX_ENTRIES)
        {
            struct lockdown_entry *e = &out->entries[out->stored];

            e->opcode = buf[offset];
            e->feature_id = buf[offset + 1U];
            e->state = buf[offset + 2U];
            out->stored++;
        }
        offset += 16U;
    }
    return 0;
}

const char *sanitize_status_name(U8 status_code)
{
    switch (status_code)
    {
    case 0U: return "Never sanitized";
    case 1U: return "Most recent sanitize completed successfully";
    case 2U: return "Sanitize in progress";
    case 3U: return "Most recent sanitize failed";
    case 4U: return "Most recent sanitize completed, no deallocation performed";
    default: return "Reserved sanitize status";
    }
}

int parse_sanitize_status(const U8 *buf, size_t len,
                          struct sanitize_status *out)
{
    if (buf == NULL || out == NULL || len < SANITIZE_STATUS_LEN)
    {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    out->progress = le16_from_bytes(&buf[0]);
    out->status_raw = le16_from_bytes(&buf[2]);
    out->status_code = (U8)(out->status_raw & 0x07U);
    out->passes_completed = (U16)((out->status_raw >> 3U) & 0x1FFFU);
    out->sanitize_cdw10 = le32_from_bytes(&buf[4]);
    out->est_time_overwrite_sec = le32_from_bytes(&buf[8]);
    out->est_time_block_erase_sec = le32_from_bytes(&buf[12]);
    out->est_time_crypto_erase_sec = le32_from_bytes(&buf[16]);
    out->est_time_overwrite_no_dealloc_sec = le32_from_bytes(&buf[20]);
    out->est_time_block_erase_no_dealloc_sec = le32_from_bytes(&buf[24]);
    out->est_time_crypto_erase_no_dealloc_sec = le32_from_bytes(&buf[28]);
    return 0;
}

void print_sanitize_status(FILE *out, const struct sanitize_status *st)
{
    if (out == NULL || st == NULL)
    {
        return;
    }
    fprintf(out, "[INFO] --- Sanitize Status (LID 81h, read-only status) ---\n");
    fprintf(out, "[INFO] Status: %s (code %u), progress %u/65535, passes completed %u\n",
            sanitize_status_name(st->status_code),
            (unsigned int)st->status_code, (unsigned int)st->progress,
            (unsigned int)st->passes_completed);
    fprintf(out, "[INFO] Estimated times (s): overwrite %u, block erase %u, crypto erase %u\n",
            st->est_time_overwrite_sec, st->est_time_block_erase_sec,
            st->est_time_crypto_erase_sec);
    fprintf(out, "[INFO] Estimated times, no-deallocate (s): overwrite %u, block erase %u, crypto erase %u\n",
            st->est_time_overwrite_no_dealloc_sec,
            st->est_time_block_erase_no_dealloc_sec,
            st->est_time_crypto_erase_no_dealloc_sec);
}

/* =====================================================================
 * Extended health assessment, estimates, watch diff, PEL payloads
 * ===================================================================== */

static U64 u128_to_u64_capped(u128_t value, bool *capped)
{
    if (value > (u128_t)~(U64)0)
    {
        *capped = true;
        return ~(U64)0;
    }
    *capped = false;
    return (U64)value;
}

int assess_smart_health_ex(const struct smart_health *smart,
                           const struct health_thresholds *thresholds,
                           u128_t capacity_bytes,
                           struct health_assessment_ex *out)
{
    int warn_c = HEALTH_TEMP_WARN_CELSIUS;
    int fail_c = HEALTH_TEMP_FAIL_CELSIUS;
    unsigned int i;
    struct health_estimates *est;

    if (smart == NULL || out == NULL)
    {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    if (thresholds != NULL &&
        (thresholds->wctemp_kelvin != 0U || thresholds->cctemp_kelvin != 0U))
    {
        out->thresholds_from_device = true;
        if (thresholds->wctemp_kelvin != 0U)
        {
            warn_c = (int)thresholds->wctemp_kelvin - 273;
        }
        if (thresholds->cctemp_kelvin != 0U)
        {
            fail_c = (int)thresholds->cctemp_kelvin - 273;
        }
        /* A device that reports WCTEMP above CCTEMP is inconsistent;
         * keep the warning line at or below the failure line. */
        if (warn_c > fail_c)
        {
            warn_c = fail_c;
        }
    }
    out->warn_temp_celsius = warn_c;
    out->fail_temp_celsius = fail_c;

    /* Start from the base assessment, then re-evaluate the two
     * temperature rules against the effective thresholds so the
     * reason masks stay consistent with the numbers printed. */
    if (assess_smart_health(smart, &out->base) != 0)
    {
        return -1;
    }
    out->base.fail_reasons &= ~HEALTH_REASON_TEMP_CRITICAL;
    out->base.warn_reasons &= ~HEALTH_REASON_TEMP_ELEVATED;
    if (smart->composite_temp_kelvin != 0U)
    {
        if (smart->composite_temp_celsius > fail_c)
        {
            out->base.fail_reasons |= HEALTH_REASON_TEMP_CRITICAL;
        }
        else if (smart->composite_temp_celsius > warn_c)
        {
            out->base.warn_reasons |= HEALTH_REASON_TEMP_ELEVATED;
        }
    }

    /* Per-sensor temperatures: a hot sensor matters even when the
     * composite value looks fine. */
    for (i = 0U; i < 8U; i++)
    {
        int sensor_c;

        if (smart->temp_sensors_kelvin[i] == 0U)
        {
            continue;
        }
        sensor_c = (int)smart->temp_sensors_kelvin[i] - 273;
        if (sensor_c > fail_c)
        {
            out->base.fail_reasons |= HEALTH_REASON_SENSOR_TEMP_CRITICAL;
        }
        else if (sensor_c > warn_c)
        {
            out->base.warn_reasons |= HEALTH_REASON_SENSOR_TEMP_ELEVATED;
        }
    }

    if (smart->endurance_group_cw != 0U)
    {
        out->base.fail_reasons |= HEALTH_REASON_EG_CRITICAL_WARNING;
    }
    if (smart->warning_temp_time_min > 0U || smart->critical_temp_time_min > 0U)
    {
        out->base.warn_reasons |= HEALTH_REASON_TEMP_TIME;
    }
    if (smart->num_error_log_entries > 0)
    {
        out->base.warn_reasons |= HEALTH_REASON_ERROR_LOG_ENTRIES;
    }
    /* Unsafe-shutdown heuristic: more than half of all power cycles
     * ending unsafely (with a minimum sample) suggests power or
     * shutdown-procedure problems. Lifetime counters, so WARN. */
    if (smart->power_cycles >= 20 &&
        smart->unsafe_shutdowns * 2U > smart->power_cycles)
    {
        out->base.warn_reasons |= HEALTH_REASON_UNSAFE_SHUTDOWN_RATE;
    }

    if (out->base.fail_reasons != 0U)
    {
        out->base.verdict = HEALTH_FAIL;
    }
    else if (out->base.warn_reasons != 0U)
    {
        out->base.verdict = HEALTH_WARN;
    }
    else
    {
        out->base.verdict = HEALTH_PASS;
    }

    est = &out->estimates;
    est->tbw_bytes = smart_data_units_to_bytes(smart->data_units_written);
    est->tbr_bytes = smart_data_units_to_bytes(smart->data_units_read);
    est->power_on_hours = u128_to_u64_capped(smart->power_on_hours,
                                             &est->power_on_hours_capped);
    if (est->power_on_hours > 0U)
    {
        /* 8766 h/year (365.25 days). */
        est->power_on_years_x100 = (est->power_on_hours * 100U) / 8766U;
    }
    /* Annualized rates and life extrapolation divide by the
     * observed power-on time; with under a day of history a
     * burst of writes annualizes into nonsense (a fresh drive
     * can show DWPD in the hundreds). Require at least 24 h of
     * power-on time before presenting those estimates. */
    if (est->power_on_hours >= 24U)
    {
        est->annualized_valid = true;
        est->annualized_write_bytes =
            (est->tbw_bytes * 8766U) / (u128_t)est->power_on_hours;
        if (capacity_bytes > 0)
        {
            u128_t dwpd_x100 = (est->annualized_write_bytes * 100U) /
                               capacity_bytes;
            bool dwpd_capped = false;

            est->dwpd_valid = true;
            est->dwpd_x100 = u128_to_u64_capped(dwpd_x100, &dwpd_capped);
        }
        if (smart->percentage_used > 0U)
        {
            est->remaining_life_valid = true;
            est->estimated_total_life_hours =
                (est->power_on_hours * 100U) / smart->percentage_used;
            est->estimated_remaining_hours =
                (est->estimated_total_life_hours > est->power_on_hours)
                    ? est->estimated_total_life_hours - est->power_on_hours
                    : 0U;
            est->estimated_remaining_days =
                est->estimated_remaining_hours / 24U;
        }
    }
    return 0;
}

void print_health_reasons_ex(FILE *out, const struct smart_health *smart,
                             const struct health_assessment_ex *assessment)
{
    unsigned int i;
    char dec[64];

    if (out == NULL || smart == NULL || assessment == NULL)
    {
        return;
    }
    if ((assessment->base.fail_reasons & HEALTH_REASON_SENSOR_TEMP_CRITICAL) != 0U)
    {
        for (i = 0U; i < 8U; i++)
        {
            if (smart->temp_sensors_kelvin[i] != 0U &&
                (int)smart->temp_sensors_kelvin[i] - 273 >
                    assessment->fail_temp_celsius)
            {
                fprintf(out, "[FAIL] Temperature Sensor %u: %d C exceeds the %d C failure cutoff\n",
                        i + 1U, (int)smart->temp_sensors_kelvin[i] - 273,
                        assessment->fail_temp_celsius);
            }
        }
    }
    if ((assessment->base.fail_reasons & HEALTH_REASON_EG_CRITICAL_WARNING) != 0U)
    {
        fprintf(out, "[FAIL] Endurance Group Critical Warning Summary is 0x%02x (non-zero)\n",
                (unsigned int)smart->endurance_group_cw);
    }
    if ((assessment->base.warn_reasons & HEALTH_REASON_SENSOR_TEMP_ELEVATED) != 0U)
    {
        for (i = 0U; i < 8U; i++)
        {
            int sensor_c = (int)smart->temp_sensors_kelvin[i] - 273;

            if (smart->temp_sensors_kelvin[i] != 0U &&
                sensor_c > assessment->warn_temp_celsius &&
                sensor_c <= assessment->fail_temp_celsius)
            {
                fprintf(out, "[WARN] Temperature Sensor %u: %d C exceeds the %d C warning cutoff\n",
                        i + 1U, sensor_c, assessment->warn_temp_celsius);
            }
        }
    }
    if ((assessment->base.warn_reasons & HEALTH_REASON_TEMP_TIME) != 0U)
    {
        fprintf(out, "[WARN] Drive has spent %u min above the warning temperature and %u min above the critical temperature\n",
                smart->warning_temp_time_min, smart->critical_temp_time_min);
    }
    if ((assessment->base.warn_reasons & HEALTH_REASON_UNSAFE_SHUTDOWN_RATE) != 0U)
    {
        format_u128(smart->unsafe_shutdowns, dec, sizeof(dec));
        fprintf(out, "[WARN] Unsafe shutdowns (%s) exceed half of all power cycles; check power/shutdown procedure\n",
                dec);
    }
    if ((assessment->base.warn_reasons & HEALTH_REASON_ERROR_LOG_ENTRIES) != 0U)
    {
        format_u128(smart->num_error_log_entries, dec, sizeof(dec));
        fprintf(out, "[WARN] Error Information Log holds %s entries; inspect LID 01h for details\n",
                dec);
    }
}

void print_health_estimates(FILE *out,
                            const struct health_assessment_ex *assessment)
{
    const struct health_estimates *est;

    if (out == NULL || assessment == NULL)
    {
        return;
    }
    est = &assessment->estimates;
    fprintf(out, "[INFO] --- Lifetime Estimates (estimates, not guarantees) ---\n");
    print_u128_bytes_line(out, "Total Bytes Written (TBW so far)", est->tbw_bytes);
    print_u128_bytes_line(out, "Total Bytes Read so far", est->tbr_bytes);
    if (est->annualized_valid)
    {
        fprintf(out, "[INFO] Power-on time: %llu hours (~%llu.%02llu years)\n",
                (unsigned long long)est->power_on_hours,
                (unsigned long long)(est->power_on_years_x100 / 100U),
                (unsigned long long)(est->power_on_years_x100 % 100U));
        print_u128_bytes_line(out, "Annualized write rate at historical average",
                              est->annualized_write_bytes);
        if (est->dwpd_valid)
        {
            fprintf(out, "[INFO] Estimated DWPD at historical average: %llu.%02llu\n",
                    (unsigned long long)(est->dwpd_x100 / 100U),
                    (unsigned long long)(est->dwpd_x100 % 100U));
        }
    }
    else
    {
        fprintf(out, "[INFO] Power-on hours not reported; rate estimates unavailable\n");
    }
    if (est->remaining_life_valid)
    {
        fprintf(out, "[INFO] Linear remaining-life estimate from Percentage Used: ~%llu days (%llu hours of ~%llu total)\n",
                (unsigned long long)est->estimated_remaining_days,
                (unsigned long long)est->estimated_remaining_hours,
                (unsigned long long)est->estimated_total_life_hours);
        fprintf(out, "[INFO] Estimate assumes the historical wear rate continues; real workloads vary\n");
    }
    else
    {
        fprintf(out, "[INFO] Remaining-life estimate unavailable (Percentage Used or Power On Hours is 0)\n");
    }
    fprintf(out, "[INFO] Temperature cutoffs applied: WARN > %d C, FAIL > %d C (%s)\n",
            assessment->warn_temp_celsius, assessment->fail_temp_celsius,
            assessment->thresholds_from_device
                ? "from Identify Controller WCTEMP/CCTEMP"
                : "fixed heuristics; device did not report WCTEMP/CCTEMP");
}

U32 smart_watch_diff(const struct smart_health *prev,
                     const struct health_assessment *prev_assessment,
                     const struct smart_health *curr,
                     const struct health_assessment *curr_assessment,
                     int temp_delta_c)
{
    U32 diff = 0U;

    if (prev == NULL || curr == NULL)
    {
        return 0U;
    }
    if (prev->critical_warning != curr->critical_warning ||
        prev->endurance_group_cw != curr->endurance_group_cw)
    {
        diff |= WATCH_CHANGE_CRITICAL_WARNING;
    }
    if (prev_assessment != NULL && curr_assessment != NULL &&
        prev_assessment->verdict != curr_assessment->verdict)
    {
        diff |= WATCH_CHANGE_VERDICT;
    }
    if (curr->media_errors > prev->media_errors)
    {
        diff |= WATCH_CHANGE_MEDIA_ERRORS;
    }
    if (prev->available_spare_pct != curr->available_spare_pct)
    {
        diff |= WATCH_CHANGE_SPARE;
    }
    if (prev->percentage_used != curr->percentage_used)
    {
        diff |= WATCH_CHANGE_PCT_USED;
    }
    if (curr->unsafe_shutdowns > prev->unsafe_shutdowns)
    {
        diff |= WATCH_CHANGE_UNSAFE_SHUTDOWNS;
    }
    if (prev->composite_temp_kelvin == 0U || curr->composite_temp_kelvin == 0U)
    {
        if (prev->composite_temp_kelvin != curr->composite_temp_kelvin)
        {
            diff |= WATCH_CHANGE_TEMPERATURE;
        }
    }
    else
    {
        int delta = curr->composite_temp_celsius - prev->composite_temp_celsius;

        if (delta < 0)
        {
            delta = -delta;
        }
        if (delta >= temp_delta_c)
        {
            diff |= WATCH_CHANGE_TEMPERATURE;
        }
    }
    return diff;
}

int pel_decode_thermal_excursion(const U8 *payload, size_t len,
                                 bool *over_temperature, U16 *temp_kelvin)
{
    if (payload == NULL || over_temperature == NULL || temp_kelvin == NULL ||
        len < 3U)
    {
        return -1;
    }
    *over_temperature = (payload[0] != 0U);
    *temp_kelvin = le16_from_bytes(&payload[1]);
    return 0;
}

int pel_decode_smart_snapshot(const U8 *payload, size_t len,
                              struct smart_health *out)
{
    if (payload == NULL || out == NULL || len < SMART_LOG_LEN)
    {
        return -1;
    }
    return parse_smart_health(payload, len, out);
}

/* =====================================================================
 * JSON output and history records
 * ===================================================================== */

void json_write_escaped(FILE *out, const char *s)
{
    const unsigned char *p = (const unsigned char *)s;

    if (out == NULL || s == NULL)
    {
        return;
    }
    fputc('"', out);
    while (*p != '\0')
    {
        switch (*p)
        {
        case '"':  fputs("\\\"", out); break;
        case '\\': fputs("\\\\", out); break;
        case '\n': fputs("\\n", out); break;
        case '\r': fputs("\\r", out); break;
        case '\t': fputs("\\t", out); break;
        default:
            if (*p < 0x20U)
            {
                fprintf(out, "\\u%04x", (unsigned int)*p);
            }
            else
            {
                fputc(*p, out);
            }
            break;
        }
        p++;
    }
    fputc('"', out);
}

static void json_u128_string(FILE *out, const char *key, u128_t value,
                             bool last)
{
    char dec[64];

    format_u128(value, dec, sizeof(dec));
    fprintf(out, "\"%s\":\"%s\"%s", key, dec, last ? "" : ",");
}

void print_smart_json(FILE *out, const struct smart_health *smart,
                      const struct health_assessment_ex *assessment)
{
    unsigned int i;
    bool first_sensor = true;

    if (out == NULL || smart == NULL || assessment == NULL)
    {
        return;
    }
    fprintf(out, "{");
    fprintf(out, "\"critical_warning\":%u,", (unsigned int)smart->critical_warning);
    if (smart->composite_temp_kelvin != 0U)
    {
        fprintf(out, "\"composite_temperature_c\":%d,\"composite_temperature_k\":%u,",
                smart->composite_temp_celsius,
                (unsigned int)smart->composite_temp_kelvin);
    }
    else
    {
        fprintf(out, "\"composite_temperature_c\":null,\"composite_temperature_k\":0,");
    }
    fprintf(out, "\"available_spare_pct\":%u,\"available_spare_threshold\":%u,",
            (unsigned int)smart->available_spare_pct,
            (unsigned int)smart->available_spare_threshold);
    fprintf(out, "\"percentage_used\":%u,", (unsigned int)smart->percentage_used);
    fprintf(out, "\"endurance_group_critical_warning\":%u,",
            (unsigned int)smart->endurance_group_cw);
    json_u128_string(out, "data_units_read", smart->data_units_read, false);
    json_u128_string(out, "data_units_written", smart->data_units_written, false);
    json_u128_string(out, "tbw_bytes", assessment->estimates.tbw_bytes, false);
    json_u128_string(out, "host_read_commands", smart->host_read_commands, false);
    json_u128_string(out, "host_write_commands", smart->host_write_commands, false);
    json_u128_string(out, "controller_busy_minutes", smart->controller_busy_minutes, false);
    json_u128_string(out, "power_cycles", smart->power_cycles, false);
    json_u128_string(out, "power_on_hours", smart->power_on_hours, false);
    json_u128_string(out, "unsafe_shutdowns", smart->unsafe_shutdowns, false);
    json_u128_string(out, "media_errors", smart->media_errors, false);
    json_u128_string(out, "error_log_entries", smart->num_error_log_entries, false);
    fprintf(out, "\"warning_temperature_time_min\":%u,\"critical_temperature_time_min\":%u,",
            smart->warning_temp_time_min, smart->critical_temp_time_min);
    fprintf(out, "\"temperature_sensors_c\":[");
    for (i = 0U; i < 8U; i++)
    {
        if (smart->temp_sensors_kelvin[i] == 0U)
        {
            continue;
        }
        fprintf(out, "%s%d", first_sensor ? "" : ",",
                (int)smart->temp_sensors_kelvin[i] - 273);
        first_sensor = false;
    }
    fprintf(out, "],");
    fprintf(out, "\"thermal_mgmt\":{\"temp1_transitions\":%u,\"temp2_transitions\":%u,\"temp1_total_sec\":%u,\"temp2_total_sec\":%u},",
            smart->thermal_mgmt_temp1_trans_count,
            smart->thermal_mgmt_temp2_trans_count,
            smart->thermal_mgmt_temp1_total_sec,
            smart->thermal_mgmt_temp2_total_sec);
    fprintf(out, "\"verdict\":\"%s\",\"fail_reasons\":%u,\"warn_reasons\":%u,",
            health_verdict_name(assessment->base.verdict),
            assessment->base.fail_reasons, assessment->base.warn_reasons);
    fprintf(out, "\"temperature_cutoffs_c\":{\"warn\":%d,\"fail\":%d,\"from_device\":%s},",
            assessment->warn_temp_celsius, assessment->fail_temp_celsius,
            assessment->thresholds_from_device ? "true" : "false");
    fprintf(out, "\"estimates\":{");
    json_u128_string(out, "annualized_write_bytes",
                     assessment->estimates.annualized_write_bytes, false);
    fprintf(out, "\"power_on_years_x100\":%llu,",
            (unsigned long long)assessment->estimates.power_on_years_x100);
    if (assessment->estimates.dwpd_valid)
    {
        fprintf(out, "\"dwpd_x100\":%llu,",
                (unsigned long long)assessment->estimates.dwpd_x100);
    }
    else
    {
        fprintf(out, "\"dwpd_x100\":null,");
    }
    if (assessment->estimates.remaining_life_valid)
    {
        fprintf(out, "\"estimated_remaining_days\":%llu,\"estimated_total_life_hours\":%llu",
                (unsigned long long)assessment->estimates.estimated_remaining_days,
                (unsigned long long)assessment->estimates.estimated_total_life_hours);
    }
    else
    {
        fprintf(out, "\"estimated_remaining_days\":null,\"estimated_total_life_hours\":null");
    }
    fprintf(out, "}}");
}

void print_identify_controller_json(FILE *out,
                                    const struct identify_controller *ctrl)
{
    char ver[32];

    if (out == NULL || ctrl == NULL)
    {
        return;
    }
    format_nvme_version(ctrl->ver, ver, sizeof(ver));
    fprintf(out, "{");
    fprintf(out, "\"vid\":%u,\"ssvid\":%u,", (unsigned int)ctrl->vid,
            (unsigned int)ctrl->ssvid);
    fprintf(out, "\"serial_number\":");
    json_write_escaped(out, ctrl->sn);
    fprintf(out, ",\"model_number\":");
    json_write_escaped(out, ctrl->mn);
    fprintf(out, ",\"firmware_revision\":");
    json_write_escaped(out, ctrl->fr);
    fprintf(out, ",\"nvme_version\":\"%s\",\"controller_id\":%u,\"controller_type\":%u,",
            ver, (unsigned int)ctrl->cntlid, (unsigned int)ctrl->cntrltype);
    fprintf(out, "\"number_of_namespaces\":%u,\"mdts\":%u,", ctrl->nn,
            (unsigned int)ctrl->mdts);
    json_u128_string(out, "tnvmcap_bytes", ctrl->tnvmcap, false);
    json_u128_string(out, "unvmcap_bytes", ctrl->unvmcap, false);
    fprintf(out, "\"wctemp_k\":%u,\"cctemp_k\":%u,\"oacs\":%u,\"oncs\":%u,\"sanicap\":%u,\"nn\":%u,",
            (unsigned int)ctrl->wctemp_kelvin, (unsigned int)ctrl->cctemp_kelvin,
            (unsigned int)ctrl->oacs, (unsigned int)ctrl->oncs, ctrl->sanicap,
            ctrl->nn);
    fprintf(out, "\"subnqn\":");
    json_write_escaped(out, ctrl->subnqn);
    fprintf(out, "}");
}

void print_identify_namespace_json(FILE *out, U32 nsid,
                                   const struct identify_namespace *ns)
{
    if (out == NULL || ns == NULL)
    {
        return;
    }
    fprintf(out, "{");
    fprintf(out, "\"nsid\":%u,\"nsze_lba\":%llu,\"ncap_lba\":%llu,\"nuse_lba\":%llu,",
            nsid, (unsigned long long)ns->nsze,
            (unsigned long long)ns->ncap, (unsigned long long)ns->nuse);
    fprintf(out, "\"lba_size_bytes\":%llu,\"active_lbaf\":%u,\"lbaf_count\":%u,",
            (unsigned long long)ns->lba_size_bytes, ns->active_lbaf_index,
            ns->lbaf_count);
    json_u128_string(out, "nvmcap_bytes", ns->nvmcap, false);
    fprintf(out, "\"anagrpid\":%u,\"nsetid\":%u,\"endgid\":%u}",
            ns->anagrpid, (unsigned int)ns->nsetid,
            (unsigned int)ns->endgid);
}

const char history_csv_header[] =
    "timestamp,device,nsid,verdict,critical_warning,temp_c,spare_pct,"
    "spare_threshold,pct_used,tbw_bytes,power_on_hours,media_errors,"
    "unsafe_shutdowns,error_log_entries";

int format_history_record(char *buf, size_t buf_len,
                          enum history_format format,
                          const char *timestamp, const char *device,
                          U32 nsid, const struct smart_health *smart,
                          const struct health_assessment *assessment)
{
    char tbw[64];
    char poh[64];
    char media[64];
    char unsafe[64];
    char errors[64];
    int written;

    if (buf == NULL || buf_len == 0U || timestamp == NULL || device == NULL ||
        smart == NULL || assessment == NULL)
    {
        return -1;
    }
    format_u128(smart_data_units_to_bytes(smart->data_units_written),
                tbw, sizeof(tbw));
    format_u128(smart->power_on_hours, poh, sizeof(poh));
    format_u128(smart->media_errors, media, sizeof(media));
    format_u128(smart->unsafe_shutdowns, unsafe, sizeof(unsafe));
    format_u128(smart->num_error_log_entries, errors, sizeof(errors));

    if (format == HISTORY_FORMAT_JSONL)
    {
        written = snprintf(buf, buf_len,
                           "{\"timestamp\":\"%s\",\"device\":\"%s\",\"nsid\":%u,"
                           "\"verdict\":\"%s\",\"critical_warning\":%u,"
                           "\"temp_c\":%d,\"spare_pct\":%u,\"spare_threshold\":%u,"
                           "\"pct_used\":%u,\"tbw_bytes\":\"%s\","
                           "\"power_on_hours\":\"%s\",\"media_errors\":\"%s\","
                           "\"unsafe_shutdowns\":\"%s\",\"error_log_entries\":\"%s\"}",
                           timestamp, device, nsid,
                           health_verdict_name(assessment->verdict),
                           (unsigned int)smart->critical_warning,
                           (smart->composite_temp_kelvin != 0U)
                               ? smart->composite_temp_celsius : -999,
                           (unsigned int)smart->available_spare_pct,
                           (unsigned int)smart->available_spare_threshold,
                           (unsigned int)smart->percentage_used,
                           tbw, poh, media, unsafe, errors);
    }
    else
    {
        written = snprintf(buf, buf_len, "%s,%s,%u,%s,%u,%d,%u,%u,%u,%s,%s,%s,%s,%s",
                           timestamp, device, nsid,
                           health_verdict_name(assessment->verdict),
                           (unsigned int)smart->critical_warning,
                           (smart->composite_temp_kelvin != 0U)
                               ? smart->composite_temp_celsius : -999,
                           (unsigned int)smart->available_spare_pct,
                           (unsigned int)smart->available_spare_threshold,
                           (unsigned int)smart->percentage_used,
                           tbw, poh, media, unsafe, errors);
    }
    if (written < 0 || (size_t)written >= buf_len)
    {
        return -1;
    }
    return written;
}

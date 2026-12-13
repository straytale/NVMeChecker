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

unsigned __int128 le128_from_bytes(const U8 *p)
{
    unsigned __int128 value = 0;
    int i;

    for (i = 15; i >= 0; i--)
    {
        value = (value << 8U) | (unsigned __int128)p[i];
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

void format_u128(unsigned __int128 value, char *buf, size_t buf_len)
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
static void print_u128_line(FILE *out, const char *label, unsigned __int128 value)
{
    char dec[64];

    format_u128(value, dec, sizeof(dec));
    fprintf(out, "[INFO] %s: %s\n", label, dec);
}

static void print_u128_bytes_line(FILE *out, const char *label, unsigned __int128 value)
{
    char dec[64];
    char gib_whole[64];
    unsigned __int128 gib_frac;

    format_u128(value, dec, sizeof(dec));
    format_u128(value >> 30U, gib_whole, sizeof(gib_whole));
    gib_frac = ((value & ((((unsigned __int128)1U) << 30U) - 1U)) * 100U) >> 30U;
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

unsigned __int128 smart_data_units_to_bytes(unsigned __int128 units)
{
    const unsigned __int128 unit_bytes = 512000U;
    const unsigned __int128 max128 = ~(unsigned __int128)0;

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

void print_smart_health(FILE *out, const struct smart_health *smart,
                        const struct health_assessment *assessment)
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
                smart->composite_temp_celsius, HEALTH_TEMP_FAIL_CELSIUS);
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
                smart->composite_temp_celsius, HEALTH_TEMP_WARN_CELSIUS);
    }
    if ((assessment->warn_reasons & HEALTH_REASON_TEMP_NOT_REPORTED) != 0U)
    {
        fprintf(out, "[WARN] Composite Temperature not reported; thermal state unverified\n");
    }

    fprintf(out, "[INFO] Health verdict: %s (exit code %d)\n",
            health_verdict_name(assessment->verdict),
            health_verdict_exit_code(assessment->verdict));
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

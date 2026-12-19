/*
 * test_parse.c - unit tests for nvme_parse.c using synthetic buffers.
 *
 * No NVMe hardware or root is needed: every test builds a 512-byte
 * (or larger, for PEL) buffer with known field values, runs the
 * parser, and asserts the decoded values and the health verdict.
 * The log-page fetch classification (SC=02h skip vs execution
 * error) is covered here as a pure function; the ioctl path in
 * main.c itself is NOT covered and remains unverified without a
 * real device or QEMU guest.
 */
#include "../nvme_parse.h"

#include <stdio.h>
#include <string.h>

static int checks_run = 0;
static int checks_failed = 0;

#define CHECK(cond)                                                     \
    do {                                                                \
        checks_run++;                                                   \
        if (!(cond)) {                                                  \
            checks_failed++;                                            \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        }                                                               \
    } while (0)

#define CHECK_U128_EQ(actual, expected)                                 \
    do {                                                                \
        u128_t a_ = (actual);                                \
        u128_t e_ = (expected);                              \
        checks_run++;                                                   \
        if (a_ != e_) {                                                 \
            char ab_[64], eb_[64];                                      \
            format_u128(a_, ab_, sizeof(ab_));                          \
            format_u128(e_, eb_, sizeof(eb_));                          \
            checks_failed++;                                            \
            fprintf(stderr, "FAIL %s:%d: %s == %s (got %s, want %s)\n", \
                    __FILE__, __LINE__, #actual, #expected, ab_, eb_);  \
        }                                                               \
    } while (0)

/* ---- synthetic buffer builders -------------------------------------- */

static void put_le16(U8 *buf, size_t off, U16 v)
{
    buf[off] = (U8)(v & 0xFFU);
    buf[off + 1U] = (U8)((v >> 8U) & 0xFFU);
}

static void put_le32(U8 *buf, size_t off, U32 v)
{
    unsigned int i;
    for (i = 0U; i < 4U; i++)
    {
        buf[off + i] = (U8)((v >> (8U * i)) & 0xFFU);
    }
}

static void put_le64(U8 *buf, size_t off, U64 v)
{
    unsigned int i;
    for (i = 0U; i < 8U; i++)
    {
        buf[off + i] = (U8)((v >> (8U * i)) & 0xFFU);
    }
}

static void put_le128(U8 *buf, size_t off, u128_t v)
{
    unsigned int i;
    for (i = 0U; i < 16U; i++)
    {
        buf[off + i] = (U8)(v & 0xFFU);
        v >>= 8U;
    }
}

static void put_le_n(U8 *buf, size_t off, U64 v, unsigned int n)
{
    unsigned int i;
    for (i = 0U; i < n; i++)
    {
        buf[off + i] = (U8)((v >> (8U * i)) & 0xFFU);
    }
}

/* A healthy drive: 40 C, spare 100% (threshold 10%), 12% used,
 * no errors. Individual tests mutate copies of this buffer. */
static void build_healthy_smart(U8 buf[SMART_LOG_LEN])
{
    memset(buf, 0, SMART_LOG_LEN);
    buf[0] = 0x00U;                       /* Critical Warning */
    put_le16(buf, 1, 313U);               /* 40 C */
    buf[3] = 100U;                        /* Available Spare */
    buf[4] = 10U;                         /* Spare Threshold */
    buf[5] = 12U;                         /* Percentage Used */
    /* Data Units Read: > 2^64 to prove 128-bit parsing. */
    put_le128(buf, 32, (((u128_t)1U) << 70U) + 12345U);
    put_le128(buf, 48, 2000000U);         /* Data Units Written */
    put_le128(buf, 64, 987654321U);       /* Host Read Commands */
    put_le128(buf, 80, 123456789U);       /* Host Write Commands */
    put_le128(buf, 96, 43210U);           /* Controller Busy Minutes */
    put_le128(buf, 112, 321U);            /* Power Cycles */
    put_le128(buf, 128, 8765U);           /* Power On Hours */
    put_le128(buf, 144, 7U);              /* Unsafe Shutdowns */
    put_le128(buf, 160, 0U);              /* Media Errors */
    put_le128(buf, 176, 0U);              /* Error Log Entries */
    put_le32(buf, 192, 0U);               /* Warning Temp Time */
    put_le32(buf, 196, 0U);               /* Critical Temp Time */
    put_le16(buf, 200, 313U);             /* Temp Sensor 1 */
    put_le16(buf, 202, 308U);             /* Temp Sensor 2 */
    put_le32(buf, 216, 2U);               /* TMT1 transitions */
    put_le32(buf, 224, 15U);              /* TMT1 total seconds */
}

static enum health_verdict verdict_of(const U8 buf[SMART_LOG_LEN],
                                      struct health_assessment *assessment)
{
    struct smart_health smart;

    if (parse_smart_health(buf, SMART_LOG_LEN, &smart) != 0)
    {
        return (enum health_verdict)-1;
    }
    if (assess_smart_health(&smart, assessment) != 0)
    {
        return (enum health_verdict)-1;
    }
    return assessment->verdict;
}

/* ---- SMART tests ----------------------------------------------------- */

static void test_smart_healthy_parse_and_pass(void)
{
    U8 buf[SMART_LOG_LEN];
    struct smart_health s;
    struct health_assessment a;

    build_healthy_smart(buf);
    CHECK(parse_smart_health(buf, sizeof(buf), &s) == 0);
    CHECK(s.critical_warning == 0U);
    CHECK(s.composite_temp_kelvin == 313U);
    CHECK(s.composite_temp_celsius == 40);
    CHECK(s.available_spare_pct == 100U);
    CHECK(s.available_spare_threshold == 10U);
    CHECK(s.percentage_used == 12U);
    CHECK_U128_EQ(s.data_units_read, (((u128_t)1U) << 70U) + 12345U);
    CHECK_U128_EQ(s.data_units_written, 2000000U);
    CHECK_U128_EQ(s.host_read_commands, 987654321U);
    CHECK_U128_EQ(s.host_write_commands, 123456789U);
    CHECK_U128_EQ(s.controller_busy_minutes, 43210U);
    CHECK_U128_EQ(s.power_cycles, 321U);
    CHECK_U128_EQ(s.power_on_hours, 8765U);
    CHECK_U128_EQ(s.unsafe_shutdowns, 7U);
    CHECK_U128_EQ(s.media_errors, 0U);
    CHECK_U128_EQ(s.num_error_log_entries, 0U);
    CHECK(s.temp_sensors_kelvin[0] == 313U);
    CHECK(s.temp_sensors_kelvin[1] == 308U);
    CHECK(s.temp_sensors_kelvin[2] == 0U);
    CHECK(s.thermal_mgmt_temp1_trans_count == 2U);
    CHECK(s.thermal_mgmt_temp1_total_sec == 15U);

    /* 2,000,000 units * 512,000 bytes = 1,024,000,000,000 bytes. */
    CHECK_U128_EQ(smart_data_units_to_bytes(s.data_units_written), 1024000000000ULL);
    /* Saturation instead of wrap for absurd inputs. */
    CHECK_U128_EQ(smart_data_units_to_bytes(~(u128_t)0),
                  ~(u128_t)0);

    CHECK(assess_smart_health(&s, &a) == 0);
    CHECK(a.verdict == HEALTH_PASS);
    CHECK(a.fail_reasons == 0U);
    CHECK(a.warn_reasons == 0U);
    CHECK(health_verdict_exit_code(a.verdict) == 0);
}

static void test_smart_rejects_bad_args(void)
{
    U8 buf[SMART_LOG_LEN];
    struct smart_health s;
    struct health_assessment a;

    build_healthy_smart(buf);
    CHECK(parse_smart_health(NULL, SMART_LOG_LEN, &s) == -1);
    CHECK(parse_smart_health(buf, SMART_LOG_LEN, NULL) == -1);
    CHECK(parse_smart_health(buf, SMART_LOG_LEN - 1U, &s) == -1);
    CHECK(assess_smart_health(NULL, &a) == -1);
    CHECK(assess_smart_health(&s, NULL) == -1);
}

static void test_smart_spare_below_threshold_fails(void)
{
    U8 buf[SMART_LOG_LEN];
    struct health_assessment a;

    build_healthy_smart(buf);
    buf[3] = 5U; /* spare 5% < threshold 10% */
    CHECK(verdict_of(buf, &a) == HEALTH_FAIL);
    CHECK((a.fail_reasons & HEALTH_REASON_SPARE_BELOW_THRESH) != 0U);
    CHECK(health_verdict_exit_code(a.verdict) == 3);
}

static void test_smart_spare_near_threshold_warns(void)
{
    U8 buf[SMART_LOG_LEN];
    struct health_assessment a;

    build_healthy_smart(buf);
    buf[3] = 15U; /* within 10 points above threshold 10% */
    CHECK(verdict_of(buf, &a) == HEALTH_WARN);
    CHECK((a.warn_reasons & HEALTH_REASON_SPARE_NEAR_THRESH) != 0U);
    CHECK(a.fail_reasons == 0U);

    buf[3] = 21U; /* 11 points above: back to PASS */
    CHECK(verdict_of(buf, &a) == HEALTH_PASS);
}

static void test_smart_spare_not_reported_zero_zero(void)
{
    U8 buf[SMART_LOG_LEN];
    struct health_assessment a;

    /* Spare 0% with threshold 0% (observed on QEMU's NVMe model,
     * which does not model the spare fields) means "not
     * reported": both spare rules are skipped, so an otherwise
     * healthy drive PASSes with no spare reason recorded. */
    build_healthy_smart(buf);
    buf[3] = 0U;
    buf[4] = 0U;
    CHECK(verdict_of(buf, &a) == HEALTH_PASS);
    CHECK(a.fail_reasons == 0U);
    CHECK(a.warn_reasons == 0U);
    CHECK((a.fail_reasons & HEALTH_REASON_SPARE_BELOW_THRESH) == 0U);
    CHECK((a.warn_reasons & HEALTH_REASON_SPARE_NEAR_THRESH) == 0U);
    CHECK(health_verdict_exit_code(a.verdict) == 0);

    /* 0/0 must not mask Critical Warning bit 0: the controller
     * actively reporting spare-below-threshold still FAILs, via
     * the critical-warning reason only. */
    buf[0] = SMART_CW_SPARE_BELOW_THRESHOLD;
    CHECK(verdict_of(buf, &a) == HEALTH_FAIL);
    CHECK((a.fail_reasons & HEALTH_REASON_CRITICAL_WARNING) != 0U);
    CHECK((a.fail_reasons & HEALTH_REASON_SPARE_BELOW_THRESH) == 0U);
    CHECK((a.warn_reasons & HEALTH_REASON_SPARE_NEAR_THRESH) == 0U);

    /* A genuine 0% spare against a non-zero threshold still
     * FAILs; only the 0/0 pair is treated as not reported. */
    build_healthy_smart(buf);
    buf[3] = 0U;
    buf[4] = 10U;
    CHECK(verdict_of(buf, &a) == HEALTH_FAIL);
    CHECK((a.fail_reasons & HEALTH_REASON_SPARE_BELOW_THRESH) != 0U);

    /* 5% against a 0% threshold keeps the pre-existing WARN. */
    buf[3] = 5U;
    buf[4] = 0U;
    CHECK(verdict_of(buf, &a) == HEALTH_WARN);
    CHECK((a.warn_reasons & HEALTH_REASON_SPARE_NEAR_THRESH) != 0U);
    CHECK(a.fail_reasons == 0U);
}

static void test_smart_percentage_used_warns(void)
{
    U8 buf[SMART_LOG_LEN];
    struct health_assessment a;

    build_healthy_smart(buf);
    buf[5] = 100U;
    CHECK(verdict_of(buf, &a) == HEALTH_WARN);
    CHECK((a.warn_reasons & HEALTH_REASON_PCT_USED_EXHAUSTED) != 0U);
    CHECK(health_verdict_exit_code(a.verdict) == 2);

    buf[5] = 255U; /* spec allows values above 100 */
    CHECK(verdict_of(buf, &a) == HEALTH_WARN);
    CHECK((a.warn_reasons & HEALTH_REASON_PCT_USED_EXHAUSTED) != 0U);

    buf[5] = 95U;
    CHECK(verdict_of(buf, &a) == HEALTH_WARN);
    CHECK((a.warn_reasons & HEALTH_REASON_PCT_USED_ELEVATED) != 0U);

    buf[5] = 89U;
    CHECK(verdict_of(buf, &a) == HEALTH_PASS);
}

static void test_smart_media_errors_warn(void)
{
    U8 buf[SMART_LOG_LEN];
    struct health_assessment a;

    build_healthy_smart(buf);
    put_le128(buf, 160, 3U);
    CHECK(verdict_of(buf, &a) == HEALTH_WARN);
    CHECK((a.warn_reasons & HEALTH_REASON_MEDIA_ERRORS) != 0U);
    CHECK(a.fail_reasons == 0U);
}

static void test_smart_critical_warning_bits_fail(void)
{
    U8 buf[SMART_LOG_LEN];
    struct health_assessment a;
    unsigned int bit;

    /* Every defined bit (and a reserved bit) must FAIL on its own. */
    for (bit = 0U; bit < 8U; bit++)
    {
        build_healthy_smart(buf);
        buf[0] = (U8)(1U << bit);
        CHECK(verdict_of(buf, &a) == HEALTH_FAIL);
        CHECK((a.fail_reasons & HEALTH_REASON_CRITICAL_WARNING) != 0U);
    }

    /* Read-only mode (bit 3) combined with everything else healthy. */
    build_healthy_smart(buf);
    buf[0] = SMART_CW_READ_ONLY;
    CHECK(verdict_of(buf, &a) == HEALTH_FAIL);
}

static void test_smart_temperature_rules(void)
{
    U8 buf[SMART_LOG_LEN];
    struct health_assessment a;

    build_healthy_smart(buf);
    put_le16(buf, 1, 273U + 70U); /* exactly 70 C: still PASS */
    CHECK(verdict_of(buf, &a) == HEALTH_PASS);

    put_le16(buf, 1, 273U + 75U); /* 75 C: WARN */
    CHECK(verdict_of(buf, &a) == HEALTH_WARN);
    CHECK((a.warn_reasons & HEALTH_REASON_TEMP_ELEVATED) != 0U);

    put_le16(buf, 1, 273U + 85U); /* exactly 85 C: WARN, not FAIL */
    CHECK(verdict_of(buf, &a) == HEALTH_WARN);

    put_le16(buf, 1, 273U + 90U); /* 90 C: FAIL */
    CHECK(verdict_of(buf, &a) == HEALTH_FAIL);
    CHECK((a.fail_reasons & HEALTH_REASON_TEMP_CRITICAL) != 0U);

    put_le16(buf, 1, 0U); /* not reported: WARN */
    CHECK(verdict_of(buf, &a) == HEALTH_WARN);
    CHECK((a.warn_reasons & HEALTH_REASON_TEMP_NOT_REPORTED) != 0U);
}

static void test_smart_fail_dominates_warn(void)
{
    U8 buf[SMART_LOG_LEN];
    struct health_assessment a;

    build_healthy_smart(buf);
    buf[3] = 5U;                 /* FAIL: spare below threshold */
    put_le16(buf, 1, 273U + 75U); /* WARN: warm */
    buf[5] = 100U;                /* WARN: endurance consumed */
    CHECK(verdict_of(buf, &a) == HEALTH_FAIL);
    CHECK(a.fail_reasons != 0U);
    CHECK(a.warn_reasons != 0U); /* WARN reasons still recorded */
    CHECK(health_verdict_exit_code(a.verdict) == 3);
}

/* ---- PEL tests ------------------------------------------------------- */

#define PEL_TEST_BUF_LEN 1024U

static void build_pel_header(U8 *buf, U32 tnev, U64 tll)
{
    memset(buf, 0, PEL_TEST_BUF_LEN);
    buf[0] = 0x0DU; /* LID */
    put_le32(buf, 4, tnev);
    put_le64(buf, 8, tll);
    buf[16] = 1U;   /* Log Revision */
    put_le16(buf, 18, 512U); /* LHL */
    put_le64(buf, 20, 0x1122334455667788ULL);
    put_le128(buf, 28, 8765U); /* Power on Hours */
    put_le64(buf, 44, 321U);   /* Power Cycle Count */
    put_le16(buf, 52, 0x1B36U); /* VID */
    put_le16(buf, 54, 0x1B36U); /* SSVID */
    memcpy(&buf[56], "SYNTHETIC12345678   ", 20U);
    memcpy(&buf[76], "Synthetic NVMe Ctrl                     ", 40U);
    put_le16(buf, 372, 2U);   /* Generation Number */
    put_le32(buf, 374, 0U);   /* Reporting Context Info */
}

/* Write one event at off; returns its total length. */
static size_t build_pel_event(U8 *buf, size_t off, U8 type, U16 payload_len)
{
    buf[off + 0U] = type;
    buf[off + 1U] = 1U;   /* revision */
    buf[off + 2U] = 21U;  /* EHL: header total = 24 */
    buf[off + 3U] = 0U;
    put_le16(buf, off + 4U, 1U); /* CNTLID */
    put_le64(buf, off + 6U, 0x0102030405060708ULL);
    put_le16(buf, off + 14U, 0U); /* port id */
    put_le16(buf, off + 20U, 0U); /* VSIL */
    put_le16(buf, off + 22U, payload_len); /* EL */
    return 24U + payload_len;
}

static void test_pel_buffer_size(void)
{
    /* The fetch buffer must cover the dword-rounded final chunk:
     * an exact-size allocation overflows when TLL % 4 != 0. */
    CHECK(pel_buffer_size(0U) == 0U);
    CHECK(pel_buffer_size(512U) == 512U);
    CHECK(pel_buffer_size(513U) == 516U);
    CHECK(pel_buffer_size(514U) == 516U);
    CHECK(pel_buffer_size(515U) == 516U);
    CHECK(pel_buffer_size(516U) == 516U);
    CHECK(pel_buffer_size(4097U) == 4100U);
}

static void test_pel_header_and_events(void)
{
    U8 buf[PEL_TEST_BUF_LEN];
    struct pel_header h;
    struct pel_summary s;
    size_t off = 512U;

    build_pel_header(buf, 3U, 512U + 32U + 24U + 40U);
    off += build_pel_event(buf, off, 0x03U, 8U);  /* Power-on or Reset */
    off += build_pel_event(buf, off, 0x00U, 0U);  /* SMART snapshot */
    off += build_pel_event(buf, off, 0x03U, 16U); /* Power-on or Reset */
    CHECK(off == 512U + 32U + 24U + 40U);

    CHECK(parse_pel_header(buf, sizeof(buf), &h) == 0);
    CHECK(h.lid == 0x0DU);
    CHECK(h.total_number_of_events == 3U);
    CHECK(h.total_log_length == 512U + 32U + 24U + 40U);
    CHECK(h.log_revision == 1U);
    CHECK(h.log_header_length == 512U);
    CHECK(h.timestamp == 0x1122334455667788ULL);
    CHECK_U128_EQ(h.power_on_hours, 8765U);
    CHECK(h.power_cycle_count == 321U);
    CHECK(h.vid == 0x1B36U);
    CHECK(strcmp(h.sn, "SYNTHETIC12345678") == 0);
    CHECK(strcmp(h.mn, "Synthetic NVMe Ctrl") == 0);
    CHECK(h.generation_number == 2U);

    CHECK(parse_pel_events(buf, (size_t)h.total_log_length, 512U,
                           h.total_number_of_events, &s) == 0);
    CHECK(s.events_parsed == 3U);
    CHECK(!s.truncated);
    CHECK(!s.malformed);
    CHECK(s.type_counts[0x03U] == 2U);
    CHECK(s.type_counts[0x00U] == 1U);
    CHECK(s.type_counts[0x01U] == 0U);
    CHECK(s.listed_count == 3U);
    CHECK(s.listed[0].event_type == 0x03U);
    CHECK(s.listed[0].event_length == 8U);
    CHECK(s.listed[0].total_length == 32U);
    CHECK(s.listed[0].controller_id == 1U);
    CHECK(strcmp(pel_event_type_name(0x03U), "Power-on or Reset") == 0);
    CHECK(strcmp(pel_event_type_name(0x77U), "Reserved/Unknown") == 0);
}

static void test_pel_truncated_and_malformed(void)
{
    U8 buf[PEL_TEST_BUF_LEN];
    struct pel_summary s;
    size_t off;

    /* Buffer ends inside the second event. */
    build_pel_header(buf, 2U, 1024U);
    off = 512U + build_pel_event(buf, 512U, 0x01U, 8U);
    (void)build_pel_event(buf, off, 0x02U, 64U);
    CHECK(parse_pel_events(buf, off + 30U, 512U, 2U, &s) == 0);
    CHECK(s.events_parsed == 1U);
    CHECK(s.truncated);
    CHECK(!s.malformed);

    /* EHL too small to hold the fixed 24-byte header. */
    build_pel_header(buf, 1U, 1024U);
    (void)build_pel_event(buf, 512U, 0x01U, 0U);
    buf[512U + 2U] = 3U;
    CHECK(parse_pel_events(buf, 1024U, 512U, 1U, &s) == 0);
    CHECK(s.events_parsed == 0U);
    CHECK(s.malformed);

    /* TNEV cap is honoured even when more bytes follow. */
    build_pel_header(buf, 1U, 1024U);
    off = 512U + build_pel_event(buf, 512U, 0x01U, 0U);
    (void)build_pel_event(buf, off, 0x02U, 0U);
    CHECK(parse_pel_events(buf, 1024U, 512U, 1U, &s) == 0);
    CHECK(s.events_parsed == 1U);

    CHECK(parse_pel_header(buf, PEL_HEADER_LEN - 1U, &(struct pel_header){0}) == -1);
    CHECK(parse_pel_events(NULL, 1024U, 512U, 0U, &s) == -1);
}

/* ---- OCP C0h tests --------------------------------------------------- */

static void build_ocp_ext(U8 buf[OCP_SMART_EXT_LEN])
{
    static const U8 guid[16] = {
        0xC5U, 0xAFU, 0x10U, 0x28U, 0xEAU, 0xBFU, 0xF2U, 0xA4U,
        0x9CU, 0x4FU, 0x6FU, 0x7CU, 0xC9U, 0x14U, 0xD5U, 0xAFU
    };

    memset(buf, 0, OCP_SMART_EXT_LEN);
    put_le128(buf, 0, 555000111222ULL);  /* Physical Media Units Written */
    put_le128(buf, 16, 444000111222ULL); /* Physical Media Units Read */
    put_le_n(buf, 32, 17U, 6U);          /* Bad User raw */
    put_le16(buf, 38, 98U);              /* Bad User normalized */
    put_le_n(buf, 40, 3U, 6U);           /* Bad System raw */
    put_le16(buf, 46, 99U);              /* Bad System normalized */
    put_le64(buf, 48, 42U);              /* XOR Recovery */
    put_le64(buf, 56, 1U);               /* Uncorrectable Read Errors */
    put_le64(buf, 64, 9001U);            /* Soft ECC Errors */
    put_le32(buf, 72, 10U);              /* E2E detected */
    put_le32(buf, 76, 9U);               /* E2E corrected */
    buf[80] = 4U;                        /* System Data % Used */
    put_le_n(buf, 81, 123456U, 7U);      /* Refresh Counts */
    put_le32(buf, 88, 800U);             /* User Erase Max */
    put_le32(buf, 92, 120U);             /* User Erase Min */
    buf[96] = 5U;                        /* Thermal events */
    buf[97] = 1U;                        /* Thermal status: level 1 */
    buf[98] = 0U;                        /* DSSD errata */
    put_le16(buf, 99, 0U);               /* DSSD point */
    put_le16(buf, 101, 5U);              /* DSSD minor */
    buf[103] = 2U;                       /* DSSD major */
    put_le64(buf, 104, 77U);             /* PCIe Correctable */
    put_le32(buf, 112, 6U);              /* Incomplete Shutdowns */
    buf[120] = 88U;                      /* % Free Blocks */
    put_le16(buf, 128, 120U);            /* Capacitor Health */
    put_le64(buf, 136, 31415U);          /* Unaligned I/O */
    put_le64(buf, 144, 2U);              /* Security Version */
    put_le64(buf, 152, 209715200U);      /* Total NUSE */
    put_le128(buf, 160, 11U);            /* PLP Start Count */
    put_le128(buf, 176, 3072000000000ULL); /* Endurance Estimate */
    put_le64(buf, 192, 4U);              /* PCIe Link Retraining */
    put_le64(buf, 200, 55U);             /* Power State Changes */
    put_le16(buf, 494, 4U);              /* Log Page Version */
    memcpy(&buf[496], guid, sizeof(guid));
}

static void test_ocp_ext_parse(void)
{
    U8 buf[OCP_SMART_EXT_LEN];
    struct ocp_smart_ext e;

    build_ocp_ext(buf);
    CHECK(parse_ocp_smart_ext(buf, sizeof(buf), &e) == 0);
    CHECK_U128_EQ(e.physical_media_units_written, 555000111222ULL);
    CHECK_U128_EQ(e.physical_media_units_read, 444000111222ULL);
    CHECK(e.bad_user_nand_blocks_raw == 17U);
    CHECK(e.bad_user_nand_blocks_norm == 98U);
    CHECK(e.bad_system_nand_blocks_valid);
    CHECK(e.bad_system_nand_blocks_raw == 3U);
    CHECK(e.bad_system_nand_blocks_norm == 99U);
    CHECK(e.xor_recovery_count == 42U);
    CHECK(e.uncorrectable_read_error_count == 1U);
    CHECK(e.soft_ecc_error_count == 9001U);
    CHECK(e.e2e_detected_errors == 10U);
    CHECK(e.e2e_corrected_errors == 9U);
    CHECK(e.system_data_pct_used == 4U);
    CHECK(e.refresh_counts == 123456U);
    CHECK(e.user_data_erase_count_max == 800U);
    CHECK(e.user_data_erase_count_min == 120U);
    CHECK(e.thermal_throttling_event_count == 5U);
    CHECK(e.thermal_throttling_status == 1U);
    CHECK(e.dssd_spec_major == 2U);
    CHECK(e.dssd_spec_minor == 5U);
    CHECK(e.dssd_spec_point == 0U);
    CHECK(e.pcie_correctable_error_count == 77U);
    CHECK(e.incomplete_shutdowns == 6U);
    CHECK(e.pct_free_blocks == 88U);
    CHECK(e.capacitor_health == 120U);
    CHECK(e.unaligned_io_count == 31415U);
    CHECK(e.security_version_number == 2U);
    CHECK(e.total_nuse == 209715200U);
    CHECK_U128_EQ(e.plp_start_count, 11U);
    CHECK_U128_EQ(e.endurance_estimate_bytes, 3072000000000ULL);
    CHECK(e.pcie_link_retraining_count == 4U);
    CHECK(e.power_state_change_count == 55U);
    CHECK(e.log_page_version == 4U);
    CHECK(e.guid_matches_ocp);

    CHECK(parse_ocp_smart_ext(buf, OCP_SMART_EXT_LEN - 1U, &e) == -1);
    CHECK(parse_ocp_smart_ext(NULL, OCP_SMART_EXT_LEN, &e) == -1);
}

static void test_ocp_ext_bad_system_invalid_and_guid_mismatch(void)
{
    U8 buf[OCP_SMART_EXT_LEN];
    struct ocp_smart_ext e;
    unsigned int i;

    build_ocp_ext(buf);
    for (i = 0U; i < 8U; i++)
    {
        buf[40U + i] = 0xFFU;
    }
    buf[496] = 0x00U; /* break the GUID */
    CHECK(parse_ocp_smart_ext(buf, sizeof(buf), &e) == 0);
    CHECK(!e.bad_system_nand_blocks_valid);
    CHECK(!e.guid_matches_ocp);
    /* Other fields are unaffected. */
    CHECK(e.bad_user_nand_blocks_raw == 17U);
}

/* ---- log page fetch classification ----------------------------------- */

/* Status values below use the Linux passthru ioctl encoding that
 * send_admin_cmd() returns: SC in bits [7:0], SCT in bits [10:8],
 * DNR at bit 14 (so an SC=02h completion with DNR set arrives as
 * 0x4002, not 0x0002). -1 is the ioctl/transport failure result. */
static void test_log_page_fetch_classification(void)
{
    /* Success (SC=00h) is OK for required and optional pages. */
    CHECK(classify_log_page_fetch(NVME_LID_SUPPORTED_LOG_PAGES, 0) == LOG_PAGE_FETCH_OK);
    CHECK(classify_log_page_fetch(NVME_LID_SMART_HEALTH, 0) == LOG_PAGE_FETCH_OK);
    CHECK(classify_log_page_fetch(NVME_LID_PERSISTENT_EVENT_LOG, 0) == LOG_PAGE_FETCH_OK);
    CHECK(classify_log_page_fetch(NVME_LID_OCP_SMART_EXT, 0) == LOG_PAGE_FETCH_OK);

    /* SC/SCT are extracted by field, never by whole-value compare. */
    CHECK(nvme_status_sc(0x4002) == 0x02U); /* SC=02h with DNR set */
    CHECK(nvme_status_sct(0x4002) == 0U);
    CHECK(nvme_status_sc(0x0102) == 0x02U);
    CHECK(nvme_status_sct(0x0102) == 1U);
    CHECK(nvme_status_sc(0x000B) == 0x0BU);
    CHECK(nvme_status_sct(0x000B) == 0U);

    /* SC=02h (Generic Invalid Field in Command) on an optional
     * page: the device does not support it - skip, do not fail
     * the run. This is the QEMU case for LID 00h and PEL. */
    CHECK(classify_log_page_fetch(NVME_LID_SUPPORTED_LOG_PAGES, 0x02) ==
          LOG_PAGE_FETCH_SKIPPED_UNSUPPORTED);
    CHECK(classify_log_page_fetch(NVME_LID_PERSISTENT_EVENT_LOG, 0x02) ==
          LOG_PAGE_FETCH_SKIPPED_UNSUPPORTED);
    CHECK(classify_log_page_fetch(NVME_LID_OCP_SMART_EXT, 0x02) ==
          LOG_PAGE_FETCH_SKIPPED_UNSUPPORTED);
    /* DNR (bit 14) alongside SC=02h must not change the outcome. */
    CHECK(classify_log_page_fetch(NVME_LID_SUPPORTED_LOG_PAGES, 0x4002) ==
          LOG_PAGE_FETCH_SKIPPED_UNSUPPORTED);
    CHECK(classify_log_page_fetch(NVME_LID_PERSISTENT_EVENT_LOG, 0x4002) ==
          LOG_PAGE_FETCH_SKIPPED_UNSUPPORTED);

    /* SMART/Health is required for the verdict: SC=02h there is
     * still an execution error. */
    CHECK(classify_log_page_fetch(NVME_LID_SMART_HEALTH, 0x02) ==
          LOG_PAGE_FETCH_EXEC_ERROR);
    CHECK(classify_log_page_fetch(NVME_LID_SMART_HEALTH, 0x4002) ==
          LOG_PAGE_FETCH_EXEC_ERROR);

    /* Transport failure (ioctl returned -1): the device never
     * answered, so this is never a skip. */
    CHECK(classify_log_page_fetch(NVME_LID_SUPPORTED_LOG_PAGES, -1) ==
          LOG_PAGE_FETCH_EXEC_ERROR);
    CHECK(classify_log_page_fetch(NVME_LID_PERSISTENT_EVENT_LOG, -1) ==
          LOG_PAGE_FETCH_EXEC_ERROR);
    CHECK(classify_log_page_fetch(NVME_LID_OCP_SMART_EXT, -1) ==
          LOG_PAGE_FETCH_EXEC_ERROR);
    CHECK(classify_log_page_fetch(NVME_LID_SMART_HEALTH, -1) ==
          LOG_PAGE_FETCH_EXEC_ERROR);

    /* Other device statuses stay execution errors, e.g. SC=0Bh
     * (Invalid Namespace or Format). */
    CHECK(classify_log_page_fetch(NVME_LID_PERSISTENT_EVENT_LOG, 0x0B) ==
          LOG_PAGE_FETCH_EXEC_ERROR);
    CHECK(classify_log_page_fetch(NVME_LID_SUPPORTED_LOG_PAGES, 0x0B) ==
          LOG_PAGE_FETCH_EXEC_ERROR);
    CHECK(classify_log_page_fetch(NVME_LID_OCP_SMART_EXT, 0x0B) ==
          LOG_PAGE_FETCH_EXEC_ERROR);

    /* SC=02h under a non-Generic SCT is a different status, not
     * Invalid Field in Command, and must not skip. */
    CHECK(classify_log_page_fetch(NVME_LID_PERSISTENT_EVENT_LOG, 0x0102) ==
          LOG_PAGE_FETCH_EXEC_ERROR);

    /* Pages outside the optional set (e.g. Telemetry
     * Host-Initiated, LID 07h) keep the pre-existing behaviour:
     * SC=02h is an execution error. */
    CHECK(classify_log_page_fetch(0x07U, 0x02) == LOG_PAGE_FETCH_EXEC_ERROR);
}

/* ---- misc ------------------------------------------------------------ */

static void test_exit_code_mapping(void)
{
    CHECK(health_verdict_exit_code(HEALTH_PASS) == 0);
    CHECK(health_verdict_exit_code(HEALTH_WARN) == 2);
    CHECK(health_verdict_exit_code(HEALTH_FAIL) == 3);
    CHECK(strcmp(health_verdict_name(HEALTH_PASS), "PASS") == 0);
    CHECK(strcmp(health_verdict_name(HEALTH_WARN), "WARN") == 0);
    CHECK(strcmp(health_verdict_name(HEALTH_FAIL), "FAIL") == 0);
}

/* ---- status decoding tests ------------------------------------------ */

static void test_status_decode(void)
{
    char buf[128];

    CHECK(nvme_status_sc(0x4002) == 0x02U);
    CHECK(nvme_status_dnr(0x4002));
    CHECK(!nvme_status_more(0x4002));
    CHECK(nvme_status_more(0x2000));
    CHECK(strcmp(nvme_sct_name(0U), "Generic") == 0);
    CHECK(strcmp(nvme_sc_name(0U, 0x02U), "Invalid Field in Command") == 0);
    CHECK(strcmp(nvme_sc_name(0U, 0x0BU), "Invalid Namespace or Format") == 0);
    CHECK(strcmp(nvme_sc_name(1U, 0x80U), "LBA Out of Range") == 0);
    CHECK(strcmp(nvme_sc_name(1U, 0x1CU), "Device Self-test In Progress") == 0);
    CHECK(strcmp(nvme_sc_name(2U, 0x81U), "Unrecovered Read Error") == 0);
    CHECK(strcmp(nvme_sc_name(3U, 0x02U), "Asymmetric Access Inaccessible") == 0);
    CHECK(strcmp(nvme_sc_name(7U, 0x42U), "Vendor Specific SC") == 0);
    CHECK(nvme_status_describe(0x02, buf, sizeof(buf)) > 0);
    CHECK(strstr(buf, "Invalid Field in Command") != NULL);
    CHECK(nvme_status_describe(-1, buf, sizeof(buf)) == -1);
    CHECK(nvme_status_describe(0x02, NULL, sizeof(buf)) == -1);
}

/* ---- Identify tests --------------------------------------------------- */

static void build_identify_ctrl(U8 buf[IDENTIFY_CTRL_LEN])
{
    memset(buf, 0, IDENTIFY_CTRL_LEN);
    put_le16(buf, 0, 0x1B36U);
    put_le16(buf, 2, 0x1B36U);
    memcpy(&buf[4], "SYNTHETIC12345678   ", 20U);
    memcpy(&buf[24], "Synthetic NVMe Ctrl                     ", 40U);
    memcpy(&buf[64], "FW1.0   ", 8U);
    buf[72] = 6U;
    buf[73] = 0xABU; buf[74] = 0xCDU; buf[75] = 0xEFU;
    buf[76] = 0x03U;
    buf[77] = 6U;                       /* MDTS */
    put_le16(buf, 78, 7U);              /* CNTLID */
    put_le32(buf, 80, 0x00020000U);     /* VER 2.0.0 */
    put_le32(buf, 84, 1000U);
    put_le32(buf, 88, 2000U);
    put_le32(buf, 92, 0x200U);          /* OAES */
    put_le32(buf, 96, 0x04U);           /* CTRATT */
    put_le16(buf, 100, 0x0003U);        /* RRLS */
    buf[102] = 0x01U;                   /* BPCAP */
    put_le32(buf, 104, 5000U);          /* NSSL */
    buf[108] = 0x02U;                   /* PLSI */
    buf[111] = 1U;                      /* CNTRLTYPE I/O */
    buf[112] = 0xDEU; buf[127] = 0xADU; /* FGUID ends */
    put_le16(buf, 128, 11U);
    put_le16(buf, 130, 22U);
    put_le16(buf, 132, 33U);
    put_le16(buf, 252, 0x0001U);        /* NVMSR */
    buf[254] = 0x03U;                   /* VWCI */
    buf[255] = 0x01U;                   /* MEC */
    put_le16(buf, 256, 0x0017U);        /* OACS */
    buf[258] = 3U;                      /* ACL */
    buf[259] = 7U;                      /* AERL */
    buf[260] = 0x16U;                   /* FRMW */
    buf[261] = 0x0FU;                   /* LPA */
    buf[262] = 15U;                     /* ELPE */
    buf[263] = 4U;                      /* NPSS */
    buf[264] = 1U;                      /* AVSCC */
    buf[265] = 1U;                      /* APSTA */
    put_le16(buf, 266, 273U + 80U);     /* WCTEMP 80 C */
    put_le16(buf, 268, 273U + 90U);     /* CCTEMP 90 C */
    put_le16(buf, 270, 10U);            /* MTFA */
    put_le32(buf, 272, 1024U);          /* HMPRE */
    put_le32(buf, 276, 256U);           /* HMMIN */
    put_le128(buf, 280, 1000000000000ULL); /* TNVMCAP 1 TB */
    put_le128(buf, 296, 250000000000ULL);
    put_le32(buf, 312, 0x11U);          /* RPMBS */
    put_le16(buf, 316, 5U);             /* EDSTT */
    buf[318] = 1U;                      /* DSTO */
    buf[319] = 1U;                      /* FWUG */
    put_le16(buf, 320, 0U);             /* KAS */
    put_le16(buf, 322, 3U);             /* HCTMA */
    put_le16(buf, 324, 273U + 10U);
    put_le16(buf, 326, 273U + 85U);
    put_le32(buf, 328, 0x07U);          /* SANICAP */
    put_le32(buf, 332, 4U);             /* HMMINDS */
    put_le16(buf, 336, 32U);            /* HMMAXD */
    put_le16(buf, 338, 3U);             /* NSETIDMAX */
    put_le16(buf, 340, 2U);             /* ENDGIDMAX */
    buf[342] = 10U;                     /* ANATT */
    buf[343] = 0x03U;                   /* ANACAP */
    put_le32(buf, 344, 16U);            /* ANAGRPMAX */
    put_le32(buf, 348, 4U);             /* NANAGRPID */
    put_le32(buf, 352, 8U);             /* PELS */
    put_le16(buf, 356, 1U);             /* Domain ID */
    put_le128(buf, 366, 500000000000ULL); /* MEGCAP */
    buf[512] = 0x66U;                   /* SQES */
    buf[513] = 0x66U;                   /* CQES */
    put_le16(buf, 514, 1024U);          /* MAXCMD */
    put_le32(buf, 516, 4U);             /* NN */
    put_le16(buf, 520, 0x00FFU);        /* ONCS */
    put_le16(buf, 522, 0x0003U);        /* FUSES */
    buf[524] = 0x03U;                   /* FNA */
    buf[525] = 1U;                      /* VWC */
    put_le16(buf, 526, 7U);             /* AWUN */
    put_le16(buf, 528, 7U);             /* AWUPF */
    buf[530] = 1U;                      /* NVSCC */
    buf[531] = 0x07U;                   /* NWPC */
    put_le16(buf, 532, 0U);             /* ACWU */
    put_le16(buf, 534, 0x0001U);        /* OCFS */
    put_le32(buf, 536, 0x000F0001U);    /* SGLS */
    put_le32(buf, 540, 1024U);          /* MNAN */
    memcpy(&buf[768], "nqn.2026-12.example:synthetic", 29U);
    put_le32(buf, 1792, 16U);           /* IOCCSZ */
    put_le32(buf, 1796, 16U);           /* IORCSZ */
    put_le16(buf, 1800, 4U);            /* ICDOFF */
    buf[1802] = 0x01U;                  /* FCATT */
    buf[1803] = 16U;                    /* MSDBD */
    put_le16(buf, 1804, 0x0003U);       /* OFC */
    put_le16(buf, 2048, 900U);          /* PSD0 MP */
    put_le32(buf, 2052, 100U);          /* PSD0 ENLAT */
    put_le32(buf, 2056, 200U);          /* PSD0 EXLAT */
}

static void test_identify_controller(void)
{
    U8 buf[IDENTIFY_CTRL_LEN];
    struct identify_controller c;
    char ver[32];

    build_identify_ctrl(buf);
    CHECK(parse_identify_controller(buf, sizeof(buf), &c) == 0);
    CHECK(c.vid == 0x1B36U);
    CHECK(strcmp(c.sn, "SYNTHETIC12345678") == 0);
    CHECK(strcmp(c.mn, "Synthetic NVMe Ctrl") == 0);
    CHECK(strcmp(c.fr, "FW1.0") == 0);
    CHECK(c.mdts == 6U);
    CHECK(c.cntlid == 7U);
    CHECK(format_nvme_version(c.ver, ver, sizeof(ver)) > 0);
    CHECK(strcmp(ver, "2.0.0") == 0);
    CHECK(c.oaes == 0x200U);
    CHECK(c.ctratt == 0x04U);
    CHECK(c.cntrltype == 1U);
    CHECK(strcmp(nvme_controller_type_name(c.cntrltype), "I/O controller") == 0);
    CHECK(c.fguid[0] == 0xDEU && c.fguid[15] == 0xADU);
    CHECK(c.crdt1 == 11U && c.crdt2 == 22U && c.crdt3 == 33U);
    CHECK(c.wctemp_kelvin == 273U + 80U);
    CHECK(c.cctemp_kelvin == 273U + 90U);
    CHECK_U128_EQ(c.tnvmcap, 1000000000000ULL);
    CHECK_U128_EQ(c.unvmcap, 250000000000ULL);
    CHECK(c.sanicap == 0x07U);
    CHECK(c.hmminds == 4U && c.hmmaxd == 32U);
    CHECK(c.nsetidmax == 3U && c.endgidmax == 2U);
    CHECK(c.anatt == 10U && c.anacap == 0x03U);
    CHECK(c.anagrpmax == 16U && c.nanagrpid == 4U && c.pels == 8U);
    CHECK(c.nn == 4U);
    CHECK(c.awun == 7U && c.sgls == 0x000F0001U && c.mnan == 1024U);
    CHECK(strcmp(c.subnqn, "nqn.2026-12.example:synthetic") == 0);
    CHECK(c.ioccsz == 16U && c.msdbd == 16U && c.ofc == 0x0003U);
    CHECK(c.ps_max_power[0] == 900U);
    CHECK(c.ps_entry_latency_us[0] == 100U);
    CHECK(parse_identify_controller(buf, IDENTIFY_CTRL_LEN - 1U, &c) == -1);
    CHECK(parse_identify_controller(NULL, IDENTIFY_CTRL_LEN, &c) == -1);
}

static void build_identify_ns(U8 buf[IDENTIFY_NS_LEN])
{
    memset(buf, 0, IDENTIFY_NS_LEN);
    put_le64(buf, 0, 1953125000ULL);    /* NSZE (1 TB / 512) */
    put_le64(buf, 8, 1953125000ULL);
    put_le64(buf, 16, 1000000ULL);
    buf[24] = 0x0BU;                    /* NSFEAT */
    buf[25] = 2U;                       /* NLBAF: 3 formats */
    buf[26] = 1U;                       /* FLBAS: format 1 active */
    buf[27] = 1U;                       /* MC */
    buf[28] = 0x1FU;                    /* DPC */
    buf[29] = 0U;                       /* DPS */
    buf[30] = 1U;                       /* NMIC */
    buf[31] = 0x7FU;                    /* RESCAP */
    buf[32] = 0x80U;                    /* FPI */
    buf[33] = 0x07U;                    /* DLFEAT */
    put_le16(buf, 34, 7U);
    put_le16(buf, 36, 7U);
    put_le16(buf, 38, 0U);
    put_le16(buf, 40, 7U);
    put_le16(buf, 42, 0U);
    put_le16(buf, 44, 7U);
    put_le16(buf, 46, 0U);
    put_le128(buf, 48, 1000000000000ULL);
    put_le16(buf, 64, 7U);              /* NPWG */
    put_le16(buf, 66, 7U);
    put_le16(buf, 68, 0U);
    put_le16(buf, 70, 0U);
    put_le16(buf, 72, 7U);              /* NOWS */
    put_le16(buf, 74, 0U);
    put_le32(buf, 76, 0U);
    buf[80] = 0U;
    put_le32(buf, 92, 3U);              /* ANAGRPID */
    buf[99] = 0U;
    put_le16(buf, 100, 1U);             /* NSETID */
    put_le16(buf, 102, 1U);             /* ENDGID */
    buf[104] = 0x11U; buf[119] = 0x22U; /* NGUID */
    buf[120] = 0x33U;                   /* EUI64 */
    /* LBAF 0: 512B, LBAF 1: 4096B + 8B metadata, LBAF 2: 512B RP2 */
    put_le16(buf, 128, 0U); buf[130] = 9U;  buf[131] = 0U;
    put_le16(buf, 132, 8U); buf[134] = 12U; buf[135] = 1U;
    put_le16(buf, 136, 0U); buf[138] = 9U;  buf[139] = 2U;
}

static void test_identify_namespace(void)
{
    U8 buf[IDENTIFY_NS_LEN];
    struct identify_namespace ns;

    build_identify_ns(buf);
    CHECK(parse_identify_namespace(buf, sizeof(buf), &ns) == 0);
    CHECK(ns.nsze == 1953125000ULL);
    CHECK(ns.nuse == 1000000ULL);
    CHECK(ns.nlbaf == 2U);
    CHECK(ns.lbaf_count == 3U);
    CHECK(ns.active_lbaf_index == 1U);
    CHECK(ns.lba_size_bytes == 4096U);
    CHECK(ns.lbaf[0].lbads == 9U);
    CHECK(ns.lbaf[1].metadata_size == 8U);
    CHECK(ns.lbaf[2].relative_performance == 2U);
    CHECK(!ns.metadata_in_extended_lba);
    CHECK_U128_EQ(ns.nvmcap, 1000000000000ULL);
    CHECK(ns.anagrpid == 3U && ns.nsetid == 1U && ns.endgid == 1U);
    CHECK(ns.nguid[0] == 0x11U && ns.eui64[0] == 0x33U);

    /* Extended LBA metadata bit + format 0. */
    buf[26] = 0x10U;
    CHECK(parse_identify_namespace(buf, sizeof(buf), &ns) == 0);
    CHECK(ns.active_lbaf_index == 0U);
    CHECK(ns.lba_size_bytes == 512U);
    CHECK(ns.metadata_in_extended_lba);

    /* Implausible LBADS yields unknown LBA size, not a crash. */
    build_identify_ns(buf);
    buf[134] = 3U;
    CHECK(parse_identify_namespace(buf, sizeof(buf), &ns) == 0);
    CHECK(ns.lba_size_bytes == 0U);
    CHECK(parse_identify_namespace(buf, IDENTIFY_NS_LEN - 1U, &ns) == -1);
}

static void test_cns_lists(void)
{
    U8 buf[4096];
    U32 ids[8];
    struct ns_descriptor descs[4];
    struct uuid_entry uuids[4];
    int n;

    memset(buf, 0, sizeof(buf));
    put_le32(buf, 0, 1U);
    put_le32(buf, 4, 2U);
    put_le32(buf, 8, 5U);
    n = parse_nsid_list(buf, sizeof(buf), ids, 8U);
    CHECK(n == 3);
    CHECK(ids[0] == 1U && ids[1] == 2U && ids[2] == 5U);
    CHECK(parse_nsid_list(buf, 0U, ids, 8U) == 0);
    CHECK(parse_nsid_list(NULL, sizeof(buf), ids, 8U) == -1);

    /* NS descriptors: EUI64 (8) then NGUID (16). */
    memset(buf, 0, sizeof(buf));
    buf[0] = 1U; buf[1] = 8U; buf[4] = 0xAAU;
    buf[12] = 2U; buf[13] = 16U; buf[16] = 0xBBU;
    n = parse_ns_descriptors(buf, sizeof(buf), descs, 4U);
    CHECK(n == 2);
    CHECK(descs[0].nid_type == 1U && descs[0].nid[0] == 0xAAU);
    CHECK(descs[1].nid_type == 2U && descs[1].nid_length == 16U);
    CHECK(strcmp(ns_descriptor_type_name(3U), "UUID") == 0);

    /* Truncated descriptor stops the walk. */
    memset(buf, 0, sizeof(buf));
    buf[0] = 2U; buf[1] = 16U;
    n = parse_ns_descriptors(buf, 8U, descs, 4U);
    CHECK(n == 0);

    memset(buf, 0, sizeof(buf));
    buf[0] = 0x42U;
    n = parse_uuid_list(buf, sizeof(buf), uuids, 4U);
    CHECK(n == 4);
    CHECK(uuids[0].present);
    CHECK(!uuids[1].present);
    CHECK(uuids[0].uuid[0] == 0x42U);
}

static void test_supported_log_pages_parse(void)
{
    U8 buf[SUPPORTED_LOG_PAGES_LEN];
    struct supported_log_pages pages;

    memset(buf, 0, sizeof(buf));
    put_le32(buf, 0x02U * 4U, 1U);
    put_le32(buf, 0x0DU * 4U, 3U); /* supported + IOS bit */
    put_le32(buf, 0xC0U * 4U, 1U);
    CHECK(parse_supported_log_pages(buf, sizeof(buf), &pages) == 0);
    CHECK(pages.supported[0x02U]);
    CHECK(pages.supported[0x0DU]);
    CHECK(pages.io_command_set_specific[0x0DU]);
    CHECK(!pages.supported[0x01U]);
    CHECK(pages.supported_count == 3U);
    CHECK(parse_supported_log_pages(buf, 100U, &pages) == -1);
}

/* ---- log page parser tests ------------------------------------------- */

static void test_error_info_log(void)
{
    U8 buf[256];
    struct error_info_log log;

    memset(buf, 0, sizeof(buf));
    /* Entry 0: error count 5, Generic SC 02h, DNR set. */
    put_le64(buf, 0, 5U);
    put_le16(buf, 8, 1U);
    put_le16(buf, 10, 42U);
    put_le16(buf, 12, (U16)((1U << 15U) | (0x02U << 1U) | 1U));
    put_le16(buf, 14, (U16)((10U << 8U) | 3U));
    put_le64(buf, 16, 123456ULL);
    put_le32(buf, 24, 2U);
    put_le64(buf, 32, 0xDEADBEEFULL);
    /* Entry 1: empty (count 0). Entry 2: media error. */
    put_le64(buf, 128, 6U);
    put_le16(buf, 128 + 12, (U16)((2U << 9U) | (0x81U << 1U)));

    CHECK(parse_error_info_log(buf, sizeof(buf), &log) == 0);
    CHECK(log.slots_scanned == 4U);
    CHECK(log.entry_count == 2U);
    CHECK(log.newest_error_count == 6U);
    CHECK(log.entries[0].error_count == 5U);
    CHECK(log.entries[0].sc == 0x02U && log.entries[0].sct == 0U);
    CHECK(log.entries[0].dnr && log.entries[0].phase_tag);
    CHECK(log.entries[0].lba == 123456ULL && log.entries[0].nsid == 2U);
    CHECK(log.entries[1].sct == 2U && log.entries[1].sc == 0x81U);
    CHECK(parse_error_info_log(buf, 10U, &log) == 0);
    CHECK(log.entry_count == 0U);
    CHECK(parse_error_info_log(NULL, sizeof(buf), &log) == -1);
}

static void test_fw_slot_and_changed_ns(void)
{
    U8 buf[4096];
    struct fw_slot_info fw;
    U32 ids[8];
    bool overflow = false;
    int n;

    memset(buf, 0, sizeof(buf));
    buf[0] = (U8)(2U | (3U << 4U)); /* active 2, next 3 */
    memcpy(&buf[8], "FW1.0   ", 8U);
    memcpy(&buf[16], "FW2.0   ", 8U);
    memcpy(&buf[24], "FW3.0   ", 8U);
    CHECK(parse_fw_slot_info(buf, FW_SLOT_INFO_LEN, &fw) == 0);
    CHECK(fw.active_slot == 2U && fw.next_slot == 3U);
    CHECK(strcmp(fw.revision[1], "FW2.0") == 0);
    CHECK(fw.slot_populated[0] && !fw.slot_populated[3]);
    CHECK(parse_fw_slot_info(buf, 100U, &fw) == -1);

    memset(buf, 0, sizeof(buf));
    put_le32(buf, 0, 7U);
    put_le32(buf, 4, 0xFFFFFFFFU);
    n = parse_changed_ns_list(buf, sizeof(buf), ids, 8U, &overflow);
    CHECK(n == 1 && ids[0] == 7U && overflow);
}

static void test_commands_supported(void)
{
    U8 buf[CMD_SUPPORTED_LEN];
    struct commands_supported cmds;
    struct supported_entries entries;

    memset(buf, 0, sizeof(buf));
    put_le32(buf, 0x02U * 4U, CMD_EFFECT_CSUPP);          /* admin Get Log */
    put_le32(buf, 0x06U * 4U, CMD_EFFECT_CSUPP | CMD_EFFECT_CCC);
    put_le32(buf, 1024U + 0x02U * 4U, CMD_EFFECT_CSUPP);  /* IO Read */
    CHECK(parse_commands_supported(buf, sizeof(buf), &cmds) == 0);
    CHECK(cmds.admin_supported_count == 2U);
    CHECK(cmds.io_supported_count == 1U);
    CHECK(commands_supported_admin(&cmds, 0x06U));
    CHECK(!commands_supported_admin(&cmds, 0x80U));
    CHECK(commands_supported_io(&cmds, 0x02U));
    CHECK(parse_commands_supported(buf, 2048U, &cmds) == -1);

    memset(buf, 0, sizeof(buf));
    put_le32(buf, 0x01U * 4U, 1U);
    put_le32(buf, 0x02U * 4U, 1U);
    CHECK(parse_supported_entries(buf, 1024U, &entries) == 0);
    CHECK(entries.supported_count == 2U);
    CHECK(supported_entries_has(&entries, 0x01U));
    CHECK(!supported_entries_has(&entries, 0x03U));
}

static void test_self_test_log(void)
{
    U8 buf[DEVICE_SELF_TEST_LEN];
    struct device_self_test_log log;

    memset(buf, 0, sizeof(buf));
    buf[0] = 2U;   /* extended test running */
    buf[1] = 45U;  /* 45% complete */
    buf[4] = (U8)((1U << 4U) | 0U); /* short, completed OK */
    put_le64(buf, 8, 8000U);
    put_le32(buf, 16, 1U);
    buf[32] = (U8)((2U << 4U) | 7U); /* extended, failed segments */
    buf[33] = 3U;                    /* segment 3 */
    put_le64(buf, 36, 8100U);
    put_le64(buf, 48, 999ULL);
    CHECK(parse_device_self_test(buf, sizeof(buf), &log) == 0);
    CHECK(log.current_operation == 2U && log.completion_pct == 45U);
    CHECK(log.result_count == 2U);
    CHECK(log.results[0].result_code == 0U && log.results[0].test_code == 1U);
    CHECK(log.results[1].result_code == 7U && log.results[1].segment_number == 3U);
    CHECK(log.results[1].failing_lba == 999ULL);
    CHECK(strcmp(self_test_result_name(0U), "Completed without error") == 0);
    CHECK(parse_device_self_test(buf, 100U, &log) == -1);
}

static void test_telemetry_and_eg(void)
{
    U8 buf[512];
    struct telemetry_header th;
    struct endurance_group_info eg;
    struct predictable_latency pl;

    memset(buf, 0, sizeof(buf));
    buf[0] = 0x07U;
    buf[5] = 0x01U; buf[6] = 0x02U; buf[7] = 0x03U;
    put_le16(buf, 8, 10U);
    put_le16(buf, 10, 20U);
    put_le16(buf, 12, 30U);
    put_le32(buf, 16, 40U);
    put_le16(buf, 382, 9U);
    CHECK(parse_telemetry_header(buf, sizeof(buf), &th) == 0);
    CHECK(th.data_area1_last_block == 10U && th.data_area4_last_block == 40U);
    CHECK(th.generation_number == 9U);

    memset(buf, 0, sizeof(buf));
    buf[0] = 0x01U;
    put_le16(buf, 3, 2U);
    buf[5] = 90U; buf[6] = 10U; buf[7] = 25U;
    put_le128(buf, 32, 6000000U);
    put_le128(buf, 64, 2000000U);
    put_le128(buf, 80, 2100000U);
    put_le128(buf, 128, 0U);
    CHECK(parse_endurance_group_info(buf, sizeof(buf), &eg) == 0);
    CHECK(eg.endurance_group_id == 2U);
    CHECK(eg.percentage_used == 25U);
    CHECK_U128_EQ(eg.media_units_written, 2100000U);

    memset(buf, 0, sizeof(buf));
    buf[0] = 1U; buf[1] = 2U;
    put_le64(buf, 4, 100U);
    put_le64(buf, 12, 200U);
    CHECK(parse_predictable_latency(buf, sizeof(buf), &pl) == 0);
    CHECK(pl.status == 1U && pl.dtwin_reads_threshold == 100U);
    CHECK(pl.dtwin_writes_threshold == 200U);
}

static void test_ana_lba_egagg(void)
{
    U8 buf[1024];
    struct ana_log ana;
    struct lba_status_log lba;
    struct eg_event_aggregate agg;

    memset(buf, 0, sizeof(buf));
    put_le64(buf, 0, 77U);
    put_le16(buf, 8, 2U);
    put_le32(buf, 16, 1U);            /* group 1 */
    put_le32(buf, 20, 2U);            /* 2 NSIDs */
    put_le64(buf, 24, 5U);
    buf[32] = 1U;                     /* Optimized */
    put_le32(buf, 48, 10U);
    put_le32(buf, 52, 11U);
    put_le32(buf, 56, 2U);            /* group 2 */
    put_le32(buf, 60, 1U);
    buf[72] = 3U;                     /* Inaccessible */
    put_le32(buf, 88, 12U);
    CHECK(parse_ana_log(buf, sizeof(buf), &ana) == 0);
    CHECK(ana.change_count == 77U && ana.groups_stored == 2U);
    CHECK(ana.groups[0].ana_state == 1U && ana.groups[0].nsids_stored == 2U);
    CHECK(ana.groups[0].nsids[1] == 11U);
    CHECK(ana.groups[1].ana_state == 3U);
    CHECK(strcmp(ana_state_name(2U), "ANA Non-Optimized") == 0);

    /* Truncated ANA: second group descriptor missing. */
    CHECK(parse_ana_log(buf, 56U, &ana) == 0);
    CHECK(ana.truncated);

    memset(buf, 0, sizeof(buf));
    put_le32(buf, 0, 9U);
    put_le32(buf, 4, 2U);
    put_le32(buf, 8, 1000U);
    put_le64(buf, 16, 5000ULL);
    put_le32(buf, 24, 100U);
    buf[28] = 1U;
    CHECK(parse_lba_status_log(buf, 48U, &lba) == 0);
    CHECK(lba.descriptor_count == 2U && lba.descriptors_stored == 2U);
    CHECK(lba.descriptors[0].start_lba == 5000ULL);
    CHECK(lba.descriptors[0].status == 1U);
    CHECK(parse_lba_status_log(buf, 32U, &lba) == 0);
    CHECK(lba.truncated && lba.descriptors_stored == 1U);

    memset(buf, 0, sizeof(buf));
    put_le64(buf, 0, 3U);
    put_le16(buf, 8, 1U);
    put_le16(buf, 10, 2U);
    put_le16(buf, 12, 5U);
    CHECK(parse_eg_event_aggregate(buf, sizeof(buf), &agg) == 0);
    CHECK(agg.entry_count == 3U && agg.stored == 3U && agg.group_ids[2] == 5U);
    CHECK(parse_eg_event_aggregate(buf, 11U, &agg) == 0);
    CHECK(agg.truncated);
}

static void test_media_capacity_lockdown_sanitize(void)
{
    U8 buf[512];
    struct media_unit_status mu;
    struct capacity_config_list cc;
    struct lockdown_log ld;
    struct sanitize_status ss;

    memset(buf, 0, sizeof(buf));
    put_le16(buf, 0, 1U);
    put_le16(buf, 32, 7U);
    put_le16(buf, 34, 1U);
    put_le128(buf, 40, 2000000000000ULL);
    CHECK(parse_media_unit_status(buf, sizeof(buf), &mu) == 0);
    CHECK(mu.stored == 1U && mu.entries[0].media_unit_id == 7U);
    CHECK_U128_EQ(mu.entries[0].capacity_bytes, 2000000000000ULL);

    memset(buf, 0, sizeof(buf));
    put_le16(buf, 0, 2U);
    put_le16(buf, 32, 1U);
    put_le128(buf, 40, 1000000000000ULL);
    put_le16(buf, 64, 2U);
    put_le128(buf, 72, 2000000000000ULL);
    CHECK(parse_capacity_config_list(buf, sizeof(buf), &cc) == 0);
    CHECK(cc.stored == 2U && cc.entries[1].identifier == 2U);

    memset(buf, 0, sizeof(buf));
    put_le16(buf, 0, 1U);
    buf[16] = 0x80U; buf[17] = 0x00U; buf[18] = 1U;
    CHECK(parse_lockdown_log(buf, sizeof(buf), &ld) == 0);
    CHECK(ld.stored == 1U && ld.entries[0].opcode == 0x80U);
    CHECK(ld.entries[0].state == 1U);

    memset(buf, 0, sizeof(buf));
    put_le16(buf, 0, 65535U);
    put_le16(buf, 2, (U16)(1U | (2U << 3U))); /* success, 2 passes */
    put_le32(buf, 4, 0x04U);
    put_le32(buf, 8, 3600U);
    put_le32(buf, 12, 600U);
    put_le32(buf, 16, 60U);
    CHECK(parse_sanitize_status(buf, sizeof(buf), &ss) == 0);
    CHECK(ss.progress == 65535U && ss.status_code == 1U);
    CHECK(ss.passes_completed == 2U);
    CHECK(ss.est_time_block_erase_sec == 600U);
    CHECK(strcmp(sanitize_status_name(2U), "Sanitize in progress") == 0);
    CHECK(parse_sanitize_status(buf, 100U, &ss) == -1);
}

/* ---- extended health tests -------------------------------------------- */

static void test_health_ex_device_thresholds(void)
{
    U8 buf[SMART_LOG_LEN];
    struct smart_health s;
    struct health_assessment_ex ex;
    struct health_thresholds th;

    /* 75 C: WARN under fixed 70/85, PASS under device 80/90. */
    build_healthy_smart(buf);
    put_le16(buf, 1, 273U + 75U);
    CHECK(parse_smart_health(buf, sizeof(buf), &s) == 0);
    th.wctemp_kelvin = 273U + 80U;
    th.cctemp_kelvin = 273U + 90U;
    CHECK(assess_smart_health_ex(&s, &th, 1000000000000ULL, &ex) == 0);
    CHECK(ex.base.verdict == HEALTH_PASS);
    CHECK(ex.thresholds_from_device);
    CHECK(ex.warn_temp_celsius == 80 && ex.fail_temp_celsius == 90);

    /* 92 C exceeds device CCTEMP: FAIL. */
    put_le16(buf, 1, 273U + 92U);
    CHECK(parse_smart_health(buf, sizeof(buf), &s) == 0);
    CHECK(assess_smart_health_ex(&s, &th, 0, &ex) == 0);
    CHECK(ex.base.verdict == HEALTH_FAIL);
    CHECK((ex.base.fail_reasons & HEALTH_REASON_TEMP_CRITICAL) != 0U);

    /* No thresholds: fixed heuristics apply and are labelled so. */
    CHECK(assess_smart_health_ex(&s, NULL, 0, &ex) == 0);
    CHECK(!ex.thresholds_from_device);
    CHECK(ex.warn_temp_celsius == 70 && ex.fail_temp_celsius == 85);
}

static void test_health_ex_extra_rules(void)
{
    U8 buf[SMART_LOG_LEN];
    struct smart_health s;
    struct health_assessment_ex ex;

    /* Hot sensor with cool composite: FAIL via sensor rule. */
    build_healthy_smart(buf);
    put_le16(buf, 202, 273U + 95U);
    CHECK(parse_smart_health(buf, sizeof(buf), &s) == 0);
    CHECK(assess_smart_health_ex(&s, NULL, 0, &ex) == 0);
    CHECK(ex.base.verdict == HEALTH_FAIL);
    CHECK((ex.base.fail_reasons & HEALTH_REASON_SENSOR_TEMP_CRITICAL) != 0U);

    /* Warm sensor: WARN. */
    build_healthy_smart(buf);
    put_le16(buf, 202, 273U + 75U);
    CHECK(parse_smart_health(buf, sizeof(buf), &s) == 0);
    CHECK(assess_smart_health_ex(&s, NULL, 0, &ex) == 0);
    CHECK(ex.base.verdict == HEALTH_WARN);
    CHECK((ex.base.warn_reasons & HEALTH_REASON_SENSOR_TEMP_ELEVATED) != 0U);

    /* Endurance group CW: FAIL. */
    build_healthy_smart(buf);
    buf[6] = 0x01U;
    CHECK(parse_smart_health(buf, sizeof(buf), &s) == 0);
    CHECK(assess_smart_health_ex(&s, NULL, 0, &ex) == 0);
    CHECK(ex.base.verdict == HEALTH_FAIL);
    CHECK((ex.base.fail_reasons & HEALTH_REASON_EG_CRITICAL_WARNING) != 0U);

    /* Temperature time, error entries, unsafe shutdown rate: WARNs. */
    build_healthy_smart(buf);
    put_le32(buf, 192, 30U);
    put_le128(buf, 176, 2U);
    put_le128(buf, 112, 100U);  /* power cycles */
    put_le128(buf, 144, 60U);   /* unsafe shutdowns > half */
    CHECK(parse_smart_health(buf, sizeof(buf), &s) == 0);
    CHECK(assess_smart_health_ex(&s, NULL, 0, &ex) == 0);
    CHECK(ex.base.verdict == HEALTH_WARN);
    CHECK((ex.base.warn_reasons & HEALTH_REASON_TEMP_TIME) != 0U);
    CHECK((ex.base.warn_reasons & HEALTH_REASON_ERROR_LOG_ENTRIES) != 0U);
    CHECK((ex.base.warn_reasons & HEALTH_REASON_UNSAFE_SHUTDOWN_RATE) != 0U);

    /* Small sample must not trip the unsafe-shutdown heuristic. */
    build_healthy_smart(buf);
    put_le128(buf, 112, 10U);
    put_le128(buf, 144, 9U);
    CHECK(parse_smart_health(buf, sizeof(buf), &s) == 0);
    CHECK(assess_smart_health_ex(&s, NULL, 0, &ex) == 0);
    CHECK((ex.base.warn_reasons & HEALTH_REASON_UNSAFE_SHUTDOWN_RATE) == 0U);
}

static void test_health_estimates(void)
{
    U8 buf[SMART_LOG_LEN];
    struct smart_health s;
    struct health_assessment_ex ex;

    build_healthy_smart(buf);
    /* 8765 h, 12% used, 2,000,000 units written (1.024 TB). */
    CHECK(parse_smart_health(buf, sizeof(buf), &s) == 0);
    CHECK(assess_smart_health_ex(&s, NULL, 1000000000000ULL, &ex) == 0);
    CHECK_U128_EQ(ex.estimates.tbw_bytes, 1024000000000ULL);
    CHECK(ex.estimates.power_on_hours == 8765U);
    CHECK(ex.estimates.power_on_years_x100 == 99U); /* 8765*100/8766 */
    CHECK(ex.estimates.annualized_valid);
    CHECK(ex.estimates.dwpd_valid);
    /* ~1.024 TB/year on a 1 TB drive -> DWPD ~1.00 -> x100 ~102. */
    CHECK(ex.estimates.dwpd_x100 >= 100U && ex.estimates.dwpd_x100 <= 105U);
    CHECK(ex.estimates.remaining_life_valid);
    /* total = 8765*100/12 = 73041 h; remaining 64276 h = 2678 days */
    CHECK(ex.estimates.estimated_total_life_hours == 73041U);
    CHECK(ex.estimates.estimated_remaining_hours == 64276U);
    CHECK(ex.estimates.estimated_remaining_days == 2678U);

    /* 100% used: no remaining life. */
    buf[5] = 100U;
    CHECK(parse_smart_health(buf, sizeof(buf), &s) == 0);
    CHECK(assess_smart_health_ex(&s, NULL, 0, &ex) == 0);
    CHECK(ex.estimates.estimated_remaining_hours == 0U);
    CHECK(!ex.estimates.dwpd_valid); /* no capacity supplied */

    /* 0% used / 0 hours: estimates unavailable, no division by zero. */
    build_healthy_smart(buf);
    buf[5] = 0U;
    put_le128(buf, 128, 0U);
    CHECK(parse_smart_health(buf, sizeof(buf), &s) == 0);
    CHECK(assess_smart_health_ex(&s, NULL, 0, &ex) == 0);
    CHECK(!ex.estimates.annualized_valid);
    CHECK(!ex.estimates.remaining_life_valid);
    CHECK(assess_smart_health_ex(NULL, NULL, 0, &ex) == -1);

    /* Under 24 power-on hours: annualized/DWPD/life estimates are
     * withheld (a fresh drive's write burst would annualize into
     * nonsense), while raw counters still parse. */
    build_healthy_smart(buf);
    buf[5] = 50U;
    put_le128(buf, 128, 3U);
    CHECK(parse_smart_health(buf, sizeof(buf), &s) == 0);
    CHECK(assess_smart_health_ex(&s, NULL, 1000000000000ULL, &ex) == 0);
    CHECK(ex.estimates.power_on_hours == 3U);
    CHECK(!ex.estimates.annualized_valid);
    CHECK(!ex.estimates.dwpd_valid);
    CHECK(!ex.estimates.remaining_life_valid);

    /* Exactly 24 hours: estimates become available. */
    put_le128(buf, 128, 24U);
    CHECK(parse_smart_health(buf, sizeof(buf), &s) == 0);
    CHECK(assess_smart_health_ex(&s, NULL, 1000000000000ULL, &ex) == 0);
    CHECK(ex.estimates.annualized_valid);
    CHECK(ex.estimates.remaining_life_valid);
}

static void test_watch_diff_and_pel_payloads(void)
{
    U8 buf[SMART_LOG_LEN];
    struct smart_health prev, curr;
    struct health_assessment pa, ca;
    U32 diff;
    U8 payload[600];
    bool over = false;
    U16 kelvin = 0U;
    struct smart_health snap;

    build_healthy_smart(buf);
    CHECK(parse_smart_health(buf, sizeof(buf), &prev) == 0);
    CHECK(assess_smart_health(&prev, &pa) == 0);
    CHECK(smart_watch_diff(&prev, &pa, &prev, &pa, 5) == 0U);

    put_le16(buf, 1, 273U + 46U); /* +6 C */
    buf[3] = 99U;
    put_le128(buf, 160, 1U);
    CHECK(parse_smart_health(buf, sizeof(buf), &curr) == 0);
    CHECK(assess_smart_health(&curr, &ca) == 0);
    diff = smart_watch_diff(&prev, &pa, &curr, &ca, 5);
    CHECK((diff & WATCH_CHANGE_TEMPERATURE) != 0U);
    CHECK((diff & WATCH_CHANGE_SPARE) != 0U);
    CHECK((diff & WATCH_CHANGE_MEDIA_ERRORS) != 0U);
    CHECK((diff & WATCH_CHANGE_VERDICT) != 0U); /* PASS -> WARN */
    CHECK((diff & WATCH_CHANGE_PCT_USED) == 0U);

    /* +4 C is below a 5-degree delta. */
    build_healthy_smart(buf);
    put_le16(buf, 1, 273U + 44U);
    CHECK(parse_smart_health(buf, sizeof(buf), &curr) == 0);
    CHECK(assess_smart_health(&curr, &ca) == 0);
    diff = smart_watch_diff(&prev, &pa, &curr, &ca, 5);
    CHECK((diff & WATCH_CHANGE_TEMPERATURE) == 0U);

    memset(payload, 0, sizeof(payload));
    payload[0] = 1U;
    put_le16(payload, 1, 273U + 90U);
    CHECK(pel_decode_thermal_excursion(payload, 16U, &over, &kelvin) == 0);
    CHECK(over && kelvin == 273U + 90U);
    CHECK(pel_decode_thermal_excursion(payload, 2U, &over, &kelvin) == -1);

    build_healthy_smart(buf);
    memcpy(payload, buf, SMART_LOG_LEN);
    CHECK(pel_decode_smart_snapshot(payload, SMART_LOG_LEN, &snap) == 0);
    CHECK(snap.percentage_used == 12U);
    CHECK(pel_decode_smart_snapshot(payload, 100U, &snap) == -1);
}

static void test_history_and_json(void)
{
    U8 buf[SMART_LOG_LEN];
    struct smart_health s;
    struct health_assessment a;
    struct health_assessment_ex ex;
    char record[1024];
    int n;
    FILE *tmp;
    char json_buf[4096];
    size_t json_len;

    build_healthy_smart(buf);
    CHECK(parse_smart_health(buf, sizeof(buf), &s) == 0);
    CHECK(assess_smart_health(&s, &a) == 0);

    n = format_history_record(record, sizeof(record), HISTORY_FORMAT_CSV,
                              "2026-12-19T14:00:00Z", "/dev/nvme0", 1U, &s, &a);
    CHECK(n > 0);
    CHECK(strstr(record, "2026-12-19T14:00:00Z,/dev/nvme0,1,PASS,0,40,100,10,12,") == record);
    CHECK(strstr(record, "1024000000000") != NULL);
    CHECK(strstr(history_csv_header, "timestamp,device,nsid") == history_csv_header);

    n = format_history_record(record, sizeof(record), HISTORY_FORMAT_JSONL,
                              "2026-12-19T14:00:00Z", "/dev/nvme0", 1U, &s, &a);
    CHECK(n > 0);
    CHECK(record[0] == '{');
    CHECK(strstr(record, "\"verdict\":\"PASS\"") != NULL);
    CHECK(format_history_record(record, 10U, HISTORY_FORMAT_CSV,
                                "t", "d", 1U, &s, &a) == -1);
    CHECK(format_history_record(record, sizeof(record), HISTORY_FORMAT_CSV,
                                NULL, "d", 1U, &s, &a) == -1);

    CHECK(assess_smart_health_ex(&s, NULL, 0, &ex) == 0);
    tmp = tmpfile();
    CHECK(tmp != NULL);
    if (tmp != NULL)
    {
        print_smart_json(tmp, &s, &ex);
        rewind(tmp);
        json_len = fread(json_buf, 1U, sizeof(json_buf) - 1U, tmp);
        json_buf[json_len] = '\0';
        fclose(tmp);
        CHECK(json_buf[0] == '{');
        CHECK(strstr(json_buf, "\"verdict\":\"PASS\"") != NULL);
        CHECK(strstr(json_buf, "\"tbw_bytes\":\"1024000000000\"") != NULL);
        CHECK(strstr(json_buf, "\"composite_temperature_c\":40") != NULL);
        CHECK(strstr(json_buf, "\"estimated_remaining_days\":2678") != NULL);
    }
}

int main(void)
{
    test_smart_healthy_parse_and_pass();
    test_smart_rejects_bad_args();
    test_smart_spare_below_threshold_fails();
    test_smart_spare_near_threshold_warns();
    test_smart_spare_not_reported_zero_zero();
    test_smart_percentage_used_warns();
    test_smart_media_errors_warn();
    test_smart_critical_warning_bits_fail();
    test_smart_temperature_rules();
    test_smart_fail_dominates_warn();
    test_pel_buffer_size();
    test_pel_header_and_events();
    test_pel_truncated_and_malformed();
    test_ocp_ext_parse();
    test_ocp_ext_bad_system_invalid_and_guid_mismatch();
    test_log_page_fetch_classification();
    test_exit_code_mapping();
    test_status_decode();
    test_identify_controller();
    test_identify_namespace();
    test_cns_lists();
    test_supported_log_pages_parse();
    test_error_info_log();
    test_fw_slot_and_changed_ns();
    test_commands_supported();
    test_self_test_log();
    test_telemetry_and_eg();
    test_ana_lba_egagg();
    test_media_capacity_lockdown_sanitize();
    test_health_ex_device_thresholds();
    test_health_ex_extra_rules();
    test_health_estimates();
    test_watch_diff_and_pel_payloads();
    test_history_and_json();

    printf("test_parse: %d checks, %d failed\n", checks_run, checks_failed);
    if (checks_failed == 0)
    {
        printf("test_parse: ALL TESTS PASSED\n");
        return 0;
    }
    return 1;
}

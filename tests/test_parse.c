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
        unsigned __int128 a_ = (actual);                                \
        unsigned __int128 e_ = (expected);                              \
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

static void put_le128(U8 *buf, size_t off, unsigned __int128 v)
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
    put_le128(buf, 32, (((unsigned __int128)1U) << 70U) + 12345U);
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
    CHECK_U128_EQ(s.data_units_read, (((unsigned __int128)1U) << 70U) + 12345U);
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
    CHECK_U128_EQ(smart_data_units_to_bytes(~(unsigned __int128)0),
                  ~(unsigned __int128)0);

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

    printf("test_parse: %d checks, %d failed\n", checks_run, checks_failed);
    if (checks_failed == 0)
    {
        printf("test_parse: ALL TESTS PASSED\n");
        return 0;
    }
    return 1;
}

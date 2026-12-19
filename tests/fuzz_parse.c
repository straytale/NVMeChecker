/*
 * fuzz_parse.c - deterministic fuzz driver for every nvme_parse
 * parser. Feeds pseudo-random buffers (fixed seed, so failures
 * reproduce) of varying lengths - including truncated and
 * mutated-valid buffers - to all parsers and asserts only that
 * they return without crashing or reading out of bounds. Run
 * under ASan/UBSan via `make fuzz` for the memory checks to mean
 * anything; a plain run still catches crashes and hangs.
 *
 * Usage: fuzz_parse [iterations] [seed]
 */
#include "../nvme_parse.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static U64 rng_state;

static U32 rng_next(void)
{
    /* xorshift64*: deterministic across platforms. */
    U64 x = rng_state;
    x ^= x >> 12U;
    x ^= x << 25U;
    x ^= x >> 27U;
    rng_state = x;
    return (U32)((x * 0x2545F4914F6CDD1DULL) >> 32U);
}

static void fill_random(U8 *buf, size_t len)
{
    size_t i;
    for (i = 0U; i < len; i++)
    {
        buf[i] = (U8)(rng_next() & 0xFFU);
    }
}

/* Build one plausible SMART buffer to mutate. */
static void build_plausible_smart(U8 *buf)
{
    memset(buf, 0, SMART_LOG_LEN);
    buf[1] = 0x39U;
    buf[2] = 0x01U; /* 313 K */
    buf[3] = 100U;
    buf[4] = 10U;
    buf[5] = 12U;
}

static void exercise_all(const U8 *buf, size_t len)
{
    struct smart_health smart;
    struct health_assessment assessment;
    struct health_assessment_ex assessment_ex;
    struct pel_header pel_h;
    struct pel_summary pel_s;
    struct ocp_smart_ext ocp;
    struct identify_controller ctrl;
    struct identify_namespace ns;
    struct supported_log_pages pages;
    struct error_info_log elog;
    struct fw_slot_info fw;
    struct commands_supported cmds;
    struct supported_entries entries;
    struct device_self_test_log dst;
    struct telemetry_header th;
    struct endurance_group_info eg;
    struct predictable_latency pl;
    struct ana_log ana;
    struct lba_status_log lba;
    struct eg_event_aggregate agg;
    struct media_unit_status mu;
    struct capacity_config_list cc;
    struct lockdown_log ld;
    struct sanitize_status ss;
    U32 ids[16];
    struct ns_descriptor descs[4];
    struct uuid_entry uuids[4];
    bool overflow = false;
    char record[1024];
    char status_buf[128];
    int status;

    (void)parse_smart_health(buf, len, &smart);
    if (parse_smart_health(buf, len, &smart) == 0)
    {
        struct health_thresholds th2;

        th2.wctemp_kelvin = (U16)(rng_next() & 0xFFFFU);
        th2.cctemp_kelvin = (U16)(rng_next() & 0xFFFFU);
        (void)assess_smart_health(&smart, &assessment);
        (void)assess_smart_health_ex(&smart, &th2,
                                     (u128_t)rng_next() * 1000000U,
                                     &assessment_ex);
        (void)smart_watch_diff(&smart, &assessment, &smart, &assessment, 5);
        (void)format_history_record(record, sizeof(record),
                                    HISTORY_FORMAT_CSV, "2026-01-01T00:00:00Z",
                                    "/dev/nvme0", 1U, &smart, &assessment);
        (void)format_history_record(record, sizeof(record),
                                    HISTORY_FORMAT_JSONL, "2026-01-01T00:00:00Z",
                                    "/dev/nvme0", 1U, &smart, &assessment);
    }
    (void)parse_pel_header(buf, len, &pel_h);
    (void)parse_pel_events(buf, len, (len > 512U) ? 512U : len,
                           rng_next() & 0xFFFFU, &pel_s);
    (void)parse_pel_events(buf, len, 0U, 0U, &pel_s);
    (void)parse_ocp_smart_ext(buf, len, &ocp);
    (void)parse_identify_controller(buf, len, &ctrl);
    (void)parse_identify_namespace(buf, len, &ns);
    (void)parse_nsid_list(buf, len, ids, 16U);
    (void)parse_ns_descriptors(buf, len, descs, 4U);
    (void)parse_uuid_list(buf, len, uuids, 4U);
    (void)parse_supported_log_pages(buf, len, &pages);
    (void)parse_error_info_log(buf, len, &elog);
    (void)parse_fw_slot_info(buf, len, &fw);
    (void)parse_changed_ns_list(buf, len, ids, 16U, &overflow);
    (void)parse_commands_supported(buf, len, &cmds);
    (void)parse_supported_entries(buf, len, &entries);
    (void)parse_device_self_test(buf, len, &dst);
    (void)parse_telemetry_header(buf, len, &th);
    (void)parse_endurance_group_info(buf, len, &eg);
    (void)parse_predictable_latency(buf, len, &pl);
    (void)parse_ana_log(buf, len, &ana);
    (void)parse_lba_status_log(buf, len, &lba);
    (void)parse_eg_event_aggregate(buf, len, &agg);
    (void)parse_media_unit_status(buf, len, &mu);
    (void)parse_capacity_config_list(buf, len, &cc);
    (void)parse_lockdown_log(buf, len, &ld);
    (void)parse_sanitize_status(buf, len, &ss);

    status = (int)(rng_next() & 0x7FFFU);
    (void)nvme_status_describe(status, status_buf, sizeof(status_buf));
    (void)classify_log_page_fetch((U8)(rng_next() & 0xFFU), status);
    (void)pel_event_type_name((U8)(rng_next() & 0xFFU));
    (void)pel_decode_thermal_excursion(buf, len, &overflow,
                                       &(U16){0});
    (void)pel_decode_smart_snapshot(buf, len, &smart);
}

int main(int argc, char *argv[])
{
    long iterations = 20000L;
    long i;
    static U8 buf[8192];

    if (argc > 1)
    {
        iterations = strtol(argv[1], NULL, 10);
        if (iterations <= 0L)
        {
            iterations = 20000L;
        }
    }
    rng_state = 0x9E3779B97F4A7C15ULL;
    if (argc > 2)
    {
        rng_state ^= (U64)strtoull(argv[2], NULL, 10) + 1U;
    }

    for (i = 0L; i < iterations; i++)
    {
        size_t len;
        U32 mode = rng_next() % 4U;

        if (mode == 0U)
        {
            /* Fully random buffer, random length (often truncated). */
            len = (size_t)(rng_next() % (sizeof(buf) + 1U));
            fill_random(buf, len);
        }
        else if (mode == 1U)
        {
            /* Plausible SMART buffer with random byte mutations. */
            U32 mutations;
            U32 m;

            build_plausible_smart(buf);
            len = SMART_LOG_LEN;
            mutations = rng_next() % 32U;
            for (m = 0U; m < mutations; m++)
            {
                buf[rng_next() % SMART_LOG_LEN] = (U8)(rng_next() & 0xFFU);
            }
            if ((rng_next() & 1U) != 0U)
            {
                len = (size_t)(rng_next() % (SMART_LOG_LEN + 1U));
            }
        }
        else if (mode == 2U)
        {
            /* All-0xFF and all-0x00 extremes. */
            len = (size_t)(rng_next() % (sizeof(buf) + 1U));
            memset(buf, (rng_next() & 1U) ? 0xFF : 0x00, len);
        }
        else
        {
            /* Random buffer with plausible length fields patched in:
             * exercises the list walkers (ANA, PEL, LBA status). */
            len = 512U + (size_t)(rng_next() % 3584U);
            fill_random(buf, len);
            if (len >= 16U)
            {
                buf[8] = (U8)(rng_next() & 0x0FU);
                buf[9] = 0U;
                buf[4] = (U8)(rng_next() & 0x3FU);
            }
        }
        exercise_all(buf, len);
    }

    printf("fuzz_parse: %ld iterations completed without a crash\n", iterations);
    return 0;
}

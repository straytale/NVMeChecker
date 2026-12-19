/*
 * synthetic_demo.c - prints the parser output for synthetic log
 * pages. Used to produce the README output example without NVMe
 * hardware: the buffers are hand-built, so every number below is
 * synthetic demo data, not a measurement from a real drive.
 *
 * Build and run with: make demo
 */
#include "../nvme_parse.h"

#include <stdio.h>
#include <string.h>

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

int main(void)
{
    U8 smart_buf[SMART_LOG_LEN];
    U8 pel_buf[1024];
    U8 ocp_buf[OCP_SMART_EXT_LEN];
    struct smart_health smart;
    struct health_assessment assessment;
    struct pel_header pel_h;
    struct pel_summary pel_s;
    struct ocp_smart_ext ocp;
    size_t off;
    static const U8 guid[16] = {
        0xC5U, 0xAFU, 0x10U, 0x28U, 0xEAU, 0xBFU, 0xF2U, 0xA4U,
        0x9CU, 0x4FU, 0x6FU, 0x7CU, 0xC9U, 0x14U, 0xD5U, 0xAFU
    };

    printf("=== Synthetic demo data (hand-built buffers, not a real drive) ===\n");

    /* SMART: a healthy drive. */
    memset(smart_buf, 0, sizeof(smart_buf));
    put_le16(smart_buf, 1, 313U); /* 40 C */
    smart_buf[3] = 100U;
    smart_buf[4] = 10U;
    smart_buf[5] = 12U;
    put_le128(smart_buf, 32, 2500000U);
    put_le128(smart_buf, 48, 2000000U);
    put_le128(smart_buf, 64, 987654321U);
    put_le128(smart_buf, 80, 123456789U);
    put_le128(smart_buf, 96, 43210U);
    put_le128(smart_buf, 112, 321U);
    put_le128(smart_buf, 128, 8765U);
    put_le128(smart_buf, 144, 7U);
    put_le16(smart_buf, 200, 313U);
    put_le16(smart_buf, 202, 308U);
    put_le32(smart_buf, 216, 2U);
    put_le32(smart_buf, 224, 15U);
    if (parse_smart_health(smart_buf, sizeof(smart_buf), &smart) != 0 ||
        assess_smart_health(&smart, &assessment) != 0)
    {
        fprintf(stderr, "SMART demo parse failed\n");
        return 1;
    }
    print_smart_health(stdout, &smart, &assessment);

    /* PEL: header + 3 events. */
    memset(pel_buf, 0, sizeof(pel_buf));
    pel_buf[0] = 0x0DU;
    put_le32(pel_buf, 4, 3U);
    put_le64(pel_buf, 8, 512U + 32U + 24U + 40U);
    pel_buf[16] = 1U;
    put_le16(pel_buf, 18, 512U);
    put_le128(pel_buf, 28, 8765U);
    put_le64(pel_buf, 44, 321U);
    put_le16(pel_buf, 372, 2U);
    off = 512U;
    pel_buf[off] = 0x03U; pel_buf[off + 1U] = 1U; pel_buf[off + 2U] = 21U;
    put_le16(pel_buf, off + 4U, 1U); put_le16(pel_buf, off + 22U, 8U);
    off += 32U;
    pel_buf[off] = 0x00U; pel_buf[off + 1U] = 1U; pel_buf[off + 2U] = 21U;
    put_le16(pel_buf, off + 4U, 1U); put_le16(pel_buf, off + 22U, 0U);
    off += 24U;
    pel_buf[off] = 0x0CU; pel_buf[off + 1U] = 1U; pel_buf[off + 2U] = 21U;
    put_le16(pel_buf, off + 4U, 1U); put_le16(pel_buf, off + 22U, 16U);
    off += 40U;
    if (parse_pel_header(pel_buf, sizeof(pel_buf), &pel_h) != 0 ||
        parse_pel_events(pel_buf, off, 512U, pel_h.total_number_of_events, &pel_s) != 0)
    {
        fprintf(stderr, "PEL demo parse failed\n");
        return 1;
    }
    print_pel_summary(stdout, &pel_h, &pel_s, off);

    /* OCP C0h. */
    memset(ocp_buf, 0, sizeof(ocp_buf));
    put_le128(ocp_buf, 0, 555000111222ULL);
    put_le128(ocp_buf, 16, 444000111222ULL);
    put_le_n(ocp_buf, 32, 17U, 6U);
    put_le16(ocp_buf, 38, 98U);
    put_le_n(ocp_buf, 40, 3U, 6U);
    put_le16(ocp_buf, 46, 99U);
    put_le64(ocp_buf, 48, 42U);
    put_le64(ocp_buf, 56, 1U);
    put_le64(ocp_buf, 64, 9001U);
    put_le32(ocp_buf, 72, 10U);
    put_le32(ocp_buf, 76, 9U);
    ocp_buf[80] = 4U;
    put_le_n(ocp_buf, 81, 123456U, 7U);
    put_le32(ocp_buf, 88, 800U);
    put_le32(ocp_buf, 92, 120U);
    ocp_buf[96] = 5U;
    ocp_buf[97] = 1U;
    put_le16(ocp_buf, 101, 5U);
    ocp_buf[103] = 2U;
    put_le64(ocp_buf, 104, 77U);
    put_le32(ocp_buf, 112, 6U);
    ocp_buf[120] = 88U;
    put_le16(ocp_buf, 128, 120U);
    put_le64(ocp_buf, 136, 31415U);
    put_le64(ocp_buf, 144, 2U);
    put_le64(ocp_buf, 152, 209715200U);
    put_le128(ocp_buf, 160, 11U);
    put_le128(ocp_buf, 176, 3072000000000ULL);
    put_le64(ocp_buf, 192, 4U);
    put_le64(ocp_buf, 200, 55U);
    put_le16(ocp_buf, 494, 4U);
    memcpy(&ocp_buf[496], guid, sizeof(guid));
    if (parse_ocp_smart_ext(ocp_buf, sizeof(ocp_buf), &ocp) != 0)
    {
        fprintf(stderr, "OCP demo parse failed\n");
        return 1;
    }
    print_ocp_smart_ext(stdout, &ocp);

    /* Extended health assessment with device thresholds + estimates. */
    {
        struct health_thresholds thresholds;
        struct health_assessment_ex assessment_ex;

        thresholds.wctemp_kelvin = 273U + 80U;
        thresholds.cctemp_kelvin = 273U + 90U;
        if (assess_smart_health_ex(&smart, &thresholds, 1000000000000ULL,
                                   &assessment_ex) != 0)
        {
            fprintf(stderr, "extended assessment demo failed\n");
            return 1;
        }
        print_health_reasons_ex(stdout, &smart, &assessment_ex);
        print_health_estimates(stdout, &assessment_ex);

        printf("[INFO] --- JSON output (same synthetic SMART data) ---\n");
        print_smart_json(stdout, &smart, &assessment_ex);
        printf("\n");
    }

    /* Identify Controller / Namespace. */
    {
        static U8 ctrl_buf[IDENTIFY_CTRL_LEN];
        static U8 ns_buf[IDENTIFY_NS_LEN];
        struct identify_controller ctrl;
        struct identify_namespace ns;

        memset(ctrl_buf, 0, sizeof(ctrl_buf));
        put_le16(ctrl_buf, 0, 0x1B36U);
        put_le16(ctrl_buf, 2, 0x1B36U);
        memcpy(&ctrl_buf[4], "SYNTHETIC12345678   ", 20U);
        memcpy(&ctrl_buf[24], "Synthetic NVMe Ctrl                     ", 40U);
        memcpy(&ctrl_buf[64], "FW2.0   ", 8U);
        ctrl_buf[77] = 6U;
        put_le16(ctrl_buf, 78, 1U);
        put_le32(ctrl_buf, 80, 0x00020000U);
        ctrl_buf[111] = 1U;
        put_le16(ctrl_buf, 266, 273U + 80U);
        put_le16(ctrl_buf, 268, 273U + 90U);
        put_le128(ctrl_buf, 280, 1000000000000ULL);
        put_le128(ctrl_buf, 296, 250000000000ULL);
        put_le32(ctrl_buf, 516, 1U);
        memcpy(&ctrl_buf[768], "nqn.2026-12.example:synthetic", 29U);
        if (parse_identify_controller(ctrl_buf, sizeof(ctrl_buf), &ctrl) != 0)
        {
            fprintf(stderr, "Identify Controller demo parse failed\n");
            return 1;
        }
        print_identify_controller(stdout, &ctrl, false);

        memset(ns_buf, 0, sizeof(ns_buf));
        put_le64(ns_buf, 0, 244140625ULL); /* 1 TB / 4096 */
        put_le64(ns_buf, 8, 244140625ULL);
        put_le64(ns_buf, 16, 1000000ULL);
        ns_buf[25] = 1U;
        ns_buf[26] = 1U;
        put_le128(ns_buf, 48, 1000000000000ULL);
        put_le16(ns_buf, 128, 0U); ns_buf[130] = 9U;
        put_le16(ns_buf, 132, 0U); ns_buf[134] = 12U;
        if (parse_identify_namespace(ns_buf, sizeof(ns_buf), &ns) != 0)
        {
            fprintf(stderr, "Identify Namespace demo parse failed\n");
            return 1;
        }
        print_identify_namespace(stdout, 1U, &ns, false);
    }

    /* Error Information, Firmware Slots, Self-test, Sanitize Status. */
    {
        U8 log_buf[1024];
        struct error_info_log elog;
        struct fw_slot_info fw;
        struct device_self_test_log dst;
        struct sanitize_status ss;

        memset(log_buf, 0, sizeof(log_buf));
        put_le64(log_buf, 0, 5U);
        put_le16(log_buf, 8, 1U);
        put_le16(log_buf, 10, 42U);
        put_le16(log_buf, 12, (U16)((0x02U << 1U) | 1U));
        put_le16(log_buf, 14, (U16)((10U << 8U) | 3U));
        put_le64(log_buf, 16, 123456ULL);
        put_le32(log_buf, 24, 1U);
        if (parse_error_info_log(log_buf, 512U, &elog) != 0)
        {
            fprintf(stderr, "Error Info demo parse failed\n");
            return 1;
        }
        print_error_info_log(stdout, &elog);

        memset(log_buf, 0, sizeof(log_buf));
        log_buf[0] = (U8)(2U | (3U << 4U));
        memcpy(&log_buf[8], "FW1.0   ", 8U);
        memcpy(&log_buf[16], "FW2.0   ", 8U);
        memcpy(&log_buf[24], "FW3.0   ", 8U);
        if (parse_fw_slot_info(log_buf, FW_SLOT_INFO_LEN, &fw) != 0)
        {
            fprintf(stderr, "FW Slot demo parse failed\n");
            return 1;
        }
        print_fw_slot_info(stdout, &fw);

        memset(log_buf, 0, sizeof(log_buf));
        log_buf[4] = (U8)(1U << 4U); /* short test, completed OK */
        put_le64(log_buf, 8, 8000U);
        put_le32(log_buf, 16, 1U);
        if (parse_device_self_test(log_buf, DEVICE_SELF_TEST_LEN, &dst) != 0)
        {
            fprintf(stderr, "Self-test demo parse failed\n");
            return 1;
        }
        print_device_self_test(stdout, &dst);

        memset(log_buf, 0, sizeof(log_buf));
        put_le16(log_buf, 0, 65535U);
        put_le16(log_buf, 2, 1U);
        put_le32(log_buf, 8, 3600U);
        put_le32(log_buf, 12, 600U);
        put_le32(log_buf, 16, 60U);
        if (parse_sanitize_status(log_buf, SANITIZE_STATUS_LEN, &ss) != 0)
        {
            fprintf(stderr, "Sanitize Status demo parse failed\n");
            return 1;
        }
        print_sanitize_status(stdout, &ss);
    }
    return 0;
}


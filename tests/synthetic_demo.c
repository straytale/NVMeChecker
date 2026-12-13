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
    return 0;
}

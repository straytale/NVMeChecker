#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <linux/nvme_ioctl.h>

typedef unsigned char       U8;
typedef unsigned short     U16;
typedef unsigned int       U32;
typedef unsigned long long U64;

#define TRUE  (1U)
#define FALSE (0U)
#define NONE  (0U)
#define DW_IN_BYTES     (4U)
#define SECTOR_IN_BYTES (512U)
#define LC_IN_BYTES     (4096U)

#define GET_BIT(X, type, bit_num)       (((X[bit_num / type]) >> (bit_num % type)) & 1U)
#define SET_BIT(X, type, bit_num)       ((X[bit_num / type]) |= (1U << (bit_num % type)))
#define CHK_BIT(X, type, bit_num)       (((X[bit_num / type]) & (1U << (bit_num % type))) != 0U)

#define ASSERT(fmt, ...) \
    do { \
        fprintf(stderr, "[ASSERT] " fmt "\n\r", ##__VA_ARGS__); \
        while (1); \
    } while (0)

#define INFO(fmt, ...) \
    do { \
        fprintf(stdout, "[INFO] " fmt "\n\r", ##__VA_ARGS__); \
    } while (0)

#define WARN(fmt, ...) \
    do { \
        fprintf(stdout, "[WARN] " fmt "\n\r", ##__VA_ARGS__); \
    } while (0)

// nvme spec 2.1
#define IDENTIFY_OPCODE       (0x06U)
#define     CNS_IDENTIFY_NS          (0x00U)
#define     CNS_IDENTIFY_CTRL        (0x01U)

#define GET_LOG_PAGE_OPCODE   (0x02U)
#define     LID_SUP_LOG_PAGES        (0x00U)
#define     LID_ERROR_INFO           (0x01U)
#define     LID_SMART_INFO           (0x02U)
#define     LID_DEVICE_SELF_TEST     (0x06U)
#define     LID_TLMY_HOST_INIT_LOG   (0x07U) // ocp spec
#define     LID_PERSISTENT_EVENT_LOG (0x0DU)
#define     LID_SMART_INFO_EXT       (0xC0U) // ocp spec
#define     LID_TLMY_STRING          (0xC9U) // ocp spec

int send_admin_cmd(int fd, struct nvme_passthru_cmd *cmd, U8 opcode, U32 nsid, void *payload, U32 data_len, U32 dw10, U32 dw11, U32 dw12, U32 dw13, U32 timeout_ms)
{
    if (fd == NONE || cmd == NULL)
    {
        ASSERT("invalid input parameters");
    }
    memset(cmd, 0, sizeof(struct nvme_passthru_cmd));
    cmd->opcode = opcode;
    cmd->nsid = nsid;
    cmd->addr = (U64)payload;
    cmd->data_len = data_len;
    cmd->cdw10 = dw10;
    cmd->cdw11 = dw11;
    cmd->cdw12 = dw12;
    cmd->cdw13 = dw13;
    cmd->timeout_ms = (timeout_ms == NONE) ? 1000U : timeout_ms;

    int status = ioctl(fd, NVME_IOCTL_ADMIN_CMD, cmd);
    if (status < 0) 
    {
        ASSERT("ioctl failed opcode is 0x%02x, dw10 is 0x%08x", cmd->opcode, cmd->cdw10);
    }
    else
    {
        if (status != 0)
        {
            U8 sc  = (U8)(status & 0xFFU);          // Bits [07:00]
            U8 sct = (U8)((status >> 8U) & 0x07U);  // Bits [10:08]

            WARN("CMD failed! opcode is 0x%02x, dw10 is 0x%08x, SCT: 0x%01x, SC: 0x%02x", cmd->opcode, cmd->cdw10, sct, sc);
        }
        else
        {
            INFO("CMD succeeded! opcode is 0x%02x, dw10 is 0x%08x", cmd->opcode, cmd->cdw10);
        }
    }
    return status;
}

int main(int argc, char *argv[])
{
    const char *ctrl, *bdf;
    int fd;
    struct nvme_passthru_cmd adm_cmd;
    void* payload;
    U32 payload_len = LC_IN_BYTES;
    U8 num_of_ns = 1U;
    U32 supported_log_pages[8] = {0U}; // 256 bits, each bit represents a log page
    U32 dw10, dw11, dw12, dw13, timeout_ms, numdl;
    
    SET_BIT(supported_log_pages, sizeof(supported_log_pages), LID_TLMY_HOST_INIT_LOG);
    SET_BIT(supported_log_pages, sizeof(supported_log_pages), LID_SMART_INFO_EXT);

    if (argc != 3U)
    {
        ASSERT("invalid number of arguments");
    }

    ctrl = argv[1];
    bdf  = argv[2];
    fd = open(ctrl, O_RDWR);
    if (fd < 0) 
    {
        ASSERT("opening device failed");
    }
    else
    {
        INFO("device opened successfully");
    }

    payload = malloc(payload_len);
    if (payload == NULL)
    {
        ASSERT("malloc failed");
    }

    // identify ctrl
    if (send_admin_cmd(fd, &adm_cmd, IDENTIFY_OPCODE, NONE, payload, payload_len, CNS_IDENTIFY_CTRL, NONE, NONE, NONE, NONE) == 0)
    {
        // TODO: parse identify ctrl data
        // TODO: get number of ns
    }

    // identify ns
    for (U8 nsid = 1U; nsid <= num_of_ns; nsid++)
    {
        if (send_admin_cmd(fd, &adm_cmd, IDENTIFY_OPCODE, nsid, payload, payload_len, CNS_IDENTIFY_NS, NONE, NONE, NONE, NONE) == 0)
        {
            // TODO: parse identify ns data
        }
    }

    // get supported log pages
    numdl = 1024U / DW_IN_BYTES - 1U;
    dw10  = (numdl << 16) | LID_SUP_LOG_PAGES;
    if (send_admin_cmd(fd, &adm_cmd, GET_LOG_PAGE_OPCODE, NONE, payload, payload_len, dw10, NONE, NONE, NONE, NONE) == 0)
    {
        // TODO: parse supported log pages data
        // TODO: set supported_log_pages variable based on the parsed data
    }

    // get error info log page
    numdl = 64U / DW_IN_BYTES - 1U;
    dw10  = (numdl << 16) | LID_ERROR_INFO;
    if (send_admin_cmd(fd, &adm_cmd, GET_LOG_PAGE_OPCODE, NONE, payload, payload_len, dw10, NONE, NONE, NONE, NONE) == 0)
    {
        // TODO: parse error info log page data
    }

    // get smart log page
    numdl = 512U / DW_IN_BYTES - 1U;
    dw10  = (numdl << 16) | LID_SMART_INFO;
    if (send_admin_cmd(fd, &adm_cmd, GET_LOG_PAGE_OPCODE, num_of_ns, payload, payload_len, dw10, NONE, NONE, NONE, NONE) == 0)
    {
        // TODO: parse smart log page data
    }
    

    // get persistent event log page
    numdl = 512U / DW_IN_BYTES - 1U;
    dw10  = (numdl << 16) | LID_PERSISTENT_EVENT_LOG;
    if (send_admin_cmd(fd, &adm_cmd, GET_LOG_PAGE_OPCODE, NONE, payload, payload_len, dw10, NONE, NONE, NONE, NONE) == 0)
    {
        // TODO: get TLL and then parse persistent event log page data
    }

    if (CHK_BIT(supported_log_pages, sizeof(supported_log_pages), LID_TLMY_HOST_INIT_LOG))
    {
        // get tlmy host init log page
        numdl = 512U / DW_IN_BYTES - 1U;
        dw10  = (numdl << 16) | LID_TLMY_HOST_INIT_LOG;
        if (send_admin_cmd(fd, &adm_cmd, GET_LOG_PAGE_OPCODE, NONE, payload, payload_len, dw10, NONE, NONE, NONE, NONE) == 0)
        {
            // TODO: parse tlmy host init log page data
        }
    }

    if (CHK_BIT(supported_log_pages, sizeof(supported_log_pages), LID_SMART_INFO_EXT))
    {
        // get smart info extended log page
        numdl = 512U / DW_IN_BYTES - 1U;
        dw10  = (numdl << 16) | LID_SMART_INFO_EXT;
        if (send_admin_cmd(fd, &adm_cmd, GET_LOG_PAGE_OPCODE, NONE, payload, payload_len, dw10, NONE, NONE, NONE, NONE) == 0)
        {
            // TODO: chk if the log page is defined in the OCP spec, if yes, parse the log page data
            // TODO: parse error recovery log page data
        }
    }

    free((void*)payload);
    close(fd);
    INFO("device closed successfully");
}
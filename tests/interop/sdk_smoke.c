#include "cndt_mpc.h"
#include <assert.h>
#include <string.h>

/** 从外部 C 调用方校验能力查询及诊断读取的返回码和缓冲区约定。
 * 入参：无。
 * @return 0 表示 ABI 与能力声明符合预期，非零表示校验失败。
 */
int main(void) {
    uint8_t line[256] = {0};
    uint32_t n = 0;
    assert(cndt_mpc_log_set_level(99) == 1);
    assert(cndt_mpc_log_set_level(2) == 0);
    (void)cndt_mpc_supports_dkg(UINT32_MAX);
    assert(cndt_mpc_log_read(NULL, 0, &n) == 9 && n > 0 && n < sizeof(line));
    assert(cndt_mpc_log_read(NULL, 1, &n) == 1);
    assert(cndt_mpc_log_read(line, sizeof(line), &n) == 0);
    assert(strstr((const char *)line, "op=Discover phase=Unsupported"));
    assert(cndt_mpc_log_read(NULL, 0, &n) == 0 && n == 0);
    assert(cndt_mpc_log_set_level(0) == 0);
    return cndt_mpc_abi_version() != 1 ||
           cndt_mpc_supports_dkg(CNDT_MPC_SUITE_DKLS23_SECP256K1) != 0 ||
           cndt_mpc_supports_dkg(CNDT_MPC_SUITE_FROST_ED25519) != 0 ||
           cndt_mpc_supports_dkg(CNDT_MPC_SUITE_FROST_TAPROOT) != 0 ||
           cndt_mpc_supports_dkg(UINT32_MAX) != 0;
}

/* Minimal board-side loader test. No wallet, storage or credentials required. */
#include "cndt_mpc_host.h"
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s EXPECTED_SDK_VERSION\n", argv[0]);
        return 2;
    }
    uint32_t abi = cndt_host_abi_version();
    if (abi != 1) {
        fprintf(stderr, "unexpected host ABI %lu\n", (unsigned long)abi);
        return 1;
    }
    const char *sdk = cndt_host_sdk_version();
    if (!sdk) return 1;
    printf("CNDT MPC SDK %s, ABI %lu\n", sdk, (unsigned long)abi);
    return strcmp(sdk, argv[1]) != 0;
}

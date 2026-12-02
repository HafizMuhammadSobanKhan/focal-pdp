// SPDX-License-Identifier: BSD-3-Clause

#define _GNU_SOURCE
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <dlfcn.h>
#include <rte_ethdev.h>

// ---------------------------------------------------------------------------
// 1. Missing symbol stub: rte_eth_bond_link_monitoring_get
// ---------------------------------------------------------------------------
int rte_eth_bond_link_monitoring_get(uint16_t bonding_port_id) {
    (void)bonding_port_id;
    return 100;
}

// ---------------------------------------------------------------------------
// 2. RSS key length fix for Intel E810 (ice driver).
//
//    Gazelle liblstack.so hard-codes RSS_HASH_KEY_LEN=40; ice PMD needs 52.
//    Strategy: intercept rte_eth_dev_configure via a DPDK_24-versioned shim.
//
//    Correct .symver usage: the *implementation* lives under a private name
//    (_shim_rte_eth_dev_configure); the versioned public symbol is an alias
//    created by the assembler directive.  This avoids the "multiple definition"
//    error that arises when .symver references the same name as the function.
// ---------------------------------------------------------------------------

static uint8_t g_rss_key_52[52] = {
    0x6d, 0x5a, 0x56, 0xda, 0x25, 0x5b, 0x0e, 0xc2,
    0x41, 0x67, 0x25, 0x3d, 0x43, 0xa3, 0x8f, 0xb0,
    0xd0, 0xca, 0x2b, 0xcb, 0xae, 0x7b, 0x30, 0xb4,
    0x77, 0xcb, 0x2d, 0xa3, 0x80, 0x30, 0xf2, 0x0c,
    0x6a, 0x42, 0xb7, 0x3b, 0xbe, 0xac, 0x01, 0xfa,
    0x6d, 0x5a, 0x56, 0xda, 0x25, 0x5b, 0x0e, 0xc2,
    0x41, 0x67, 0x25, 0x3d,
};

/* Private implementation name.  The .symver below makes this reachable
   externally as rte_eth_dev_configure@@DPDK_24. */
int _shim_rte_eth_dev_configure(uint16_t port_id,
                                uint16_t nb_rx_q,
                                uint16_t nb_tx_q,
                                const struct rte_eth_conf *eth_conf)
{
    typedef int (*fn_t)(uint16_t, uint16_t, uint16_t,
                        const struct rte_eth_conf *);
    static fn_t real_fn = NULL;
    if (!real_fn) {
        real_fn = (fn_t)dlvsym(RTLD_NEXT, "rte_eth_dev_configure", "DPDK_24");
        if (!real_fn)
            real_fn = (fn_t)dlsym(RTLD_NEXT, "rte_eth_dev_configure");
    }

    struct rte_eth_conf conf = *eth_conf;

    if (conf.rx_adv_conf.rss_conf.rss_key_len == 40) {
        fprintf(stderr, "[rss_shim] Patching RSS key: 40->52 bytes (ice E810)\n");
        conf.rx_adv_conf.rss_conf.rss_key     = g_rss_key_52;
        conf.rx_adv_conf.rss_conf.rss_key_len = 52;
    }

    return real_fn(port_id, nb_rx_q, nb_tx_q, &conf);
}
/* Export the private implementation as the versioned public symbol. */
__asm__(".symver _shim_rte_eth_dev_configure, rte_eth_dev_configure@@DPDK_24");

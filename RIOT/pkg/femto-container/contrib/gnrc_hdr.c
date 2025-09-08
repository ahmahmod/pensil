#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>

#include "femtocontainer/femtocontainer.h"
#include "call.h"
#include "net/gnrc.h"
#include "net/gnrc/pktbuf.h"
#include "net/gnrc/nettype.h"
#include "net/gnrc/pkt.h"
#include "net/gnrc/udp.h"
#include "net/gnrc/netif.h"
#include "net/gnrc/ipv6.h"

#define ENABLE_DEBUG (1)
#include "debug.h"


uint32_t bpf_gnrc_udp_hdr_build(f12r_t *bpf, uint32_t data, uint32_t src_port, uint32_t dst_port, uint32_t a4, uint32_t a5){
    (void)bpf;
    (void)a4;
    (void)a5;
    gnrc_pktsnip_t *data_ptr = (gnrc_pktsnip_t *)(uintptr_t)data;

    gnrc_pktsnip_t *udp_hdr = gnrc_udp_hdr_build(data_ptr, src_port, dst_port);
    if (udp_hdr == NULL) {
        return 0; // Error: header build failed
    }

    return (uintptr_t)udp_hdr;
}
uint32_t bpf_gnrc_ipv6_hdr_build(f12r_t *bpf, uint32_t data, uint32_t src_addr, uint32_t dst_addr, uint32_t a4, uint32_t a5){
    (void)bpf;
    (void)a4;
    (void)a5;
    gnrc_pktsnip_t *data_ptr = (gnrc_pktsnip_t *)(uintptr_t)data;
    ipv6_addr_t *src_addr_ptr = (ipv6_addr_t *)(uintptr_t)src_addr;
    ipv6_addr_t *dst_addr_ptr = (ipv6_addr_t *)(uintptr_t)dst_addr;

    gnrc_pktsnip_t *ipv6_hdr = gnrc_ipv6_hdr_build(data_ptr, src_addr_ptr, dst_addr_ptr);
    if (ipv6_hdr == NULL) {
        return 0; // Error: header build failed
    }

    return (uintptr_t)ipv6_hdr;
}
uint32_t bpf_gnrc_netif_hdr_build(f12r_t *bpf, uint32_t src, uint32_t src_len, uint32_t dst, uint32_t dst_len, uint32_t a5){
    (void)bpf;
    (void)a5;
    uint8_t *src_ptr = (uint8_t *)(uintptr_t)src;
    uint8_t *dst_ptr = (uint8_t *)(uintptr_t)dst;

    gnrc_pktsnip_t *netif_hdr = gnrc_netif_hdr_build(src_ptr, src_len, dst_ptr, dst_len);
    if (netif_hdr == NULL) {
        return 0; // Error: header build failed
    }

    return (uintptr_t)netif_hdr;
}
uint32_t bpf_gnrc_netif_hdr_set_netif(f12r_t *bpf, uint32_t hdr, uint32_t netif, uint32_t a3, uint32_t a4, uint32_t a5){
    (void)bpf;
    (void)a3;
    (void)a4;
    (void)a5;
    gnrc_netif_hdr_t *hdr_ptr = (gnrc_netif_hdr_t *)(uintptr_t)hdr;
    gnrc_netif_t *netif_ptr = (gnrc_netif_t *)(uintptr_t)netif;

    if (hdr_ptr == NULL || netif_ptr == NULL) {
        return 0; // Error: null pointer
    }

    gnrc_netif_hdr_set_netif(hdr_ptr, netif_ptr);
    return 1; // Success
}
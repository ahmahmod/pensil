/*
 * Copyright (C) 2020 Inria
 * Copyright (C) 2020 Koen Zandberg <koen@bergzand.net>
 *
 * This file is subject to the terms and conditions of the GNU Lesser
 * General Public License v2.1. See the file LICENSE in the top level
 * directory for more details.
 */

#ifndef BPF_BPFAPI_HELPERS_NET_H
#define BPF_BPFAPI_HELPERS_NET_H

#include <stdint.h>
#include "bpf/shared.h"
#include "phydat.h"
#include "net/gnrc.h"
//#include "net/gnrc/rpl.h"

#ifdef __cplusplus
extern "C" {
#endif

/*PKTBUF*/
// MALLOC
static void *(*bpf_gnrc_pktbuf_start_write_malloc)(void* pkt) = (void *) BPF_FUNC_BPF_GNRC_PKT_BUFF_START_WRITE_MALLOC;
static void *(*bpf_gnrc_pktbuf_release_malloc)(void* pkt) = (void *) BPF_FUNC_BPF_GNRC_PKT_BUFF_RELEASE_MALLOC;
static void *(*bpf_gnrc_pktbuf_mark_malloc)(void* pkt, uint32_t size, uint32_t type) = (void *) BPF_FUNC_BPF_GNRC_PKT_BUFF_MARK_MALLOC;

// STATIC
static void *(*bpf_gnrc_pktbuf_start_write)(void* pkt) = (void *) BPF_FUNC_BPF_GNRC_PKT_BUFF_START_WRITE_STATIC;
static void *(*bpf_gnrc_pktbuf_release)(void* pkt) = (void *) BPF_FUNC_BPF_GNRC_PKT_BUFF_RELEASE_STATIC;
static void *(*bpf_gnrc_pktbuf_mark)(void* pkt, uint32_t size, uint32_t type) = (void *) BPF_FUNC_BPF_GNRC_PKT_BUFF_MARK_STATIC;
static void *(*bpf_gnrc_pktbuf_add)(uintptr_t next, void *data, uint32_t size, int32_t type) = (void *) BPF_FUNC_BPF_GNRC_PKT_BUFF_ADD_STATIC;
static void *(*bpf_gnrc_pktbuf_hold)(void* pkt, uint32_t number) = (void *) BPF_FUNC_BPF_GNRC_PKT_BUFF_HOLD;

/*PKT*/
static void *(*bpf_gnrc_pktsnip_search_type)(void* pkt, uint32_t type) = (void *) BPF_FUNC_BPF_GNRC_PKT_SEARCH_TYPE;
static void *(*bpf_gnrc_pktsnip_set_type)(void* pkt, uint32_t type) = (void *) BPF_FUNC_BPF_GNRC_PKT_SET_TYPE;
static void *(*bpf_gnrc_pktsnip_get_type)(void* pkt) = (void *) BPF_FUNC_BPF_GNRC_PKT_GET_TYPE;

static void *(*bpf_gnrc_pktsnip_set_next)(void* pkt, void* next) = (void *) BPF_FUNC_BPF_GNRC_PKT_SET_NEXT;
static void *(*bpf_gnrc_pktsnip_get_next)(void* pkt) = (void *) BPF_FUNC_BPF_GNRC_PKT_GET_NEXT;
static void *(*bpf_gnrc_pktsnip_get_size)(void* pkt) = (void *) BPF_FUNC_BPF_GNRC_PKT_GET_SIZE;
static void *(*bpf_gnrc_pktsnip_get_data)(void* pkt) = (void *) BPF_FUNC_BPF_GNRC_PKT_GET_DATA;

static uint16_t (*bpf_gnrc_get_pkt_len)(void* pkt) = (void *) BPF_FUNC_BPF_GNRC_PKT_GET_PKT_LEN;
static void *(*bpf_gnrc_pkt_prepend)(void* pkt, void* snip) = (void *) BPF_FUNC_BPF_GNRC_PKT_PREPEND;

/* HDR */
static void *(*bpf_gnrc_netif_hdr_build)(void* src, uint32_t src_len, void* dst, uint32_t dst_len) = (void *) BPF_FUNC_BPF_GNRC_NETIF_HDR_BUILD;
static void *(*bpf_gnrc_ipv6_hdr_build)(void *data, void* src, void* dst) = (void *) BPF_FUNC_BPF_GNRC_IPV6_HDR_BUILD;
static void *(*bpf_gnrc_udp_hdr_build)(void* data, uint16_t src_port, uint16_t dst_port) = (void *) BPF_FUNC_BPF_GNRC_UDP_HDR_BUILD;
static void *(*bpf_gnrc_netif_hdr_set_netif)(void* snip, void* netif) = (void *) BPF_FUNC_BPF_GNRC_NETIF_HDR_SET_NETIF;

/*UDP*/
static void *(*bpf_gnrc_pktsnip_get_udp_hcsum)(void* udp_hdr) = (void *) BPF_FUNC_BPF_GNRC_PKT_GET_UDP_HCSUM;
static void *(*bpf_gnrc_udp_calc_csum)(void* hdr, void* pseudo_hdr) = (void *) BPF_FUNC_BPF_GNRC_CALC_UDP_CSUM;
static void *(*bpf_gnrc_pktsnip_get_udp_dst_port)(void* udp_hdr) = (void *) BPF_FUNC_BPF_GNRC_PKT_GET_UDP_DST_PORT;
static void *(*bpf_gnrc_pktsnip_set_udp_len)(void* udp_hdr, uint32_t size) = (void *) BPF_FUNC_BPF_GNRC_PKT_SET_UDP_LEN;


/*NETAPI*/
static void *(*bpf_gnrc_netapi_dispatch_send)(uint32_t type, uint32_t demux_ctx, void* pkt) = (void *) BPF_FUNC_BPF_GNRC_NETAPI_DISPATCH_SEND;
static void *(*bpf_gnrc_netapi_dispatch_receive)(uint32_t type, uint32_t demux_ctx, void* pkt) = (void *) BPF_FUNC_BPF_GNRC_NETAPI_DISPATCH_RX;

/*CROSS*/
static void *(*bpf_calc_csum)(void* hdr, void* pseudo_hdr, void* payload) = (void *) BPF_FUNC_BPF_CALC_CSUM;
static void *(*bpf_gnrc_icmpv6_build)(uintptr_t next, uint8_t type, uint8_t code, uint32_t size) = (void *) BPF_FUNC_BPF_ICMPV6_BUILD;


/* NETIF */
static void *(*bpf_gnrc_netif_get_by_pid)(kernel_pid_t pid) = (void *) BPF_FUNC_BPF_GNRC_NETIF_GET_BY_PID;
static void *(*bpf_gnrc_netif_get_by_prefix)(ipv6_addr_t *prefix) = (void *)BPF_FUNC_BPF_GNRC_NETIF_GET_BY_PREFIX;
static int (*bpf_gnrc_netif_ipv6_addr_add_internal)(gnrc_netif_t *netif, ipv6_addr_t *addr, 
            unsigned pfx_len, uint8_t flags) = (void *) BPF_FUNC_BPF_GNRC_NETIF_IPV6_ADDR_ADD_INTERNAL;
static int (*bpf_gnrc_netif_ipv6_get_iid)(gnrc_netif_t *netif, eui64_t *iid) = (void *) BPF_FUNC_BPF_GNRC_NETIF_IPV6_GET_IID;
static int (*bpf_gnrc_netif_ipv6_addr_match)(gnrc_netif_t *netif, ipv6_addr_t *addr) = (void *) BPF_FUNC_BPF_GNRC_NETIF_IPV6_ADDR_MATCH;
static void *(*find_interface_with_rpl_mcast)(void) = (void *) BPF_FUNC_BPF_FIND_INTERFACE_RPL_MCST;
static ipv6_addr_t *(*bpf_gnrc_netif_get_ipv6_addr_by_idx)(gnrc_netif_t *netif, uint32_t idx) = (void *) BPF_FUNC_BPF_GNRC_NETIF_GET_IPV6_ADDR_BY_IDX;
static void *(*bpf_gnrc_netif_get_by_ipv6_addr)(ipv6_addr_t *addr) = (void *) BPF_FUNC_BPF_GNRC_NETIF_GET_BY_IPV6;
#ifdef __cplusplus

}
#endif
#endif /* BPF_APPLICATION_CALL_H */

#include <stdint.h>
#include <stdlib.h>
#include <stdbool.h>

#include "femtocontainer/femtocontainer.h"
#include "call.h"
#include "net/gnrc.h"

uint32_t bpf_gnrc_netapi_dispatch_send(f12r_t *bpf, uint32_t type, uint32_t demux_ctx, uint32_t pkt, uint32_t a4, uint32_t a5)
{
    (void)bpf;
    (void)a4;
    (void)a5;

    gnrc_pktsnip_t* pkt1 = (gnrc_pktsnip_t*)(uintptr_t)pkt;
    gnrc_nettype_t type1 = (gnrc_nettype_t)type;
    uint32_t res = gnrc_netapi_dispatch_send(type1, demux_ctx, pkt1);

    // printf("bpf_gnrc_netapi_dispatch_send: type=%u, demux_ctx=%u, pkt=%p, res=%u\n", type1, demux_ctx, (void *)pkt1, res);

    return res;
}

uint32_t bpf_gnrc_netapi_dispatch_receive(f12r_t *bpf, uint32_t type, uint32_t demux_ctx, uint32_t pkt, uint32_t a4, uint32_t a5)
{
    (void)bpf;
    (void)a4;
    (void)a5;

    gnrc_pktsnip_t* pkt1 = (gnrc_pktsnip_t*)(uintptr_t)pkt;
    gnrc_nettype_t type1 = (gnrc_nettype_t)type;
    uint32_t res = gnrc_netapi_dispatch_receive(type1, demux_ctx, pkt1);

    // printf("bpf_gnrc_netapi_dispatch_receive: type=%u, demux_ctx=%u, pkt=%p, res=%u\n", type1, demux_ctx, (void *)pkt1, res);

    return  res;
}
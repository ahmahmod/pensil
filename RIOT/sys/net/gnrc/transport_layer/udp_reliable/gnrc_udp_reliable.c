/*
 * Copyright (C) 2015 Freie Universität Berlin
 * Copyright (C) 2015 Ahmad Mahmod 
 *
 * This file is subject to the terms and conditions of the GNU Lesser
 * General Public License v2.1. See the file LICENSE in the top level
 * directory for more details.
 */

/**
 * @ingroup     net_gnrc_udp_reliable
 * @{
 *
 * @file
 * @brief       Reliable UDP implementation with ACKs, retransmissions, and sequence numbers
 *
 * @author      Hauke Petersen <hauke.petersen@fu-berlin.de>
 * @author      Ahmad Mahmod <ahmmad.nawras.mahmod@gmail.com - mahmod@unistra.fr>
 * @}
 */

#include <assert.h>
#include <stdint.h>
#include <errno.h>
#include <string.h>
#include "byteorder.h"
#include "msg.h"
#include "thread.h"
#include "utlist.h"
#include "net/ipv6/hdr.h"
#include "net/gnrc/udp.h"
#include "net/gnrc.h"
#include "net/gnrc/icmpv6/error.h"
#include "net/inet_csum.h"
#include "ztimer.h"


#ifdef USE_FC
#include "fc_hook.h"
#endif

#define ENABLE_DEBUG 1
#include "debug.h"

#define TIME_DEBUG 0
// #define USE_EXTENDED_UDP_HDR 0

/**
 * @brief   Save the UDP's thread PID for later reference
 */
static kernel_pid_t _pid = KERNEL_PID_UNDEF;

/**
 * @brief   Allocate memory for the UDP thread's stack
 */
static char _stack[GNRC_UDP_STACK_SIZE + DEBUG_EXTRA_STACKSIZE];

/**
 * @brief   Retransmission parameters
 */
#define MAX_RETRIES (2)                        /* Maximum retransmission attempts */

/**
 * @brief   Sequence number tracking
 */
static uint16_t next_seq_num = 0;              /* Next sequence number to assign */

/**
 * @brief   Structure for retransmission queue entry
 */
typedef struct retransmit_entry {
    gnrc_pktsnip_t *pkt;                       /* Packet to retransmit */
    uint16_t seq_num;                          /* Sequence number */
    uint16_t retries;                          /* Number of retries */
    uint16_t src_port;                         /* Source port for context */
    uint16_t dst_port;                         /* Destination port for context */
    bool used; /* Flag to indicate if entry is used */
} retransmit_entry_t;

/**
 * @brief   Extended UDP header with ACK field and sequence number
 */
typedef struct {
    network_uint16_t src_port;                 /* Source port */
    network_uint16_t dst_port;                 /* Destination port */
    network_uint16_t length;                   /* Length */
    network_uint16_t checksum;                 /* Checksum */
    network_uint16_t is_ack;                   /* 1 for ACK packet, 0 for data */
    network_uint16_t seq_num;                  /* Sequence number for data or ACK */
} udp_hdr_reliable_t;

#define MAX_RETRANSMIT_ENTRIES 5
retransmit_entry_t retransmit_queue[MAX_RETRANSMIT_ENTRIES];

typedef struct {
    gnrc_pktsnip_t *pkt; /* ptr to the instance */
    retransmit_entry_t *queue; /* ptr to dst address */
    uint32_t seq; /* seq number */
} send_context_t;


/**
 * @brief   Calculate the UDP checksum dependent on the network protocol
 */
static uint16_t _calc_csum(gnrc_pktsnip_t *hdr, gnrc_pktsnip_t *pseudo_hdr,
                           gnrc_pktsnip_t *payload)
{
    uint16_t csum = 0;
    uint16_t len = (uint16_t)hdr->size;

    /* Process the payload */
    while (payload && payload != hdr && payload != pseudo_hdr) {
        csum = inet_csum_slice(csum, (uint8_t *)(payload->data), payload->size, len);
        len += (uint16_t)payload->size;
        payload = payload->next;
    }
    /* Process applicable UDP header bytes */
    // if (USE_EXTENDED_UDP_HDR) {
    csum = inet_csum_slice(csum, (uint8_t *)hdr->data, sizeof(udp_hdr_reliable_t), len);
    // } else {
    //     csum = inet_csum_slice(csum, (uint8_t *)hdr->data, sizeof(udp_hdr_t), len);
    // }
    // csum = inet_csum(csum, (uint8_t *)hdr->data, sizeof(udp_hdr_reliable_t));

    switch (pseudo_hdr->type) {
#ifdef MODULE_GNRC_IPV6
        case GNRC_NETTYPE_IPV6:
            csum = ipv6_hdr_inet_csum(csum, pseudo_hdr->data, PROTNUM_UDP, len);
            break;
#endif
        default:
            return 0;
    }
    /* Return inverted results */
    if (csum == 0xFFFF) {
        return 0xFFFF;
    } else {
        return ~csum;
    }
}

#if !defined(USE_FC)

static void _add_to_retransmit_queue(gnrc_pktsnip_t *pkt, uint32_t seq_num,
                                     uint16_t src_port, uint16_t dst_port)
{
    for (int i = 0; i < MAX_RETRANSMIT_ENTRIES; i++) {
        if (!retransmit_queue[i].used) {
            gnrc_pktbuf_hold(pkt, 1); /* prevent release */
            retransmit_queue[i].used = true;
            retransmit_queue[i].pkt = pkt;
            retransmit_queue[i].seq_num = seq_num;
            retransmit_queue[i].retries = 0;
            retransmit_queue[i].src_port = src_port;
            retransmit_queue[i].dst_port = dst_port;
            return;
        }
    }
    DEBUG("udp: retransmit queue full, cannot store packet\n");
    // gnrc_pktbuf_release(pkt);
}

static void _remove_from_retransmit_queue(uint16_t seq_num)
{
    for (int i = 0; i < MAX_RETRANSMIT_ENTRIES; i++) {
        if (retransmit_queue[i].used && (retransmit_queue[i].seq_num == seq_num)) {
            DEBUG("udp: removing retransmit entry for seq=%d\n", seq_num);
            // gnrc_pktbuf_release(retransmit_queue[i].pkt);
            retransmit_queue[i].used = false;
            return;
        }
    }
}


static void _check_retransmit_queue(void)
{
    for (int i = 0; i < MAX_RETRANSMIT_ENTRIES; i++) {
        if (retransmit_queue[i].used) {
            retransmit_entry_t *entry = &retransmit_queue[i];
            if ((entry->seq_num != (next_seq_num - 1)) && (entry->retries < MAX_RETRIES)) {
            // if (entry->retries < MAX_RETRIES) {
                entry->retries++;
                DEBUG("udp: retransmitting packet seq=%d, attempt %d\n", entry->seq_num, entry->retries);
                if (!gnrc_netapi_dispatch_send(GNRC_NETTYPE_IPV6, GNRC_NETREG_DEMUX_CTX_ALL, entry->pkt)) {
                    DEBUG("udp: cannot retransmit packet\n");
                    continue;
                }
                _remove_from_retransmit_queue(entry->seq_num);
            }
            else if (entry->retries >= MAX_RETRIES) {
                DEBUG("udp: max retries reached for seq=%d, dropping packet\n", entry->seq_num);
                gnrc_pktbuf_release(entry->pkt);
                retransmit_queue[i].used = false;
            }
        }
    }
}

/**
 * @brief   Send ACK packet for a specific sequence number
 */
static void _send_ack(uint16_t src_port, uint16_t dst_port, uint16_t seq_num,
                      gnrc_pktsnip_t *pseudo_hdr)
{
    /* Allocate UDP header */
    gnrc_pktsnip_t *udp = gnrc_udp_hdr_build(NULL, src_port, dst_port);
    if (udp == NULL) {
        DEBUG("udp: cannot allocate UDP header for ACK\n");
        return;
    }
    udp_hdr_reliable_t *hdr = (udp_hdr_reliable_t *)udp->data;
    hdr->is_ack = byteorder_htons(1);
    hdr->seq_num = byteorder_htons(seq_num);
    hdr->length = byteorder_htons(sizeof(udp_hdr_reliable_t));

    /* Extract source and destination IPv6 addresses from pseudo_hdr */
    ipv6_hdr_t *ipv6_hdr = (ipv6_hdr_t *)pseudo_hdr->data;
    // ipv6_addr_t *src_addr = &ipv6_hdr->dst;  /* Swap src/dst for ACK */
    ipv6_addr_t *dst_addr = &ipv6_hdr->src;

    /* Allocate IPv6 header */
    gnrc_pktsnip_t *ip = gnrc_ipv6_hdr_build(udp, NULL, dst_addr);
    if (ip == NULL) {
        DEBUG("udp: cannot allocate IPv6 header for ACK\n");
        gnrc_pktbuf_release(udp);
        return;
    }

    /* Calculate checksum after IPv6 header is added */
    hdr->checksum = byteorder_htons(_calc_csum(udp, ip, NULL));

    /* Add netif header if interface is specified in pseudo_hdr */
    gnrc_pktsnip_t *pkt = ip;
    // if (pseudo_hdr->type == GNRC_NETTYPE_NETIF) {
        gnrc_pktsnip_t *netif_hdr = gnrc_netif_hdr_build(NULL, 0, NULL, 0);
        if (netif_hdr == NULL) {
            DEBUG("udp: cannot allocate netif header for ACK\n");
            gnrc_pktbuf_release(ip);
            return;
        }
        gnrc_netif_t *netif = gnrc_netif_get_by_pid(6); // Example PID, adjust as needed
        if(netif == NULL) {
            DEBUG("udp: cannot find netif for ACK\n");
            gnrc_pktbuf_release(ip);
            return;
        }
        gnrc_netif_hdr_set_netif(netif_hdr->data, netif);
        pkt = gnrc_pkt_prepend(ip, netif_hdr);
        if (pkt == NULL) {
            DEBUG("udp: cannot prepend netif header for ACK\n");
            gnrc_pktbuf_release(ip);
            return;
        }
    // }

    /* Send packet to network layer */
    if (!gnrc_netapi_dispatch_send(GNRC_NETTYPE_IPV6, GNRC_NETREG_DEMUX_CTX_ALL, pkt)) {
        DEBUG("udp: cannot send ACK packet: no UDP thread found\n");
        gnrc_pktbuf_release(ip);
        return;
    }
    DEBUG("udp: sent ACK for seq=%u\n", seq_num);
}
#endif /* !USE_FC */


void show_retransmit_queue(void)
{
    printf("Retransmission Queue:\n");
    for (int i = 0; i < MAX_RETRANSMIT_ENTRIES; i++) {
        // if (retransmit_queue[i].used) {
            printf("Entry %d: pointer: %d \n", i, (uintptr_t)(void *)&retransmit_queue[i]);
            printf("  Packet: %p\n", (void *)retransmit_queue[i].pkt);
            printf("  Sequence Number: %u\n", retransmit_queue[i].seq_num);
            printf("  Retries: %u\n", retransmit_queue[i].retries);
            printf("  Source Port: %u\n", retransmit_queue[i].src_port);
            printf("  Destination Port: %u\n", retransmit_queue[i].dst_port);
            printf("  Used: %s\n", retransmit_queue[i].used ? "Yes" : "No");
            printf("----------------------------\n");
        // }
    }
}


#if !defined(USE_FC)
static void _receive(gnrc_pktsnip_t *pkt)
{
    gnrc_pktsnip_t *udp, *ipv6;
    udp_hdr_reliable_t *hdr;
    // show_retransmit_queue();

    /* Check retransmission queue before processing */
    _check_retransmit_queue();

    /* Mark UDP header */
    udp = gnrc_pktbuf_start_write(pkt);
    if (udp == NULL) {
        DEBUG("udp: unable to get write access to packet\n");
        gnrc_pktbuf_release(pkt);
        return;
    }
    pkt = udp;

    ipv6 = gnrc_pktsnip_search_type(pkt, GNRC_NETTYPE_IPV6);
    assert(ipv6 != NULL);

    if ((pkt->next != NULL) && (pkt->next->type == GNRC_NETTYPE_UDP) &&
        (pkt->next->size == sizeof(udp_hdr_reliable_t))) {
        udp = pkt->next;
    } else {
        udp = gnrc_pktbuf_mark(pkt, sizeof(udp_hdr_reliable_t), GNRC_NETTYPE_UDP);
        if (udp == NULL) {
            DEBUG("udp: error marking UDP header, dropping packet\n");
            gnrc_pktbuf_release(pkt);
            return;
        }
    }
    pkt->type = GNRC_NETTYPE_UNDEF;
    hdr = (udp_hdr_reliable_t *)udp->data;

    /* Validate checksum */
    if (byteorder_ntohs(hdr->checksum) == 0) {
        DEBUG("udp: received packet with zero checksum, dropping it\n");
        gnrc_pktbuf_release(pkt);
        return;
    }
    // if (_calc_csum(udp, ipv6, pkt) != 0xFFFF) {
    //     DEBUG("udp: received packet with invalid checksum, dropping it\n");
    //     gnrc_pktbuf_release(pkt);
    //     return;
    // }

    uint16_t src_port = byteorder_ntohs(hdr->src_port);
    uint16_t dst_port = byteorder_ntohs(hdr->dst_port);
    uint16_t seq_num = byteorder_ntohs(hdr->seq_num);

    /* Handle packet */
    if (byteorder_ntohs(hdr->is_ack)) {
        /* Received ACK, remove corresponding packet from retransmission queue */
        DEBUG("udp: Received ACK for seq=%u, removing from retransmit queue\n", seq_num);
        _remove_from_retransmit_queue(seq_num);
        gnrc_pktbuf_release(pkt);
    } else {
        /* Received data packet, send ACK and forward to application */
        DEBUG("udp: Received data packet, send ACK and forward to application\n");
        _send_ack(dst_port, src_port, seq_num, ipv6);
        if (!gnrc_netapi_dispatch_receive(GNRC_NETTYPE_UDP, dst_port, pkt)) {
            DEBUG("udp: unable to forward packet as no one is interested\n");
            gnrc_icmpv6_error_dst_unr_send(ICMPV6_ERROR_DST_UNR_PORT, pkt);
            gnrc_pktbuf_release(pkt);
        }
    }
}
#endif /* !USE_FC */

#if !defined(USE_FC)
static void _send(gnrc_pktsnip_t *pkt)
{
    udp_hdr_reliable_t *hdr;
    gnrc_pktsnip_t *udp_snip, *tmp;
    gnrc_nettype_t target_type = pkt->type;

    /* Check retransmission queue before sending */
    _check_retransmit_queue();

    /* Write protect first header */
    tmp = gnrc_pktbuf_start_write(pkt);
    if (tmp == NULL) {
        DEBUG("udp: cannot send packet: unable to allocate packet\n");
        gnrc_pktbuf_release(pkt);
        return;
    }
    pkt = tmp;
    udp_snip = tmp->next;

    /* Get and write protect until UDP snip */
    while ((udp_snip != NULL) && (udp_snip->type != GNRC_NETTYPE_UDP)) {
        udp_snip = gnrc_pktbuf_start_write(udp_snip);
        if (udp_snip == NULL) {
            DEBUG("udp: cannot send packet: unable to allocate packet\n");
            gnrc_pktbuf_release(pkt);
            return;
        }
        tmp->next = udp_snip;
        tmp = udp_snip;
        udp_snip = udp_snip->next;
    }

    assert(udp_snip != NULL);

    /* Write protect UDP snip */
    udp_snip = gnrc_pktbuf_start_write(udp_snip);
    if (udp_snip == NULL) {
        DEBUG("udp: cannot send packet: unable to allocate packet\n");
        gnrc_pktbuf_release(pkt);
        return;
    }
    tmp->next = udp_snip;
    hdr = (udp_hdr_reliable_t *)udp_snip->data;

    /* Fill in is_ack and sequence number */
    if (hdr->length.u16 > sizeof(udp_hdr_reliable_t)) {
        hdr->is_ack = byteorder_htons(0);  /* Data packet */
        hdr->seq_num = byteorder_htons(next_seq_num);
        _add_to_retransmit_queue(pkt, next_seq_num,
                                 byteorder_ntohs(hdr->src_port),
                                 byteorder_ntohs(hdr->dst_port));
        next_seq_num++;  /* Increment sequence number */
    } else {
        hdr->is_ack = byteorder_htons(1);  /* ACK packet */
        /* seq_num already set by _send_ack */
    }

    /* Fill in size field */
    hdr->length = byteorder_htons(gnrc_pkt_len(udp_snip));

    /* Set to IPv6 if first header is netif header */
    if (target_type == GNRC_NETTYPE_NETIF) {
        target_type = pkt->next->type;
    }

    /* Forward packet to the network layer */
    if (!gnrc_netapi_dispatch_send(target_type, GNRC_NETREG_DEMUX_CTX_ALL, pkt)) {
        DEBUG("udp: cannot send packet: network layer not found\n");
        gnrc_pktbuf_release(pkt);
    }
}
#endif /* !USE_FC */

static void *_event_loop(void *arg)
{
    (void)arg;
    msg_t msg, reply;
    msg_t msg_queue[GNRC_UDP_MSG_QUEUE_SIZE];
    gnrc_netreg_entry_t netreg = GNRC_NETREG_ENTRY_INIT_PID(GNRC_NETREG_DEMUX_CTX_ALL,
                                                            thread_getpid());
    reply.type = GNRC_NETAPI_MSG_TYPE_ACK;
    reply.content.value = (uint32_t)-ENOTSUP;
    msg_init_queue(msg_queue, GNRC_UDP_MSG_QUEUE_SIZE);
    gnrc_netreg_register(GNRC_NETTYPE_UDP, &netreg);
#if TIME_DEBUG
    uint32_t start, end;
#endif

    /* Dispatch NETAPI messages */
    while (1) {
        msg_receive(&msg);
        switch (msg.type) {
            case GNRC_NETAPI_MSG_TYPE_RCV:
                DEBUG("udp: GNRC_NETAPI_MSG_TYPE_RCV\n");
            #if TIME_DEBUG
                start = ztimer_now(ZTIMER_USEC);
            #endif
#if USE_FC
                send_context_t rec_ctx = {
                    .pkt = msg.content.ptr, // No packet context for this example
                    .queue = retransmit_queue,
                    .seq = next_seq_num // Sequence number not used in this example
                };
                fc_execute_hook(&rec_ctx, sizeof(rec_ctx), FC_HOOK_UDP_RECV);
                // fc_execute_hook(&rec_ctx, sizeof(rec_ctx), FC_EXPER);
                // show_retransmit_queue();
#else
                _receive(msg.content.ptr);
                // show_retransmit_queue();
#endif
            #if TIME_DEBUG  
                end = ztimer_now(ZTIMER_USEC);
                printf("Time taken to process RECV: %u us\n", (end - start));
            #endif
                break;
            
            case GNRC_NETAPI_MSG_TYPE_SND:
                DEBUG("udp: GNRC_NETAPI_MSG_TYPE_SND\n");
            #if TIME_DEBUG
                start = ztimer_now(ZTIMER_USEC);
            #endif
#if USE_FC
                send_context_t send_ctx = {
                    .pkt = msg.content.ptr, // No packet context for this example
                    .queue = retransmit_queue,
                    .seq = next_seq_num // Sequence number not used in this example
                };
                fc_execute_hook(&send_ctx, sizeof(send_ctx), FC_HOOK_UDP_SEND);
                // next_seq_num = send_ctx.seq; // Update sequence number from context
                
                // show_retransmit_queue();
                // fc_execute_hook(&send_ctx, sizeof(send_ctx), FC_EXPER);
                // printf("queue pointer: %p\n", (void *)retransmit_queue);
                // printf("queue pointer - i=1: %d\n", (uintptr_t)(void *)&(retransmit_queue[1]));
                // printf("pkt: %d\n", (uintptr_t)(msg.content.ptr));
                // printf("size pktsnip: %zu\n", sizeof(gnrc_pktsnip_t));
#else
                _send(msg.content.ptr);
                // show_retransmit_queue();
#endif
            #if TIME_DEBUG
                end = ztimer_now(ZTIMER_USEC);
                printf("Time taken to process SEND: %u us\n", (end - start));
            #endif
                break;
            case GNRC_NETAPI_MSG_TYPE_SET:
            case GNRC_NETAPI_MSG_TYPE_GET:
                msg_reply(&msg, &reply);
                break;
            default:
                DEBUG("udp: received unidentified message\n");
                break;
        }
    }

    return NULL;
}

int gnrc_udp_calc_csum(gnrc_pktsnip_t *hdr, gnrc_pktsnip_t *pseudo_hdr)
{
    uint16_t csum;

    if ((hdr == NULL) || (pseudo_hdr == NULL)) {
        return -EFAULT;
    }
    if (hdr->type != GNRC_NETTYPE_UDP) {
        return -EBADMSG;
    }

    csum = _calc_csum(hdr, pseudo_hdr, hdr->next);
    if (csum == 0) {
        return -ENOENT;
    }
    // if(USE_EXTENDED_UDP_HDR){
        ((udp_hdr_reliable_t *)hdr->data)->checksum = byteorder_htons(csum);
    // } else {
    // ((udp_hdr_t *)hdr->data)->checksum = byteorder_htons(csum);
    // }
    return 0;
}

gnrc_pktsnip_t *gnrc_udp_hdr_build(gnrc_pktsnip_t *payload, uint16_t src,
                                   uint16_t dst)
{
    assert((src > 0) && (dst > 0));

    gnrc_pktsnip_t *res;
    /* Allocate header */
    // if(USE_EXTENDED_UDP_HDR){
        res = gnrc_pktbuf_add(payload, NULL, sizeof(udp_hdr_reliable_t), GNRC_NETTYPE_UDP);
    // } else{
    //     res = gnrc_pktbuf_add(payload, NULL, sizeof(udp_hdr_t), GNRC_NETTYPE_UDP);
    // }
    // res->type = GNRC_NETTYPE_UDP;
    if (res == NULL) {
        return NULL;
    }
    
    
    // if(USE_EXTENDED_UDP_HDR){
        /* Initialize header */
        udp_hdr_reliable_t *hdr;
        hdr = (udp_hdr_reliable_t *)res->data;
        hdr->checksum = byteorder_htons(0);
        hdr->is_ack = byteorder_htons(0);
        hdr->seq_num = byteorder_htons(0);
        hdr->src_port = byteorder_htons(src);
        hdr->dst_port = byteorder_htons(dst);
    // } else {
    //     udp_hdr_t *hdr;
    //     hdr = (udp_hdr_t *)res->data;
    //     hdr->checksum = byteorder_htons(0);
    //     hdr->src_port = byteorder_htons(src);
    //     hdr->dst_port = byteorder_htons(dst);
    // }
    
    return res;
}

int gnrc_udp_init(void)
{
    if (_pid == KERNEL_PID_UNDEF) {
        _pid = thread_create(_stack, sizeof(_stack), GNRC_UDP_PRIO,
                             THREAD_CREATE_STACKTEST, _event_loop, NULL, "udp");
    }
    return _pid;
}

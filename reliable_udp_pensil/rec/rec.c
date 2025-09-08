#include <stdint.h>

#include "bpfapi/helpers.h"
#include "bpfapi/helpers_net.h"
#include "net/gnrc.h"
#include "net/gnrc/udp.h"
#include "net/gnrc/ipv6.h"

/* return values*/
enum{
    ERROR = -1,
    OK,
};

/******************************************************************************* */
#define TYPEOF_POINTER(ptr) typeof(*(ptr))
#define SIZEOF_MEMBER(type, member) sizeof(((type *)0)->member)

#define _GET_ELEMENT(ptr, member) \
    ((typeof(((TYPEOF_POINTER(ptr)*)0)->member)) \
        bpf_vm_pointer_get_element((uint8_t *)ptr, \
            offsetof(TYPEOF_POINTER(ptr), member), \
            SIZEOF_MEMBER(TYPEOF_POINTER(ptr), member)))

#define _GET_ELEMENT_POINTER(ptr, member) \
    bpf_vm_pointer_get_element_pointer((uint8_t *)ptr, offsetof(TYPEOF_POINTER(ptr), member))
    //((uint8_t *) (uintptr_t)ptr + (offsetof(TYPEOF_POINTER(ptr), member)))

 #define _GET_NET_ELEMENT(ptr, member) \
    bpf_vm_pointer_get_element((uint8_t *)ptr, offsetof(TYPEOF_POINTER(ptr), member), SIZEOF_MEMBER(TYPEOF_POINTER(ptr), member))

#define _SET_ELEMENT(ptr, member, value) \
    bpf_vm_pointer_set_element((uint8_t *)ptr, offsetof(TYPEOF_POINTER(ptr), member), value, SIZEOF_MEMBER(TYPEOF_POINTER(ptr), member))
/******************************************************************************* */

/**
 * @brief   Extended UDP header with ACK field and sequence number
 */
typedef struct {
    uint16_t src_port;                 /* Source port */
    uint16_t dst_port;                 /* Destination port */
    uint16_t length;                   /* Length */
    uint16_t checksum;                 /* Checksum */
    uint16_t is_ack;                   /* 1 for ACK packet, 0 for data */
    uint16_t seq_num;                  /* Sequence number for data or ACK */
} udp_hdr_reliable_t;

/**
 * @brief   Structure for retransmission queue entry
 */
typedef struct retransmit_entry {
    uintptr_t pkt;                       /* Packet to retransmit */
    uint16_t seq_num;                          /* Sequence number */
    uint16_t retries;                          /* Number of retries */
    uint16_t src_port;                         /* Source port for context */
    uint16_t dst_port;                         /* Destination port for context */
    bool used; /* Flag to indicate if entry is used */
} retransmit_entry_t;


/**
 * @brief   Check and retransmit timed-out packets
 */
#define MAX_RETRANSMIT_ENTRIES 5
/**
 * @brief   Retransmission parameters
 */
#define MAX_RETRIES (2)                        /* Maximum retransmission attempts */
static void _remove_from_retransmit_queue(retransmit_entry_t *queue, uint16_t seq_num)
{
    for (int i = 0; i < MAX_RETRANSMIT_ENTRIES; i++) {
        retransmit_entry_t *entry = (retransmit_entry_t *)(((uint8_t *) queue) + (i*sizeof(retransmit_entry_t)));
        if (_GET_ELEMENT(entry, used) && (_GET_ELEMENT(entry, seq_num) == seq_num)) {
            _SET_ELEMENT(entry, used, false);
            return;
        }
    }
}

static void _check_retransmit_queue(retransmit_entry_t *queue, uint16_t next_seq_num)
{
    for (int i = 0; i < MAX_RETRANSMIT_ENTRIES; i++) {
        // retransmit_entry_t *entry = &queue[i];
        retransmit_entry_t *entry = (retransmit_entry_t *)(((uint8_t *) queue) + (i*sizeof(retransmit_entry_t)));
        if (_GET_ELEMENT(entry, used)) {
            uint16_t retries = _GET_ELEMENT(entry, retries);
            uint16_t seq_num = _GET_ELEMENT(entry, seq_num);
            if ((_GET_ELEMENT(entry, seq_num) != next_seq_num - 1) && (retries < MAX_RETRIES) && (_GET_ELEMENT(entry, pkt))) {
                _SET_ELEMENT(entry, retries, retries + 1);

                if (!bpf_gnrc_netapi_dispatch_send(GNRC_NETTYPE_IPV6, GNRC_NETREG_DEMUX_CTX_ALL, _GET_ELEMENT(entry, pkt))) {
                    // DEBUG("udp: cannot retransmit packet\n");
                    continue;
                }
            _remove_from_retransmit_queue(queue, entry->seq_num);
            }
            
            else if (_GET_ELEMENT(entry, retries) >= MAX_RETRIES) {
                bpf_gnrc_pktbuf_release(_GET_ELEMENT(entry, pkt));
                _SET_ELEMENT(entry, used, false);
            }
        }
    }
}

static void _add_to_retransmit_queue(gnrc_pktsnip_t *pkt, uint16_t seq_num,
                                    uint16_t src_port, uint16_t dst_port,
                                    retransmit_entry_t *queue)
{
    for (int i = 0; i < MAX_RETRANSMIT_ENTRIES; i++) {
        retransmit_entry_t *entry = (retransmit_entry_t *)(((uint8_t *) queue) + (i*sizeof(retransmit_entry_t)));
        // retransmit_entry_t *entry = &queue[i];
        // bool *used = (bool *)(((uint8_t *) retransmit_used) + (i*sizeof(bool)));
        if (!_GET_ELEMENT(entry, used)) {
            bpf_gnrc_pktbuf_hold(pkt, 1); /* prevent release */
            _SET_ELEMENT(entry, used, 1);
            _SET_ELEMENT(entry, pkt, pkt);
            _SET_ELEMENT(entry, seq_num, seq_num);
            _SET_ELEMENT(entry, retries, 0);
            _SET_ELEMENT(entry, src_port, src_port);
            _SET_ELEMENT(entry, dst_port, dst_port);
            return;
        }   
    }

    // DEBUG("udp: retransmit queue full, cannot store packet\n");
    // bpf_gnrc_pktbuf_release(pkt);
}


static int _send_ack(uint16_t src_port, uint16_t dst_port, uint16_t seq_num,
                      gnrc_pktsnip_t *pseudo_hdr)
{
    /* Allocate UDP header */
    gnrc_pktsnip_t *udp = bpf_gnrc_udp_hdr_build(NULL, src_port, dst_port);
    if (udp == NULL) {
        // DEBUG("udp: cannot allocate UDP header for ACK\n");
        return 1;
    }
    udp_hdr_reliable_t *hdr = (udp_hdr_reliable_t *)_GET_ELEMENT(udp, data);
    hdr->is_ack = bpf_byteorder_htons(1);
    hdr->seq_num = bpf_byteorder_htons(seq_num);
    hdr->length = bpf_byteorder_htons(sizeof(udp_hdr_reliable_t));

    /* Extract source and destination IPv6 addresses from pseudo_hdr */
    ipv6_hdr_t *ipv6_hdr = (ipv6_hdr_t *)_GET_ELEMENT(pseudo_hdr, data);
    // ipv6_addr_t *src_addr = &ipv6_hdr->dst;  /* Swap src/dst for ACK */
    ipv6_addr_t *dst_addr = _GET_ELEMENT_POINTER(ipv6_hdr, src); /* Use source as destination for ACK */

    /* Allocate IPv6 header */
    gnrc_pktsnip_t *ip = bpf_gnrc_ipv6_hdr_build(udp, NULL, dst_addr);
    if (ip == NULL) {
        // DEBUG("udp: cannot allocate IPv6 header for ACK\n");
        bpf_gnrc_pktbuf_release(udp);
        return 2;
    }

    /* Calculate checksum after IPv6 header is added */
    // hdr->checksum = bpf_byteorder_htons(_calc_csum(udp, ip, NULL));

    /* Add netif header if interface is specified in pseudo_hdr */
    gnrc_pktsnip_t *pkt = ip;
    // if (pseudo_hdr->type == GNRC_NETTYPE_NETIF) {
        gnrc_pktsnip_t *netif_hdr = bpf_gnrc_netif_hdr_build(NULL, 0, NULL, 0);
        if (netif_hdr == NULL) {
            // DEBUG("udp: cannot allocate netif header for ACK\n");
            bpf_gnrc_pktbuf_release(ip);
            return 3;
        }
        gnrc_netif_t *netif = bpf_gnrc_netif_get_by_pid(6); // Example PID, adjust as needed
        if(netif == NULL) {
            // DEBUG("udp: cannot find netif for ACK\n");
            bpf_gnrc_pktbuf_release(ip);
            return 4;
        }
        bpf_gnrc_netif_hdr_set_netif(netif_hdr->data, netif);
        pkt = bpf_gnrc_pkt_prepend(ip, netif_hdr);
        if (pkt == NULL) {
            // DEBUG("udp: cannot prepend netif header for ACK\n");
            bpf_gnrc_pktbuf_release(ip);
            return 5;
        }
    // }

    /* Send packet to network layer */
    if (!bpf_gnrc_netapi_dispatch_send(GNRC_NETTYPE_IPV6, GNRC_NETREG_DEMUX_CTX_ALL, pkt)) {
        // DEBUG("udp: cannot send ACK packet: no UDP thread found\n");
        bpf_gnrc_pktbuf_release(pkt);
        return 6;
    }
    return OK;
}

typedef struct {
    uintptr_t pkt; /* ptr to the instance */
    uintptr_t queue; /* ptr to dst address */
    uint32_t seq; /* seq number */
} rec_context_t;

typedef struct {
    uintptr_t pseudo_hdr;
    uint16_t src_port; 
    uint16_t dst_port;
    uint16_t seq_num; 
} ack_context_t;

/**
 * @brief   Receive UDP packet from network layer and forward to the proper port.
 * @pre @p  pkt != NULL
 *
 * @param[in] pkt       A gnrc_pktsnip_t pointer to the pkt sent by network layer.
 *                      It represents the context of the FC.
 *                      
 *
 * @return  OK, in case of successful handling
 * @return  ERROR, in case of any error which stop the processing
 */

uint32_t rec(rec_context_t *ctx)
{
    gnrc_pktsnip_t *pkt = (gnrc_pktsnip_t *)(uintptr_t)ctx->pkt;
    retransmit_entry_t *queue = (retransmit_entry_t *)(uintptr_t)ctx->queue;
    uint32_t next_seq_num = (uint32_t) ctx->seq;

    gnrc_pktsnip_t *udp = NULL;
    gnrc_pktsnip_t *ipv6 = NULL;
    gnrc_pktsnip_t *next = NULL;

    uint32_t res = OK;

    /* Check retransmission queue before sending */
    _check_retransmit_queue(queue, _GET_ELEMENT(ctx, seq));
    
    // /* mark UDP header */
    // if (pkt == NULL){
    //     bpf_gnrc_pktbuf_release(pkt);
    //     return ERROR;
    // }
    
    /* mark UDP header */
    udp = bpf_gnrc_pktbuf_start_write(pkt);
    if (udp == NULL) {
        // bpf_printf(err1);
        bpf_gnrc_pktbuf_release(pkt);
        return 1;
    }

    /* start use of the protected packet*/
    pkt = udp;
    /* find IPV6 snip in the packet*/
    ipv6 = bpf_gnrc_pktsnip_search_type(pkt, GNRC_NETTYPE_IPV6); 
    // if (ipv6 == NULL) {
    //     bpf_gnrc_pktbuf_release(pkt);
    //     return ERROR;
    // }

    if((_GET_ELEMENT(pkt, next) != NULL) && (_GET_ELEMENT(pkt, type) == GNRC_NETTYPE_UDP) && 
        (_GET_ELEMENT(pkt, size) == sizeof(udp_hdr_t))) {
        /* UDP header was already marked. Take it. */
        udp = _GET_ELEMENT(pkt, next);
    }
    
    else{
        udp = bpf_gnrc_pktbuf_mark(pkt, sizeof(udp_hdr_t), GNRC_NETTYPE_UDP);
        if (udp == NULL) {
            //bpf_printf(err2);
            bpf_gnrc_pktbuf_release(pkt);
            return 2;
        }
    }

    /* mark payload as Type: UNDEF */
    _SET_ELEMENT(pkt, type, GNRC_NETTYPE_UNDEF);

    /* get explicit pointer to UDP header */
    udp_hdr_reliable_t *hdr = NULL;
    hdr = (udp_hdr_reliable_t *)_GET_ELEMENT(udp, data);
    
    // /* check the checksum*/
    // if (hdr!=NULL){
    //     if ((bpf_gnrc_pktsnip_get_udp_hcsum(hdr) == 0) || ((uint16_t)(uintptr_t) bpf_calc_csum(udp, ipv6, pkt) != 0xFFFF)) {
    //         //bpf_printf(err3);
    //         bpf_gnrc_pktbuf_release(pkt);
    //         return ERROR;
    //     }
    // }

    uint16_t src_port = bpf_byteorder_ntohs(_GET_ELEMENT(hdr, src_port));
    uint16_t dst_port = bpf_byteorder_ntohs(_GET_ELEMENT(hdr, dst_port));
    uint16_t seq_num = bpf_byteorder_ntohs(_GET_ELEMENT(hdr, seq_num));

    /* Handle packet */
    if (bpf_byteorder_ntohs(_GET_ELEMENT(hdr, is_ack))) {
        /* Received ACK, remove corresponding packet from retransmission queue */
        for (int i = 0; i < MAX_RETRANSMIT_ENTRIES; i++) {
            retransmit_entry_t *entry = (retransmit_entry_t *)(((uint8_t *) queue) + (i*sizeof(retransmit_entry_t)));
            if (_GET_ELEMENT(entry, used) && (_GET_ELEMENT(entry, seq_num) == seq_num)) {
                _SET_ELEMENT(entry, used, false);
                bpf_gnrc_pktbuf_release(_GET_ELEMENT(entry, pkt));
                break;
            }
        }
        /* ************************** */
        bpf_gnrc_pktbuf_release(pkt);
        return 8;

    /* send the packet to the proper port*/
    } else {
        res = _send_ack(dst_port, src_port, seq_num, ipv6);

        // ack_context_t ack_ctx = {
        //     .pseudo_hdr = (uintptr_t)ipv6,
        //     .src_port = src_port,
        //     .dst_port = dst_port,
        //     .seq_num = seq_num
        // };
        // res = bpf_trigger_hook(2, (uintptr_t)&ack_ctx, sizeof(ack_context_t));

        if (!bpf_gnrc_netapi_dispatch_receive(GNRC_NETTYPE_UDP, dst_port, pkt)) {
            bpf_gnrc_pktbuf_release(pkt);
            return 3;
        }
    }
    
    //bpf_printf(end);

    return res;
}
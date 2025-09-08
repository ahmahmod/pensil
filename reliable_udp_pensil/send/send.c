#include <stdint.h>
//#include <stdio.h>
//#include <string.h>
#include "bpfapi/helpers.h"
#include "bpfapi/helpers_net.h"
#include "net/gnrc.h"
#include "net/gnrc/udp.h"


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

                if (!bpf_gnrc_netapi_dispatch_send(GNRC_NETTYPE_IPV6, GNRC_NETREG_DEMUX_CTX_ALL, 
                    (gnrc_pktsnip_t *)_GET_ELEMENT(entry, pkt))) {
                    // DEBUG("udp: cannot retransmit packet\n");
                    continue;
                }
            _remove_from_retransmit_queue(queue, entry->seq_num);
            }
            
            else if (_GET_ELEMENT(entry, retries) >= MAX_RETRIES) {
                bpf_gnrc_pktbuf_release((gnrc_pktsnip_t *)_GET_ELEMENT(entry, pkt));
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
        if (!_GET_ELEMENT(entry, used)) {
            bpf_gnrc_pktbuf_hold((gnrc_pktsnip_t *)pkt, 1); /* prevent release */
            _SET_ELEMENT(entry, pkt, (uintptr_t)pkt);
            _SET_ELEMENT(entry, seq_num, seq_num);
            _SET_ELEMENT(entry, retries, 0);
            _SET_ELEMENT(entry, src_port, src_port);
            _SET_ELEMENT(entry, dst_port, dst_port);
            _SET_ELEMENT(entry, used, true);
            return;
        }
    }
    // bpf_gnrc_pktbuf_release(pkt);
}

typedef struct {
    uintptr_t pkt; /* ptr to the instance */
    uintptr_t queue; /* ptr to dst address */
    uint32_t seq; /* seq number */
} send_context_t;


/**
 * @brief   Send UDP packet from application layer to the network layer.
 * @pre @p  pkt != NULL
 *
 * @param[in] pkt       A gnrc_pktsnip_t pointer to the pkt sent by the application.
 *                      It represents the context of the FC.
 *                      
 *
 * @return  OK, in case of successful handling
 * @return  ERROR, in case of any error which stop the processing
 */
#define NEXT_SEQ_KEY 2
uint32_t send(send_context_t *ctx)
{
    gnrc_pktsnip_t *pkt = (gnrc_pktsnip_t *)(uintptr_t)ctx->pkt;
    retransmit_entry_t *queue = (retransmit_entry_t *)(uintptr_t)ctx->queue;
    uint32_t next_seq_num = (uint32_t) ctx->seq;

    gnrc_pktsnip_t *udp_snip, *tmp;

    uint32_t res = OK;
    /* Check retransmission queue before sending */
    _check_retransmit_queue(queue, _GET_ELEMENT(ctx, seq));

    tmp = bpf_gnrc_pktbuf_start_write(pkt);
    if (tmp == NULL) {
        //bpf_printf(err1);
        bpf_gnrc_pktbuf_release(pkt);
        return ERROR;
    }

    /* start use of the protected packet*/
    pkt = tmp;
    udp_snip = (gnrc_pktsnip_t *)_GET_ELEMENT(tmp, next);

    /* get and write protect until udp snip */
    int16_t udp_type = (gnrc_nettype_t)(uintptr_t)bpf_gnrc_pktsnip_get_type(udp_snip);
    while ((udp_snip != NULL) && (udp_type != GNRC_NETTYPE_UDP)) {
        udp_snip = bpf_gnrc_pktbuf_start_write(udp_snip);
        if (udp_snip == NULL) {
            //bpf_printf(err1);
            bpf_gnrc_pktbuf_release(pkt);
            return ERROR;
        }
        _SET_ELEMENT(tmp, next, (uintptr_t)udp_snip);
        tmp = udp_snip;
        udp_snip = (gnrc_pktsnip_t *)_GET_ELEMENT(udp_snip, next);
        udp_type = (int)(uintptr_t)bpf_gnrc_pktsnip_get_type(udp_snip);
    }

    /* write protect UDP snip */
    udp_snip = bpf_gnrc_pktbuf_start_write(udp_snip);
    if (udp_snip == NULL) {
        //bpf_printf(err1);
        bpf_gnrc_pktbuf_release(pkt);
        return ERROR;
    }

    /* extract UDP header for manipulation*/
    udp_hdr_reliable_t *hdr;
    _SET_ELEMENT(tmp, next, (uintptr_t) udp_snip);
    hdr = (udp_hdr_reliable_t *) _GET_ELEMENT(udp_snip, data);

    if (pkt == NULL){
        return ERROR;
    }
    /* Fill in is_ack and sequence number */
    if (_GET_ELEMENT(hdr, length) <= sizeof(udp_hdr_reliable_t)){
        _SET_ELEMENT(hdr, is_ack, bpf_byteorder_htons(1));  /* ACK packet */
        res = 2;
    }
    else {
        _SET_ELEMENT(hdr, is_ack, bpf_byteorder_htons(0));  /* Data packet */
        _SET_ELEMENT(hdr, seq_num, bpf_byteorder_htons( _GET_ELEMENT(ctx, seq)));
        _add_to_retransmit_queue(pkt,  _GET_ELEMENT(ctx, seq),
                                 bpf_byteorder_ntohs(_GET_ELEMENT(hdr, src_port)),
                                 bpf_byteorder_ntohs(_GET_ELEMENT(hdr, dst_port)),
                                 queue);
        // _SET_ELEMENT(ctx, seq, _GET_ELEMENT(ctx, seq) + 1);
        ctx->seq =  ctx->seq + 1; // Increment sequence number for next send
        res=9;
    }
    
    /* Fill in size field */
    _SET_ELEMENT(hdr, length, bpf_byteorder_htons(bpf_gnrc_get_pkt_len(udp_snip)));

    /* forward packet to the network layer */
    if (!bpf_gnrc_netapi_dispatch_send(GNRC_NETTYPE_IPV6, GNRC_NETREG_DEMUX_CTX_ALL, pkt)) {
        bpf_gnrc_pktbuf_release(pkt);
        return ERROR;
        
    }

    return res;
}
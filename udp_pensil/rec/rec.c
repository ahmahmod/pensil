#include <stdint.h>

#include "bpfapi/helpers.h"
#include "bpfapi/helpers_net.h"
#include "net/gnrc.h"


/* return values*/
enum{
    ERROR = -1,
    OK,
};

/**
 * @brief   UDP header
 */
typedef struct{
    uint16_t src_port;      /**< source port */
    uint16_t dst_port;      /**< destination port */
    uint16_t length;        /**< payload length (including the header) */
    uint16_t checksum;      /**< checksum */
} udp_hdr_t;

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

// typedef struct {
//     uintptr_t pkt; /* ptr to the instance */
//     uintptr_t queue; /* ptr to dst address */
//     uint16_t seq; /* seq number */
// } send_context_t;

uint32_t rec(gnrc_pktsnip_t *pkt)
{
    // gnrc_pktsnip_t *pkt = (gnrc_pktsnip_t *)(uintptr_t)ctx->pkt;
    gnrc_pktsnip_t *udp = NULL;
    gnrc_pktsnip_t *ipv6 = NULL;
    udp_hdr_t *hdr = NULL;
    
    /* mark UDP header */
    if (pkt == NULL){
        bpf_gnrc_pktbuf_release(pkt);
        return ERROR;
    }
    
    /* mark UDP header */
    udp = bpf_gnrc_pktbuf_start_write(pkt);
    if (udp == NULL) {
        bpf_gnrc_pktbuf_release(pkt);
        return ERROR;
    }

    /* start use of the protected packet*/
    pkt = udp;
    /* find IPV6 snip in the packet*/
    ipv6 = bpf_gnrc_pktsnip_search_type(pkt, GNRC_NETTYPE_IPV6); 
    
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
            return ERROR;
        }
    }

    /* mark payload as Type: UNDEF */
    _SET_ELEMENT(pkt, type, GNRC_NETTYPE_UNDEF);
    /* get explicit pointer to UDP header */
    hdr = (udp_hdr_t *)_GET_ELEMENT(udp, data);
    
    // /* check the checksum*/
    // if (hdr != NULL){
    //     if ((bpf_gnrc_pktsnip_get_udp_hcsum(hdr) == 0) || ((uint16_t)(uintptr_t) bpf_calc_csum(udp, ipv6, pkt) != 0xFFFF)) {
    //         //bpf_printf(err3);
    //         bpf_gnrc_pktbuf_release(pkt);
    //         return ERROR;
    //     }
    // }
    
    uint16_t dst_port = bpf_byteorder_ntohs(_GET_ELEMENT(hdr, dst_port));
    if (!bpf_gnrc_netapi_dispatch_receive(GNRC_NETTYPE_UDP, dst_port, pkt)) {
            bpf_gnrc_pktbuf_release(pkt);
            return ERROR;
    }

    return OK;
}
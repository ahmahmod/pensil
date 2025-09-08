#include <stdint.h>
//#include <stdio.h>
//#include <string.h>

//#include "femtocontainer/builtin_calls.h"
#include "bpfapi/helpers.h"
#include "bpfapi/helpers_net.h"
#include "net/gnrc.h"

/* return values*/
enum{
    TWO = -2,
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



// typedef struct {
//     uintptr_t pkt; /* ptr to the instance */
//     uintptr_t queue; /* ptr to dst address */
//     uint16_t seq; /* seq number */
// } send_context_t;

uint32_t send(gnrc_pktsnip_t *pkt)
{
    if(pkt == NULL) {
        bpf_gnrc_pktbuf_release(pkt);
        return TWO;
    }
    // gnrc_pktsnip_t *pkt = (gnrc_pktsnip_t *)ctx->pkt;
    gnrc_pktsnip_t *udp_snip, *tmp;

    /* write protect first header */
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
//     udp_type = _GET_ELEMENT(udp_snip, type);
        udp_type = (int)(uintptr_t)bpf_gnrc_pktsnip_get_type(udp_snip);
    }
    
    if(udp_snip == NULL) {
        bpf_gnrc_pktbuf_release(pkt);
        return ERROR;
    } 

    /* write protect UDP snip */
    udp_snip = bpf_gnrc_pktbuf_start_write(udp_snip);
    if (udp_snip == NULL) {
        bpf_gnrc_pktbuf_release(pkt);
        return ERROR;
    }

    /* extract UDP header for manipulation*/
    udp_hdr_t *hdr;
    // _SET_ELEMENT(tmp, next, (uintptr_t) udp_snip);
    // hdr = (udp_hdr_t *) _GET_ELEMENT(udp_snip, data);
    bpf_gnrc_pktsnip_set_next(tmp, udp_snip);
    hdr = (udp_hdr_t *)bpf_gnrc_pktsnip_get_data(udp_snip);

    
     /* Fill in size field */
    _SET_ELEMENT(hdr, length, bpf_byteorder_htons(bpf_gnrc_get_pkt_len(udp_snip)));

    /* forward packet to the network layer */
    if (!bpf_gnrc_netapi_dispatch_send(GNRC_NETTYPE_IPV6, GNRC_NETREG_DEMUX_CTX_ALL, pkt)) {
        bpf_gnrc_pktbuf_release(pkt);
        return ERROR;
    }

    return GNRC_NETTYPE_UDP;
}
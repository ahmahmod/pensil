/*
 * Copyright (c) 2021 Koen Zandberg
 *
 * This file is subject to the terms and conditions of the GNU Lesser
 * General Public License v2.1. See the file LICENSE in the top level
 * directory for more details.
 */

/**
 * @ingroup     examples
 * @{
 *
 * @file
 * @brief       BPF tutorial 1 example
 *
 * @author      Koen Zandberg <koen.zandberg@inria.fr>
 *
 * @}
 */
#include <stdio.h>
#include "shell.h"
#include "msg.h"
#include "net/nanocoap_sock.h"
#include "suit/transport/coap.h"
#include "shell.h"
#include "msg.h"

#ifdef MODULE_SUIT_STORAGE_FLASHWRITE
#include "riotboot/slot.h"
#endif

#include "suit/storage.h"
#include "suit/storage/ram.h"

#if USE_FC
#include "blob/rec/rec.bin.h"
#include "blob/send/send.bin.h"
#include "fc_hook.h"
#include "femtocontainer/femtocontainer.h"
#endif


#define COAP_INBUF_SIZE (256U)

/* Extend stacksize of nanocoap server thread */
static char _nanocoap_server_stack[THREAD_STACKSIZE_DEFAULT + THREAD_EXTRA_STACKSIZE_PRINTF];
#define NANOCOAP_SERVER_QUEUE_SIZE     (8)
static msg_t _nanocoap_server_msg_queue[NANOCOAP_SERVER_QUEUE_SIZE];



static void *_nanocoap_server_thread(void *arg)
{
    (void)arg;

    /* nanocoap_server uses gnrc sock which uses gnrc which needs a msg queue */
    msg_init_queue(_nanocoap_server_msg_queue, NANOCOAP_SERVER_QUEUE_SIZE);

    /* initialize nanocoap server instance */
    uint8_t buf[COAP_INBUF_SIZE];
    sock_udp_ep_t local = { .port=COAP_PORT, .family=AF_INET6 };
    nanocoap_server(&local, buf, sizeof(buf));

    return NULL;
}


#define MAIN_QUEUE_SIZE (8)
static msg_t _main_msg_queue[MAIN_QUEUE_SIZE];

#ifdef USE_FC
    /* Define the applications */
    f12r_t bpf_send = {
        .application = send_bin,                  /* The send.bin content */
        .application_len = sizeof(send_bin),      /* Length of the application */
    };

    f12r_t bpf_recv = {
        .application = rec_bin,                  /* The rec.bin content */
        .application_len = sizeof(rec_bin),      /* Length of the application */
    };

    /* Define the hooks */
    static f12r_hook_t send_hook = {
        .application = &bpf_send,
    };

    static f12r_hook_t recv_hook = {
        .application = &bpf_recv,
    };
#endif


/*Use the application which call the udp send FC*/
extern int udp_cmd(int argc, char **argv);

/* Shell commands defination.
This function is called when the user types the command name into the shell.
1.A string representing the command name (e.g., "udp").
2.A string describing what the command does (e.g., "send data over UDP and listen on UDP ports").
3.A function pointer that points to the implementation of the command (e.g., udp_cmd).
*/
static const shell_command_t shell_commands[] = {
  { "udp", "send data over UDP and listen on UDP ports", udp_cmd },
  { NULL, NULL, NULL }
};

int main(void)
{
    // #ifdef MODULE_SUIT_STORAGE_FLASHWRITE
    //     cmd_print_current_slot(0, NULL);
    //     cmd_print_riotboot_hdr(0, NULL);
    // #endif
    /* start suit coap updater thread */
    suit_coap_run();

    puts("UDP bpf protocol");
    //f12r_init();
    #if USE_FC
        fc_add_hook(&send_hook, FC_HOOK_UDP_SEND, true);
        fc_add_hook(&recv_hook, FC_HOOK_UDP_RECV, true);
        check_hook();
    #endif
    
    /* start nanocoap server thread */
    thread_create(_nanocoap_server_stack, sizeof(_nanocoap_server_stack),
                  THREAD_PRIORITY_MAIN - 1,
                  THREAD_CREATE_STACKTEST,
                  _nanocoap_server_thread, NULL, "nanocoap server");

    /* for the thread running the shell */
    //msg_init_queue(_main_msg_queue, MAIN_QUEUE_SIZE);
    msg_init_queue(_main_msg_queue, MAIN_QUEUE_SIZE);
    
    /* start shell */
    puts("All up, running the shell now");
    char line_buf[SHELL_DEFAULT_BUFSIZE];
    shell_run(shell_commands, line_buf, SHELL_DEFAULT_BUFSIZE);

    
    return 0;
}

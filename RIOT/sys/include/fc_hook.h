/*
 * Copyright (C) 2024 Ahmad Mahmod <mahmod@unistra.fr>
 *
 */

/**
 * @defgroup    FCs hook for handiling UDP packets
 * @ingroup     sys
 * @brief       Provides hooking for FCs in the system for UDP
 *
 * The lib aims to enable the installation and initilization of the UDP send and recv hooks using FCs.
 *
 * @{
 *
 * @file
 * @brief       Femto Containers (FCs) hooking for UDP
 *
 * @author      Ahmad Mahmod <mahmod@unistra.fr>
 */


#ifndef UDP_FC_HOOK
#define UDP_FC_HOOK

#define USE_COMMON_RAM (0)

#include <stdint.h>

#include "femtocontainer/femtocontainer.h"
#ifdef __cplusplus
 extern "C" {
#endif

/**
 *  @brief  Execute a hook on event trigger
 */
uint32_t fc_execute_hook(void *ctx, uint32_t size, f12r_hook_trigger_t trigger);

/**
 *  @brief  Register a hook to a specific trigger
 */
int32_t fc_add_hook(f12r_hook_t *hook, f12r_hook_trigger_t trigger, bool reset);

#ifdef __cplusplus
}
#endif

#endif /* SCHED_RBPF_H */
/** @} */


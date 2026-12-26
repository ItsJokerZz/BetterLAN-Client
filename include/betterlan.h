/*
Copyright (C) 2026 ItsJokerZz

This program is free software; you can redistribute it and/or modify it
under the terms of the GNU General Public License as published by the
Free Software Foundation; either version 3, or (at your option) any
later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program; see the file LICENSE. If not, see
<http://www.gnu.org/licenses/>.
*/

#ifndef BETTERLAN_BETTERLAN_H
#define BETTERLAN_BETTERLAN_H

#include "includes.h"
#include "sdk.h"

#define BL_PROCESS_NAME "BetterLAN"

#define BL_DATA_DIR "/data/BetterLAN"

#ifndef SO_REUSEPORT
#define SO_REUSEPORT 0x0200
#endif

#define RELAY_HOST    "scooter-putdown.tun.ply.gg"
#define RELAY_PORT    34403
#define RESOLVE_TIMEO 5
#define RESOLVE_RETRY 2
#define CONNECT_TIMEO 5

#define CONTROL_PORT     9033
#define OLD_CONTROL_PORT 9031
#define MAX_FRAME        2048

struct queue_stats
{
    unsigned long count, total_us, max_us;
    unsigned long window_max_us;
};

extern uint8_t local_mac[6];
extern char ifname[IFNAMSIZ];
extern uint32_t primary_ip_be;
extern uint32_t primary_broadcast_be;
extern uint32_t primary_mask_be;
extern uint32_t seg_self_be;
extern uint16_t ip_ident;

extern int sock_fd;
extern volatile int link_up;
extern volatile int quit;
extern volatile time_t relay_heard;
extern pthread_mutex_t tx_lock;

extern unsigned long stat_cap, stat_inj, stat_rx_all;
extern unsigned long stat_tx_drop, stat_inj_drop, stat_reconnects;
extern struct queue_stats game_queue, relay_queue;

#endif

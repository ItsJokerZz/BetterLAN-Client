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

#ifndef BETTERLAN_DISCOVERY_H
#define BETTERLAN_DISCOVERY_H

#include "betterlan.h"

#define AUTO_PORTS   64
#define AUTO_GROUPS  16
#define AUTO_PEERS   32
#define AUTO_TTL     15
#define AUTO_SETTLE  15
#define AUTO_WATCHES 128
#define AUTO_TITLE   10

struct auto_endpoints
{
    uint16_t ports[AUTO_PORTS];
    uint32_t groups[AUTO_GROUPS];
    unsigned np, ng;
};

struct auto_peer
{
    uint8_t mac[6];
    time_t seen;
    time_t active;
    uint32_t lan_ip;
    struct auto_endpoints ep;
    int proxy_freed;
};

struct auto_watch
{
    int fd;
    uint16_t port;
    uint32_t addr;
    time_t bound_at;
};

extern struct auto_peer auto_peers[AUTO_PEERS];
extern struct auto_endpoints auto_local, auto_wanted;
extern pthread_mutex_t auto_lock;

extern struct auto_watch auto_watches[AUTO_WATCHES];
extern unsigned auto_nwatch;

extern char auto_owner[AUTO_PORTS][AUTO_TITLE];

int auto_has_port(const struct auto_endpoints *e, uint16_t p);
uint16_t auto_translate_port(const uint8_t *mac, uint16_t port);
void auto_peer_active(const uint8_t *mac);
int auto_proxy_port_ok(const uint8_t *mac, uint16_t port);
uint32_t auto_peer_lan(const uint8_t *mac);
void auto_receive(const uint8_t *f, int len);
int auto_allowed(uint16_t port);
int auto_game_closed(void);
void auto_scan(void);
void auto_update(void);
void auto_close(void);

#endif

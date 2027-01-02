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

#ifndef BETTERLAN_PROXY_H
#define BETTERLAN_PROXY_H

#include "betterlan.h"
#include "discovery.h"

#define MAX_PROXIES 128

struct udp_proxy
{
    int fd;
    uint32_t ip;
    uint16_t port;
    uint8_t mac[6];
};

struct client_binding
{
    int proxy;
    uint16_t port;
    uint32_t ip;
};

extern struct udp_proxy proxies[MAX_PROXIES];
extern int n_proxies;
extern pthread_mutex_t proxy_lock;

extern struct client_binding clients[256];
extern unsigned client_next;

void bl_echo_note(const uint8_t *p, int n, uint16_t port);
int bl_echo_seen(const uint8_t *p, int n, uint16_t port);
void lan_heard(uint32_t ip, int group);
int proxy_stands_in(uint32_t ip);
void proxy_cleanup(void);
void proxy_release_ports(const struct auto_endpoints *gone);
void proxy_release_peer(const uint8_t *mac, const struct auto_endpoints *ep, uint32_t lan_ip);
void tunnel_to_local(const uint8_t *fr, int flen);
void proxy_prebind_peers(void);

#endif

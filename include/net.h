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

#ifndef BETTERLAN_NET_H
#define BETTERLAN_NET_H

#include "betterlan.h"

const char *macstr(const uint8_t *m, char *o);
void tune_udp(int fd);
ssize_t timed_recv(int fd, void *buf, size_t size, struct sockaddr_in *from, int flags, struct queue_stats *stats);
int resolve_host(const char *host, struct in_addr *out);
int discover_iface(void);
int iface_has_address(uint32_t ip);
int follow_iface(int fd);
uint32_t seg_host_from_mac(const uint8_t *m);
int connect_any(void);
int tunnel_send(const uint8_t *frame, int flen);
uint16_t csum16(const uint8_t *p, int n);

#endif

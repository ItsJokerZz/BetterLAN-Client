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

#ifndef BETTERLAN_ARP_H
#define BETTERLAN_ARP_H

#include "betterlan.h"

int handle_arp(const uint8_t *f, int flen);
void *garp_thread(void *arg);
int add_ifalias(const char *ifn, const char *addr);
void place_ifalias(void);
int peer_alias(uint32_t ip, int add);

#endif

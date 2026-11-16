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

#ifndef BETTERLAN_CAPTURE_H
#define BETTERLAN_CAPTURE_H

#include "betterlan.h"

extern int rx_seen[64];
extern int n_rxseen;

extern volatile unsigned long stall_cap_us, stall_inj_us;

int mark_seen(int *set, int *n, int port);
void *discovery_thread(void *arg);
uint64_t mono_us(void);
void *capture_thread(void *arg);

#endif

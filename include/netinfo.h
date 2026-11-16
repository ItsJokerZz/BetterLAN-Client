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

#ifndef BETTERLAN_NETINFO_H
#define BETTERLAN_NETINFO_H

#include "betterlan.h"

#define BL_NET_LEN 19

extern volatile uint16_t bl_gw_rtt10;
extern volatile uint8_t bl_gw_loss, bl_gw_via;
extern volatile uint16_t bl_link_mbps;

int bl_nat(uint8_t *type, uint8_t *status);
int bl_netinfo(uint8_t *out);

#endif

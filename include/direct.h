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

#ifndef BETTERLAN_DIRECT_H
#define BETTERLAN_DIRECT_H

#include "betterlan.h"

#define BL_CTL_DIRECT 9

int direct_on_lan(const uint8_t *mac);
int direct_send(const uint8_t *frame, int flen);
void direct_control(const uint8_t *p, size_t n);
void direct_announce(void);
void *direct_thread(void *arg);

#endif

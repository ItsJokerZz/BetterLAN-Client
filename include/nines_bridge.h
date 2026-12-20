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

#ifndef BETTERLAN_NINES_BRIDGE_H
#define BETTERLAN_NINES_BRIDGE_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

struct nb_image
{
    intptr_t base;
    size_t size;
    int error;
};

void nb_set_logger(void (*sink)(const char *line));

uintptr_t nb_raise_authid(void);
void nb_restore_authid(uintptr_t previous);

int nb_map_image(pid_t pid, const void *elf, size_t size, struct nb_image *out);

#ifdef __cplusplus
}
#endif

#endif

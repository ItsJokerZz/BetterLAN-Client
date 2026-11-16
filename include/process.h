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

#ifndef BETTERLAN_PROCESS_H
#define BETTERLAN_PROCESS_H

#include "betterlan.h"

extern int bl_own_process;

int bl_other_copy_running(void);
void kill_previous(void);
void bl_name_process(void);
void bl_end_older_instances(void);

#endif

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

#ifndef BETTERLAN_LOG_H
#define BETTERLAN_LOG_H

#include "betterlan.h"

#define LOG_DIR BL_DATA_DIR "/logs"

#ifndef LOG_PATH
#define LOG_PATH LOG_DIR "/current.txt"
#endif

#ifndef LOG_PREV_PATH
#define LOG_PREV_PATH LOG_DIR "/previous.txt"
#endif

#define BL_HEARTBEAT_FORMAT "[hb] up=%lus tx=%lu (%lu/s) rx=%lu (%lu/s) reconnects=%lu"

extern int log_fd;
extern int log_clients[4];
extern int n_logc;

extern struct timespec log_started;
extern pthread_mutex_t log_lock;

#if defined(__ORBIS__)
void log_to_kernel(const char *text, size_t size);
#endif

void log_flush(void);
void log_close(void);
void log_init(void);
void bl_data_dir_init(void);
void dbg(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void *log_server_thread(void *arg);

#endif

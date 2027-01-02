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

#include "betterlan.h"
#include "process.h"
#include "log.h"

int bl_own_process;

static int bl_connect_control(int port)
{
    int s = socket(AF_INET, SOCK_STREAM, 0);

    if (s < 0)
        return -1;

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_len = sizeof sa;
    sa.sin_port = htons(port);

    inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);

    struct timeval tv = {2, 0};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

    if (connect(s, (struct sockaddr *)&sa, sizeof sa) == 0)
        return s;

    close(s);

    return -1;
}

static void bl_ask_to_stop(int port)
{
    int s = bl_connect_control(port);

    if (s < 0)
        return;

    char reply[16] = {0};
    int stopping = send(s, "kill", 4, MSG_NOSIGNAL) == 4 && recv(s, reply, sizeof reply - 1, 0) > 0 &&
                   !strncmp(reply, "stopping", 8);

    close(s);

    if (!stopping)
        return;

    dbg("[boot] asked a previous instance on port %d to exit", port);
    sleep(3);
}

static int bl_copy_holds(int port)
{
    for (int attempt = 0; attempt < 5; attempt++)
    {
        int s = socket(AF_INET, SOCK_STREAM, 0), one = 1;

        if (s < 0)
            return 0;

        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);

        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_len = sizeof sa;
        sa.sin_port = htons(port);

        int free_port = bind(s, (struct sockaddr *)&sa, sizeof sa) == 0;
        close(s);

        if (free_port)
            return 0;

        s = bl_connect_control(port);

        if (s < 0)
            return 0;

        char reply[16] = {0};
        int ours = send(s, "ping", 4, MSG_NOSIGNAL) == 4 && recv(s, reply, sizeof reply - 1, 0) > 0 &&
                   !strncmp(reply, "pong", 4);

        close(s);

        if (!ours)
            return 0;

        dbg("[boot] another BetterLAN still holds the control port; asking it again to stop");
        bl_ask_to_stop(port);
    }

    return 1;
}

int bl_other_copy_running(void)
{
    return bl_copy_holds(CONTROL_PORT) || bl_copy_holds(OLD_CONTROL_PORT);
}

void kill_previous(void)
{
    bl_ask_to_stop(CONTROL_PORT);
    bl_ask_to_stop(OLD_CONTROL_PORT);
}

static uint8_t *bl_proc_table(size_t *len)
{
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0};

    for (int attempt = 0; attempt < 2; attempt++)
    {
        size_t want = 0;

        if (sysctl(mib, 4, NULL, &want, NULL, 0) != 0 || !want)
            return NULL;

        want += want / 4;

        uint8_t *buf = malloc(want);

        if (!buf)
            return NULL;

        if (sysctl(mib, 4, buf, &want, NULL, 0) == 0)
        {
            *len = want;
            return buf;
        }

        int why = errno;
        free(buf);

        if (why != ENOMEM)
            return NULL;
    }

    return NULL;
}

static struct kinfo_proc *bl_proc_next(uint8_t *tab, size_t len, size_t *off)
{
    static const size_t need = offsetof(struct kinfo_proc, ki_comm) + sizeof((struct kinfo_proc *)0)->ki_comm;

    if (*off + sizeof(int) > len)
        return NULL;

    struct kinfo_proc *ki = (struct kinfo_proc *)(tab + *off);

    if (ki->ki_structsize <= 0 || (size_t)ki->ki_structsize < need || *off + (size_t)ki->ki_structsize > len)
        return NULL;

    *off += (size_t)ki->ki_structsize;
    return ki;
}

static void bl_proc_comm(const struct kinfo_proc *ki, char *out, size_t n)
{
    size_t k = sizeof ki->ki_comm < n - 1 ? sizeof ki->ki_comm : n - 1;

    memcpy(out, ki->ki_comm, k);
    out[k] = 0;
}

static int bl_proc_count(uint8_t *tab, size_t len, const char *name, pid_t except)
{
    size_t off = 0;
    int n = 0;
    struct kinfo_proc *ki;

    while ((ki = bl_proc_next(tab, len, &off)) != NULL)
    {
        char comm[sizeof ki->ki_comm + 1];
        bl_proc_comm(ki, comm, sizeof comm);

        if (ki->ki_pid != except && !strcmp(comm, name))
            n++;
    }

    return n;
}

void bl_name_process(void)
{
    char was[sizeof((struct kinfo_proc *)0)->ki_comm + 1] = "?";
    size_t len = 0, off = 0;
    pid_t me = getpid();
    uint8_t *tab = bl_proc_table(&len);

    if (!tab)
    {
        dbg("[boot] could not read the process table; leaving the process name alone");
        return;
    }

    struct kinfo_proc *ki;

    while ((ki = bl_proc_next(tab, len, &off)) != NULL)
        if (ki->ki_pid == me)
        {
            bl_proc_comm(ki, was, sizeof was);
            break;
        }
    int twins = bl_proc_count(tab, len, was, me);

    if (!strcmp(was, BL_PROCESS_NAME))
    {
#if BL_PLATFORM == 4
        static const char host[] = "ScePartyDaemon";

        if (!bl_proc_count(tab, len, host, me))
        {
            sceKernelSetProcessName(host);
            dbg("[boot] pid %d was renamed %s by an earlier build; its name %s is back", (int)me, BL_PROCESS_NAME,
                host);

            free(tab);

            return;
        }
#endif

        dbg("[boot] pid %d already carries the name %s", (int)me, BL_PROCESS_NAME);
        bl_own_process = 1;
    }
    else if (!strncmp(was, "Sce", 3) && !twins)
    {
        dbg("[boot] running inside system process '%s' (pid %d); its name is left alone", was, (int)me);
    }
    else
    {
        sceKernelSetProcessName(BL_PROCESS_NAME);
        bl_own_process = 1;
        dbg("[boot] process '%s' (pid %d, %d other%s of that name) renamed to %s", was, (int)me, twins,
            twins == 1 ? "" : "s", BL_PROCESS_NAME);
    }

    free(tab);
}

// kills older BetterLAN copies still running after an update
void bl_end_older_instances(void)
{
    if (!bl_own_process)
        return;

    size_t len = 0, off = 0;
    uint8_t *tab = bl_proc_table(&len);

    if (!tab)
    {
        dbg("[boot] could not read the process table, errno=%d", errno);
        return;
    }

    pid_t me = getpid();
    struct timeval mine = {0, 0};
    int found = 0;
    struct kinfo_proc *ki;

    while ((ki = bl_proc_next(tab, len, &off)) != NULL)
        if (ki->ki_pid == me)
        {
            mine = ki->ki_start;

            found = 1;
            break;
        }
    if (!found)
    {
        free(tab);

        dbg("[boot] not in the process table; not ending anything");

        return;
    }

    off = 0;

    while ((ki = bl_proc_next(tab, len, &off)) != NULL)
    {
        char comm[sizeof ki->ki_comm + 1];
        bl_proc_comm(ki, comm, sizeof comm);

        if (ki->ki_pid <= 1 || ki->ki_pid == me || strcmp(comm, BL_PROCESS_NAME))
            continue;

        if (!timercmp(&ki->ki_start, &mine, <))
            continue;

        if (kill(ki->ki_pid, SIGKILL) == 0)
        {
            // a copy the kernel has stopped only dies once it's continued, and it holds on to its ports until then
            kill(ki->ki_pid, SIGCONT);
            dbg("[boot] ended an older %s, pid %d", BL_PROCESS_NAME, (int)ki->ki_pid);
        }
        else
            dbg("[boot] could not end older %s pid %d, errno=%d", BL_PROCESS_NAME, (int)ki->ki_pid, errno);
    }

    free(tab);
}

long bl_process_flags(pid_t pid)
{
    size_t len = 0, off = 0;
    uint8_t *tab = bl_proc_table(&len);
    struct kinfo_proc *ki;
    long flags = -1;

    while (tab && (ki = bl_proc_next(tab, len, &off)) != NULL)
        if (ki->ki_pid == pid)
        {
            flags = ki->ki_flag;
            break;
        }

    free(tab);

    return flags;
}

int bl_running_game(char *title, size_t n)
{
    return bl_running_game_pid(title, n) > 0;
}

pid_t bl_running_game_pid(char *title, size_t n)
{
    size_t len = 0, off = 0;
    uint8_t *tab = bl_proc_table(&len);
    struct kinfo_proc *ki;
    pid_t found = 0;

    if (n)
        title[0] = 0;

    if (!tab || n < 2)
    {
        free(tab);
        return 0;
    }

    while (!found && (ki = bl_proc_next(tab, len, &off)) != NULL)
    {
        uint8_t info[1024] = {0};

        if (ki->ki_pid <= 0 || ki->ki_pid == getpid() || sceKernelGetAppInfo(ki->ki_pid, info) != 0)
            continue;

        if (memcmp(info + 16, "CUSA", 4) && memcmp(info + 16, "PPSA", 4))
            continue;

        size_t k = 0;

        while (k + 1 < n && k < 9 && info[16 + k] >= 0x21 && info[16 + k] <= 0x7e)
        {
            title[k] = (char)info[16 + k];
            k++;
        }

        title[k] = 0;
        found = k == 9 ? ki->ki_pid : 0;
    }

    free(tab);

    if (!found && n)
        title[0] = 0;

    return found;
}

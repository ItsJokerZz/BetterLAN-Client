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
#include "logsend.h"
#include "log.h"

#define BL_LOGSEND_MAX   (32 * 1024)
#define BL_LOGSEND_CHUNK 1024

#define BL_KLOG_MAX (96 * 1024)

static volatile int bl_sending;

static unsigned bl_send_chunks(const uint8_t *data, size_t len)
{
    unsigned total = (unsigned)((len + BL_LOGSEND_CHUNK - 1) / BL_LOGSEND_CHUNK);

    if (!total)
        total = 1;

    static uint8_t pkt[6 + BL_LOGSEND_CHUNK];
    pkt[0] = 0;
    pkt[1] = 7;

    unsigned sent = 0;

    for (unsigned seq = 0; seq < total; seq++)
    {
        size_t off = (size_t)seq * BL_LOGSEND_CHUNK;
        size_t n = len - off < BL_LOGSEND_CHUNK ? len - off : BL_LOGSEND_CHUNK;

        memcpy(pkt + 6, data + off, n);
        pkt[2] = (uint8_t)(seq >> 8);
        pkt[3] = (uint8_t)seq;
        pkt[4] = (uint8_t)(total >> 8);
        pkt[5] = (uint8_t)total;

        pthread_mutex_lock(&tx_lock);

        if (sock_fd >= 0)
            (void)!send(sock_fd, pkt, 6 + n, MSG_DONTWAIT | MSG_NOSIGNAL);

        pthread_mutex_unlock(&tx_lock);
        sent++;
        usleep(4000);
    }

    return sent;
}

static void bl_send_log_tail(int previous)
{
    log_flush();

    int fd = open(previous ? LOG_PATH ".prev" : LOG_PATH, O_RDONLY);

    if (fd < 0)
    {
        if (previous)
        {
            static const char none[] = "=== previous run ===\nno earlier run's log on this console\n";
            bl_send_chunks((const uint8_t *)none, sizeof none - 1);
        }

        return;
    }

    off_t end = lseek(fd, 0, SEEK_END);
    off_t from = end > (off_t)BL_LOGSEND_MAX ? end - (off_t)BL_LOGSEND_MAX : 0;
    static const char head[] = "=== previous run ===\n";
    size_t skip = previous ? sizeof head - 1 : 0;
    uint8_t *mem = end >= 0 ? malloc(skip + BL_LOGSEND_MAX) : NULL;

    if (mem && previous)
        memcpy(mem, head, skip);

    ssize_t got = mem && lseek(fd, from, SEEK_SET) >= 0 ? read(fd, mem + skip, (size_t)(end - from)) : -1;
    close(fd);

    if (got >= 0)
    {
        unsigned sent = bl_send_chunks(mem, skip + (size_t)got);
        dbg("[log] relay asked for the %slog: sent %u chunk(s)", previous ? "previous run's " : "", sent);
    }

    free(mem);
}

static uint8_t *bl_read_klog(size_t *len, const char **how)
{
    size_t want = 0;

    if (sysctlbyname("kern.msgbuf", NULL, &want, NULL, 0) == 0 && want)
    {
        if (want > (4u << 20))
            want = 4u << 20;

        uint8_t *buf = malloc(want);

        if (buf && sysctlbyname("kern.msgbuf", buf, &want, NULL, 0) == 0)
        {
            *len = want;

            *how = "kern.msgbuf";

            return buf;
        }

        free(buf);
    }

    int sysctl_err = errno;
    int fd = open("/dev/klog", O_RDONLY | O_NONBLOCK);

    if (fd < 0)
    {
        int e = errno;

        dbg("[klog] no kernel log: kern.msgbuf errno=%d, /dev/klog errno=%d%s", sysctl_err, e,
            e == EBUSY ? " (another tool is reading it)" : "");

        return NULL;
    }

    size_t cap = BL_KLOG_MAX * 2, n = 0;
    uint8_t *buf = malloc(cap);

    while (buf)
    {
        ssize_t got = read(fd, buf + n, cap - n);

        if (got <= 0)
            break;

        n += (size_t)got;

        if (n == cap)
        {
            memmove(buf, buf + cap / 2, cap / 2);
            n = cap / 2;
        }
    }

    close(fd);
    *len = n;

    *how = "/dev/klog";

    return buf;
}

static void bl_send_klog(void)
{
    size_t len = 0;
    const char *how = "?";
    uint8_t *raw = bl_read_klog(&len, &how);

    if (!raw)
    {
        static const char none[] = "this console's kernel log could not be read; its own log says why\n";
        bl_send_chunks((const uint8_t *)none, sizeof none - 1);

        return;
    }

    size_t w = 0;
    int line_start = 1;

    for (size_t r = 0; r < len; r++)
    {
        uint8_t c = raw[r];

        if (!c)
            continue;

        if (line_start && c == '<')
        {
            size_t k = r + 1;

            while (k < len && raw[k] >= '0' && raw[k] <= '9')
                k++;

            if (k < len && k > r + 1 && raw[k] == '>')
            {
                r = k;
                continue;
            }
        }

        raw[w++] = c;
        line_start = c == '\n';
    }

    size_t from = w > BL_KLOG_MAX ? w - BL_KLOG_MAX : 0;

    while (from && from < w && raw[from - 1] != '\n')
        from++;

    unsigned sent = bl_send_chunks(raw + from, w - from);
    dbg("[klog] relay asked for the kernel log: sent %zu bytes from %s in %u chunk(s)", w - from, how, sent);
    free(raw);
}

static void *bl_send_thread(void *arg)
{
    intptr_t what = (intptr_t)arg;

    if (what == BL_SEND_KERNEL)
        bl_send_klog();
    else
        bl_send_log_tail(what == BL_SEND_PREVIOUS);

    bl_sending = 0;
    return NULL;
}

void bl_send_async(int what)
{
    if (bl_sending)
        return;

    bl_sending = 1;

    pthread_t t;

    if (pthread_create(&t, NULL, bl_send_thread, (void *)(intptr_t)what) == 0)
        pthread_detach(t);
    else
        bl_sending = 0;
}

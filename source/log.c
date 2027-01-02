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
#include "log.h"

#ifndef LOG_MAX
#define LOG_MAX (2 * 1024 * 1024)
#endif

#define LOGPORT 9032

int log_fd = -1;
int log_clients[4];
int n_logc;

static char logbuf[12288];
static size_t logbuf_len;
struct timespec log_started;
pthread_mutex_t log_lock = PTHREAD_MUTEX_INITIALIZER;

static char log_queue[65536];
static size_t log_queued;
static unsigned long log_lost;
static pthread_mutex_t log_qlock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t log_wake = PTHREAD_COND_INITIALIZER;
static int log_closing;

#if defined(__ORBIS__)
#define KLOG_LINE 560

// the kernel log prints its text as it stands, without formatting, and stops only at a zero byte
void log_to_kernel(const char *text, size_t size)
{
    static const char name[] = "[BetterLAN] ";
    const size_t room = KLOG_LINE - sizeof name - 1;
    char line[KLOG_LINE];

    while (size)
    {
        const char *end = (const char *)memchr(text, '\n', size);
        size_t len = end ? (size_t)(end - text) : size;
        size_t take = len > room ? room : len;

        if (take)
        {
            snprintf(line, sizeof line, "%s%.*s\n", name, (int)take, text);
            sceKernelDebugOutText(0, line);
        }

        if (take == len && end)
            take++;

        text += take;
        size -= take;
    }
}
#endif

static void log_emit_locked(const char *text, size_t size)
{
    if (log_fd >= 0)
    {
        off_t pos = lseek(log_fd, 0, SEEK_END);

        if (pos >= 0 && pos + (off_t)size > LOG_MAX && ftruncate(log_fd, 0) == 0)
            (void)lseek(log_fd, 0, SEEK_SET);

        ssize_t written = write(log_fd, text, size);
        (void)written;
    }

    if (size > sizeof logbuf)
    {
        text += size - sizeof logbuf;
        size = sizeof logbuf;
    }
    while (logbuf_len + size > sizeof logbuf)
    {
        char *end = (char *)memchr(logbuf, '\n', logbuf_len);
        size_t drop = end ? (size_t)(end - logbuf) + 1 : logbuf_len;

        memmove(logbuf, logbuf + drop, logbuf_len - drop);
        logbuf_len -= drop;
    }

    memcpy(logbuf + logbuf_len, text, size);
    logbuf_len += size;

    for (int i = 0; i < n_logc; i++)
    {
        ssize_t sent = send(log_clients[i], text, size, MSG_DONTWAIT | MSG_NOSIGNAL);

        if (sent != (ssize_t)size)
        {
            close(log_clients[i]);
            log_clients[i--] = log_clients[--n_logc];
        }
    }

    BL_LOG_SINK(text, size);
}

void log_flush(void)
{
    static char out[sizeof log_queue + 96];
    pthread_mutex_lock(&log_lock);
    pthread_mutex_lock(&log_qlock);

    size_t n = log_queued;
    memcpy(out, log_queue, n);
    log_queued = 0;

    unsigned long lost = log_lost;
    log_lost = 0;
    pthread_mutex_unlock(&log_qlock);

    if (lost)
    {
        int k = snprintf(out + n, 96, "[log] %lu line(s) dropped: logging faster than storage\n", lost);

        if (k > 0)
            n += (size_t)k;
    }

    if (n)
        log_emit_locked(out, n);

    pthread_mutex_unlock(&log_lock);
}

static void *log_writer_thread(void *arg)
{
    (void)arg;

    for (;;)
    {
        pthread_mutex_lock(&log_qlock);

        while (!log_queued && !log_lost && !log_closing)
            pthread_cond_wait(&log_wake, &log_qlock);

        int closing = log_closing && !log_queued && !log_lost;
        pthread_mutex_unlock(&log_qlock);

        if (closing)
            break;

        log_flush();
    }

    return NULL;
}

void log_close(void)
{
    log_flush();
    pthread_mutex_lock(&log_qlock);
    log_closing = 1;
    pthread_cond_signal(&log_wake);
    pthread_mutex_unlock(&log_qlock);
}

// moves files older builds left loose in /data into /data/BetterLAN
void bl_data_dir_init(void)
{
    static const char *const loose[][2] = {
        {"/data/BetterLAN.log", LOG_PATH},
        {"/data/BetterLAN.log.prev", LOG_PREV_PATH},
        {"/data/BetterLAN-update.state", BL_DATA_DIR "/update.state"},
        {"/data/BetterLAN-update.state.tmp", NULL},
    };

    if ((mkdir(BL_DATA_DIR, 0777) != 0 && errno != EEXIST) || (mkdir(LOG_DIR, 0777) != 0 && errno != EEXIST))
        return;

    for (size_t i = 0; i < sizeof loose / sizeof loose[0]; i++)
    {
        struct stat st;

        if (stat(loose[i][0], &st) != 0)
            continue;

        if (!loose[i][1] || stat(loose[i][1], &st) == 0 || rename(loose[i][0], loose[i][1]) != 0)
            unlink(loose[i][0]);
    }
}

void log_init(void)
{
    clock_gettime(CLOCK_MONOTONIC, &log_started);
    bl_data_dir_init();

    if (rename(LOG_PATH, LOG_PREV_PATH) != 0)
        unlink(LOG_PATH);

    log_fd = open(LOG_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0666);

    pthread_t t;

    if (pthread_create(&t, NULL, log_writer_thread, NULL) == 0)
        pthread_detach(t);
}

void dbg(const char *fmt, ...)
{
    char message[512], line[576];
    va_list ap;

    va_start(ap, fmt);

    int n = vsnprintf(message, sizeof message, fmt, ap);
    va_end(ap);

    if (n < 0)
        return;

    if (n >= (int)sizeof message)
        n = (int)sizeof message - 1;

    for (int i = 0; i < n; i++)
        if (message[i] == '\n' || message[i] == '\r')
            message[i] = ' ';

    struct timespec now = log_started;
    clock_gettime(CLOCK_MONOTONIC, &now);

    long ms = (long)(now.tv_sec - log_started.tv_sec) * 1000L + (now.tv_nsec - log_started.tv_nsec) / 1000000L;

    if (ms < 0)
        ms = 0;

    int size = snprintf(line, sizeof line, "[%6ld.%03ld] [PS%d] %s\n", ms / 1000L, ms % 1000L, BL_PLATFORM, message);

    if (size <= 0 || size >= (int)sizeof line)
        return;

    pthread_mutex_lock(&log_qlock);

    if (log_queued + (size_t)size <= sizeof log_queue)
    {
        memcpy(log_queue + log_queued, line, (size_t)size);
        log_queued += (size_t)size;
    }
    else
    {
        log_lost++;
    }

    pthread_cond_signal(&log_wake);
    pthread_mutex_unlock(&log_qlock);
}

void *log_server_thread(void *arg)
{
    (void)arg;

    int ls = socket(AF_INET, SOCK_STREAM, 0);

    if (ls < 0)
        return NULL;

    int one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;

#ifndef __linux__
    sa.sin_len = sizeof sa;
#endif

    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    sa.sin_port = htons(LOGPORT);

    if (bind(ls, (struct sockaddr *)&sa, sizeof sa) < 0 || listen(ls, 4) < 0)
    {
        dbg("[log] cannot listen on TCP %d errno=%d", LOGPORT, errno);

        close(ls);

        return NULL;
    }

    dbg("[log] file=%s live=TCP:%d limit=%d KiB", LOG_PATH, LOGPORT, LOG_MAX / 1024);

    while (!quit)
    {
        fd_set ready;
        FD_ZERO(&ready);

        FD_SET(ls, &ready);

        struct timeval wait = {0, 250000};
        int available = select(ls + 1, &ready, NULL, NULL, &wait);

        if (available < 0 && errno != EINTR)
            break;

        if (available <= 0)
            continue;

        int cs = accept(ls, NULL, NULL);

        if (cs < 0)
        {
            if (errno == EINTR)
                continue;

            break;
        }

        pthread_mutex_lock(&log_lock);

        ssize_t sent = send(cs, logbuf, logbuf_len, MSG_DONTWAIT | MSG_NOSIGNAL);

        if (sent == (ssize_t)logbuf_len && n_logc < 4)
            log_clients[n_logc++] = cs;
        else
            close(cs);

        pthread_mutex_unlock(&log_lock);
    }

    close(ls);

    return NULL;
}

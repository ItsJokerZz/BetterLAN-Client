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
#include "updater.h"
#include "notify.h"
#include "log.h"
#include "net.h"

#include "update_key.h"
#include "monocypher-ed25519.h"

#define UPDATE_MAX        (8u * 1024u * 1024u)
#define UPDATE_STATE      BL_DATA_DIR "/update.state"
#define UPDATE_RETRY_SECS 600
#define UPDATE_START_SECS 30

#define UPD_UDP_CODE      13
#define UPD_UDP_CHUNK     1024
#define UPD_UDP_WINDOW    32
#define UPD_UDP_RESEND_MS 400
#define UPD_UDP_STALL_MS  10000

enum
{
    UPDATE_NONE = 0,
    UPDATE_WAITING = 1,
    UPDATE_FAILING = 2
};

volatile int bl_update_state;

#if defined(__PROSPERO__)
static const char update_platform_tag[] = "BETTERLAN-UPDATER-PS5-v1";
#else
static const char update_platform_tag[] = "BETTERLAN-UPDATER-PS4-v1";
#endif

static uint8_t update_state[49];
static char update_build[32];
static uint8_t *update_image;
static size_t update_size;
static time_t update_retry_at;
static int update_connect_err;
static int update_save_err;
static uint8_t update_prev[sizeof update_state];
static uint8_t update_told[16];
static int update_last_note = -1;

static int update_loader = -1;
static int update_loader_port;

#if defined(__PROSPERO__)
#define UPDATE_LOADERS "9021"
static const int update_loader_ports[] = {9021};
#else
#define UPDATE_LOADERS "9021 or 9090"
static const int update_loader_ports[] = {9021, 9090};
#endif

static int update_udp = -1;
static uint8_t update_udp_cookie[8];
static uint32_t update_udp_total;

// turns __DATE__ __TIME__ into a number that sorts by build time
static long long update_build_time(const uint8_t *s)
{
    static const char months[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
    static const uint8_t at[] = {7, 8, 9, 10, 4, 5, 12, 13, 15, 16, 18, 19};
    int mon = 0;

    while (mon < 12 && memcmp(s, months + 3 * mon, 3))
        mon++;

    if (mon == 12)
        return 0;

    long long t = 0;

    for (size_t i = 0; i < sizeof at; i++)
    {
        if (i == 4)
            t = t * 100 + mon;

        int c = s[at[i]] == ' ' ? '0' : s[at[i]];

        if (c < '0' || c > '9')
            return 0;

        t = t * 10 + (c - '0');
    }

    return t;
}

static int update_write(const char *path, int flags, const uint8_t *state)
{
    int fd = open(path, O_WRONLY | flags, 0600);

    if (fd < 0)
    {
        if (!update_save_err)
            update_save_err = errno;

        return -1;
    }

    int ok = write(fd, state, sizeof update_state) == sizeof update_state && fsync(fd) == 0;

    if (!ok && !update_save_err)
        update_save_err = errno;

    close(fd);

    return ok ? 0 : -1;
}

static int update_save(uint8_t result)
{
    uint8_t state[sizeof update_state];
    memcpy(state, update_state, sizeof state);
    state[16] = result;
    update_save_err = 0;

    if (update_write(UPDATE_STATE ".tmp", O_CREAT | O_TRUNC, state) || rename(UPDATE_STATE ".tmp", UPDATE_STATE) < 0)
    {
        unlink(UPDATE_STATE ".tmp");

        // a full drive has no room for a new file, but the one already there can be written over
        if (update_write(UPDATE_STATE, 0, state))
            return -1;
    }

    memcpy(update_state, state, sizeof state);

    return 0;
}

void update_init(void)
{
    snprintf(update_build, sizeof update_build, "%s %s", __DATE__, __TIME__);

    int fd = open(UPDATE_STATE, O_RDONLY);
    memset(update_state, 0, sizeof update_state);

    if (fd >= 0)
    {
        ssize_t got = read(fd, update_state, sizeof update_state);

        if (got != (ssize_t)sizeof update_state)
            memset(update_state, 0, sizeof update_state);

        close(fd);
    }

    if (update_state[16] > 5)
        memset(update_state, 0, sizeof update_state);

    if (update_state[16] == 1)
    {
        memcpy(update_state + 17, update_build, sizeof update_build);
        (void)update_save(5);
    }
    else if (update_build_time((const uint8_t *)update_build) < update_build_time(update_state + 17))
    {
        dbg("[update] older than the installed release; asking for the current build");
        memset(update_state, 0, sizeof update_state);
    }

    dbg("[update] %s | signed updates from %s:%d", update_platform_tag, RELAY_HOST, RELAY_PORT);
}

static int update_connect(const char *host, int port)
{
    update_connect_err = 0;

    int s = socket(AF_INET, SOCK_STREAM, 0);

    if (s < 0)
    {
        update_connect_err = errno;
        return -1;
    }

    if (s >= FD_SETSIZE || fcntl(s, F_SETFL, O_NONBLOCK) < 0)
    {
        update_connect_err = EMFILE;

        close(s);

        return -1;
    }

    struct sockaddr_in a = {0};
    a.sin_len = sizeof a;
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);

    if (resolve_host(host, &a.sin_addr) != 0)
    {
        update_connect_err = EHOSTUNREACH;

        close(s);

        return -1;
    }

    int rc = connect(s, (void *)&a, sizeof a);

    if (rc < 0 && errno != EINPROGRESS)
    {
        update_connect_err = errno;

        close(s);

        return -1;
    }

    if (rc < 0)
    {
        update_connect_err = ETIMEDOUT;

        for (int i = 0; i < 12 && !quit; i++)
        {
            fd_set fds;
            FD_ZERO(&fds);

            FD_SET(s, &fds);

            struct timeval tv = {0, 250000};
            rc = select(s + 1, NULL, &fds, NULL, &tv);

            if (rc > 0)
            {
                int error = 0;
                socklen_t size = sizeof error;

                if (getsockopt(s, SOL_SOCKET, SO_ERROR, &error, &size) == 0 && !error)
                    return s;

                update_connect_err = error ? error : errno;
                break;
            }

            if (rc < 0 && errno != EINTR)
            {
                update_connect_err = errno;
                break;
            }
        }

        close(s);

        return -1;
    }

    return s;
}

static int update_io(int fd, void *data, size_t size, int writing, int cancellable)
{
    uint8_t *p = data;
    struct timespec start, now;

    clock_gettime(CLOCK_MONOTONIC, &start);

    while (size)
    {
        if (cancellable && quit)
            return -1;

        clock_gettime(CLOCK_MONOTONIC, &now);

        if (now.tv_sec - start.tv_sec >= 30)
            return -1;

        fd_set fds;
        FD_ZERO(&fds);

        FD_SET(fd, &fds);

        struct timeval tv = {0, 250000};
        int ready = select(fd + 1, writing ? NULL : &fds, writing ? &fds : NULL, NULL, &tv);

        if (ready < 0)
        {
            if (errno == EINTR)
                continue;

            return -1;
        }

        if (!ready)
            continue;

        ssize_t n = writing ? send(fd, p, size, MSG_DONTWAIT | MSG_NOSIGNAL) : recv(fd, p, size, MSG_DONTWAIT);

        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
            continue;

        if (n <= 0)
            return -1;

        p += n;
        size -= (size_t)n;
    }

    return 0;
}

static void update_failed(const uint8_t *job, const char *why)
{
    if (!memcmp(update_told, job, 16))
        return;

    memcpy(update_told, job, 16);
    bl_update_state = UPDATE_FAILING;
    notify("BetterLAN update failed: %s", why);
}

static void update_backoff(void)
{
    struct timespec mono;
    clock_gettime(CLOCK_MONOTONIC, &mono);
    update_retry_at = mono.tv_sec + UPDATE_RETRY_SECS;
}

static int update_open_loader(void)
{
    const int *ports = update_loader_ports;

    for (unsigned i = 0; i < sizeof update_loader_ports / sizeof update_loader_ports[0]; i++)
    {
        int fd = update_connect("127.0.0.1", ports[i]);
        int first = update_connect_err;

        if (fd < 0)
        {
            char local[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &primary_ip_be, local, sizeof local);
            fd = update_connect(local, ports[i]);
        }

        if (fd >= 0)
        {
            update_loader_port = ports[i];
            return fd;
        }

        dbg("[update] loader port %d: %s (errno %d, then %d on the LAN address)", ports[i],
            first == ECONNREFUSED ? "refused, nothing listening"
            : first == ETIMEDOUT  ? "no answer"
                                  : "failed",
            first, update_connect_err);
    }

    return -1;
}

static uint64_t update_ms(void)
{
    struct timespec t;

    clock_gettime(CLOCK_MONOTONIC, &t);

    return (uint64_t)t.tv_sec * 1000u + (uint64_t)t.tv_nsec / 1000000u;
}

static void update_udp_drop(void)
{
    if (update_udp >= 0)
        close(update_udp);

    update_udp = -1;
}

static int update_udp_open(void)
{
    if (update_udp >= 0)
        return update_udp;

    struct sockaddr_in a = {0};
    a.sin_len = sizeof a;
    a.sin_family = AF_INET;
    a.sin_port = htons(RELAY_PORT);

    if (resolve_host(RELAY_HOST, &a.sin_addr) != 0)
        return -1;

    int s = socket(AF_INET, SOCK_DGRAM, 0);

    if (s < 0)
        return -1;

    if (s >= FD_SETSIZE || fcntl(s, F_SETFL, O_NONBLOCK) < 0 || connect(s, (void *)&a, sizeof a) < 0)
    {
        close(s);
        return -1;
    }

    update_udp = s;

    return s;
}

static ssize_t update_udp_wait(uint8_t *buf, size_t size, int ms)
{
    fd_set fds;
    FD_ZERO(&fds);

    FD_SET(update_udp, &fds);

    struct timeval tv = {ms / 1000, (ms % 1000) * 1000};

    if (select(update_udp + 1, &fds, NULL, NULL, &tv) <= 0)
        return -1;

    return recv(update_udp, buf, size, MSG_DONTWAIT);
}

static int update_udp_begin(const uint8_t *request)
{
    if (update_udp_open() < 0)
        return -1;

    uint8_t msg[3 + 92] = {0, UPD_UDP_CODE, 1};
    memcpy(msg + 3, request, 92);

    uint64_t start = update_ms(), heard = 0, sent = 0;

    while (!quit)
    {
        uint64_t now = update_ms();

        if (now - start > (heard ? 35000u : 6000u))
            break;

        if (now - sent >= 500)
        {
            (void)!send(update_udp, msg, sizeof msg, MSG_DONTWAIT);
            sent = now;
        }

        uint8_t in[64];
        ssize_t n = update_udp_wait(in, sizeof in, 100);

        if (n < 24 || in[0] || in[1] != UPD_UDP_CODE || in[2] != 2 || memcmp(in + 3, request + 12, 8))
            continue;

        heard = now;

        if (in[11] == 2)
            return -1;

        if (in[11] == 1)
            continue;

        memcpy(update_udp_cookie, in + 12, 8);

        update_udp_total = (uint32_t)in[20] << 24 | (uint32_t)in[21] << 16 | (uint32_t)in[22] << 8 | in[23];

        return 0;
    }

    if (!heard)
        update_udp_drop();

    return -1;
}

// pulls part of the update over UDP, asking again for lost pieces
static int update_udp_read(uint32_t off, uint8_t *dst, uint32_t len)
{
    if (!len)
        return 0;

    if (off > update_udp_total || len > update_udp_total - off)
        return -1;

    uint32_t count = (len + UPD_UDP_CHUNK - 1) / UPD_UDP_CHUNK, left = count;
    uint64_t *asked = calloc(count, sizeof *asked);

    if (!asked)
        return -1;

    static uint8_t in[3 + 8 + 4 + UPD_UDP_CHUNK + 16];
    uint64_t progress = update_ms();
    uint32_t next = 0;
    int rc = -1;

    while (!quit && left)
    {
        uint64_t now = update_ms();

        if (now - progress > UPD_UDP_STALL_MS)
            break;

        unsigned flying = 0;

        for (uint32_t k = 0; k < count && flying < UPD_UDP_WINDOW; k++)
        {
            uint32_t i = (next + k) % count;

            if (asked[i] == UINT64_MAX)
                continue;

            if (asked[i] && now - asked[i] < UPD_UDP_RESEND_MS)
            {
                flying++;
                continue;
            }

            uint32_t at = off + i * UPD_UDP_CHUNK;
            uint8_t get[3 + 8 + 4] = {0, UPD_UDP_CODE, 3};

            memcpy(get + 3, update_udp_cookie, 8);
            get[11] = (uint8_t)(at >> 24);
            get[12] = (uint8_t)(at >> 16);
            get[13] = (uint8_t)(at >> 8);
            get[14] = (uint8_t)at;

            (void)!send(update_udp, get, sizeof get, MSG_DONTWAIT);
            asked[i] = now ? now : 1;
            flying++;
        }

        ssize_t n;
        int ms = 20;

        while ((n = update_udp_wait(in, sizeof in, ms)) >= 0)
        {
            ms = 0;

            if (n < 16 || in[0] || in[1] != UPD_UDP_CODE || in[2] != 4 || memcmp(in + 3, update_udp_cookie, 8))
                continue;

            uint32_t at = (uint32_t)in[11] << 24 | (uint32_t)in[12] << 16 | (uint32_t)in[13] << 8 | in[14];

            if (at < off || (at - off) % UPD_UDP_CHUNK)
                continue;

            uint32_t i = (at - off) / UPD_UDP_CHUNK;

            if (i >= count || asked[i] == UINT64_MAX)
                continue;

            uint32_t want = len - i * UPD_UDP_CHUNK;

            if (want > UPD_UDP_CHUNK)
                want = UPD_UDP_CHUNK;

            if ((size_t)(n - 15) < want)
                continue;

            memcpy(dst + i * UPD_UDP_CHUNK, in + 15, want);
            asked[i] = UINT64_MAX;
            left--;
            progress = update_ms();

            if (i == next)
                while (next < count && asked[next] == UINT64_MAX)
                    next++;
        }

        if (next >= count)
            next = 0;
    }

    if (!left)
        rc = 0;

    free(asked);
    return rc;
}

static void update_note(int why, const char *what)
{
    if (why == update_last_note)
        return;

    update_last_note = why;
    dbg("[update] %s", what);
}

// asks the relay for a newer build, downloads it and checks the signature
static int update_check(void)
{
    uint8_t request[92] = {0}, response[188];
    memcpy(request, "BLQ1", 4);
    request[4] = BL_PLATFORM;
    memcpy(request + 5, local_mac, 6);
    request[11] = update_state[16];
    arc4random_buf(request + 12, 32);
    memcpy(request + 44, update_state, 16);
    memcpy(request + 60, update_build, sizeof update_build);

    if (update_udp_begin(request) != 0)
    {
        update_note(1, "no answer from the relay");
        return 0;
    }

    if (update_udp_read(0, response, sizeof response))
    {
        update_note(2, "could not read the relay's answer");
        return 0;
    }

    const uint8_t *m = response + 64;

    if (crypto_ed25519_check(response, bl_update_public_key, m, 124) != 0 || memcmp(m, "BLR1", 4) ||
        memcmp(m + 4, request + 12, 32) || m[36] != BL_PLATFORM || m[38] || m[39] || m[37] > 1)
    {
        dbg("[update] rejected invalid signature or manifest");
        return 0;
    }

    if (!m[37])
    {
        update_note(3, "up to date");

        bl_update_state = UPDATE_NONE;

        return 0;
    }

    uint32_t size = (uint32_t)m[56] << 24 | (uint32_t)m[57] << 16 | (uint32_t)m[58] << 8 | m[59];
    uint8_t zero_job[16] = {0};

    if (size < 64 || size > UPDATE_MAX || !memcmp(m + 40, zero_job, 16) || !memcmp(m + 40, update_state, 16))
    {
        update_note(4, "offered the release already installed; nothing to do");

        bl_update_state = UPDATE_NONE;

        return 0;
    }

    bl_update_state = memcmp(update_told, m + 40, 16) ? UPDATE_WAITING : UPDATE_FAILING;

    struct timespec mono;
    clock_gettime(CLOCK_MONOTONIC, &mono);

    if (update_retry_at && mono.tv_sec < update_retry_at)
    {
        update_note(5, "a newer build is waiting; holding off after the last failed try");
        return 0;
    }

    // without this record the update can't be installed, so don't download it just to throw it away
    if (update_save(update_state[16]))
    {
        int full = update_save_err == ENOSPC;

        update_note(7, full ? "the drive is full; not downloading the update" : "cannot write to " BL_DATA_DIR);
        update_failed(m + 40, full ? "this console's drive is full. Free up some space and it will update by itself"
                                   : "cannot save to " BL_DATA_DIR);

        return 0;
    }

    uint8_t *image = malloc(size);

    if (!image)
        return 0;

    update_last_note = -1;
    dbg("[update] downloading signed PS%d payload (%u bytes)", BL_PLATFORM, size);

    if (update_udp_total != sizeof response + size || update_udp_read(sizeof response, image, size))
    {
        update_note(6, "download did not finish; will try again");

        free(image);

        return 0;
    }

    uint8_t digest[64];
    crypto_sha512(digest, image, size);

    if (memcmp(digest, m + 60, 64) || memcmp(image, "\177ELF\002\001", 6) || image[18] != 62 || image[19])
    {
        dbg("[update] rejected damaged or invalid payload");
        update_failed(m + 40, "the download was damaged, will retry");
        update_backoff();

        free(image);

        return 0;
    }

    if (quit)
    {
        free(image);
        return 0;
    }

    int loader = update_open_loader();

    if (loader < 0)
    {
        update_backoff();
        (void)update_save(2);
        dbg("[update] no loader available; current payload remains running, "
            "trying again in %d minutes",
            UPDATE_RETRY_SECS / 60);
        update_failed(m + 40, "no payload loader on port " UPDATE_LOADERS ", will retry");

        free(image);

        return 0;
    }

    memcpy(update_prev, update_state, sizeof update_prev);

    memcpy(update_state, m + 40, 16);
    memset(update_state + 17, 0, sizeof update_build);

    if (update_save(3))
    {
        memcpy(update_state, update_prev, sizeof update_state);
        dbg("[update] cannot save update state; keeping current payload");
        close(loader);

        free(image);

        return 0;
    }

    update_loader = loader;
    update_image = image;
    update_size = size;
    quit = 1;
    link_up = 0;
    pthread_mutex_lock(&tx_lock);

    if (sock_fd >= 0)
    {
        uint8_t bye[2] = {0, 1};

        (void)!send(sock_fd, bye, 2, MSG_DONTWAIT);
        shutdown(sock_fd, SHUT_RDWR);
    }

    pthread_mutex_unlock(&tx_lock);

    return 1;
}

void *update_thread(void *arg)
{
    (void)arg;

    while (!quit)
    {
        if (update_check())
            break;

        for (int i = 0; i < 10 && !quit; i++)
            sleep(1);
    }

    return NULL;
}

static int update_await_successor(void)
{
    int ls = socket(AF_INET, SOCK_STREAM, 0);

    if (ls < 0)
        return -1;

    int one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);

    struct sockaddr_in sa;
    bzero(&sa, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_len = sizeof sa;
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    sa.sin_port = htons(CONTROL_PORT);

    if (bind(ls, (struct sockaddr *)&sa, sizeof sa) < 0 || listen(ls, 4) < 0)
    {
        close(ls);
        return -1;
    }

    struct timespec start, now;
    clock_gettime(CLOCK_MONOTONIC, &start);

    for (;;)
    {
        clock_gettime(CLOCK_MONOTONIC, &now);

        if (now.tv_sec - start.tv_sec >= UPDATE_START_SECS)
            break;

        fd_set ready;
        FD_ZERO(&ready);

        FD_SET(ls, &ready);

        struct timeval wait = {0, 250000};

        if (select(ls + 1, &ready, NULL, NULL, &wait) <= 0)
            continue;

        int cs = accept(ls, NULL, NULL);

        if (cs < 0)
            continue;

        struct timeval timeout = {2, 0};
        setsockopt(cs, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);

        char cmd[32];
        bzero(cmd, sizeof cmd);

        ssize_t n = recv(cs, cmd, sizeof cmd - 1, 0);
        int asked = n >= 4 && (!strncmp(cmd, "kill", 4) || !strncmp(cmd, "stop", 4) || !strncmp(cmd, "quit", 4));

        if (asked)
            (void)!send(cs, "stopping\n", 9, MSG_NOSIGNAL);

        close(cs);

        if (asked)
        {
            close(ls);
            return 1;
        }
    }

    close(ls);

    return 0;
}

// starts the new build through the ELF loader and waits for it to take over
int update_handoff(void)
{
    if (!update_image)
        return 0;

    dbg("[update] sending %zu bytes to local loader port %d", update_size, update_loader_port);

    int ok = update_save(1) == 0;

    if (ok)
        ok = update_io(update_loader, update_image, update_size, 1, 0) == 0;

    shutdown(update_loader, SHUT_WR);
    close(update_loader);
    update_loader = -1;

    free(update_image);
    update_image = NULL;

    update_size = 0;

    if (!ok)
    {
        uint8_t job[16];
        memcpy(job, update_state, sizeof job);

        memcpy(update_state, update_prev, sizeof update_state);
        (void)update_save(3);
        update_backoff();
        dbg("[update] handoff to port %d failed; restarting current bridge, trying again in "
            "%d minutes",
            update_loader_port, UPDATE_RETRY_SECS / 60);

        update_failed(job, "the payload loader did not take it, will retry");

        return -1;
    }

    dbg("[update] payload sent to port %d; waiting up to %d s for the new build to start", update_loader_port,
        UPDATE_START_SECS);

    int started = update_await_successor();

    if (!started)
    {
        uint8_t job[16];
        memcpy(job, update_state, sizeof job);

        memcpy(update_state, update_prev, sizeof update_state);
        (void)update_save(3);
        update_backoff();
        dbg("[update] the new build never started; this one carries on, trying again in %d "
            "minutes",
            UPDATE_RETRY_SECS / 60);

        update_failed(job, "the new build did not start, will retry");

        return -1;
    }

    if (started < 0)
        dbg("[update] could not watch for the new build starting; handing over regardless");
    else
        dbg("[update] the new build is running; handing over to it");

    return 1;
}

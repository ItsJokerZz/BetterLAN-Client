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
#include "direct.h"
#include "log.h"
#include "net.h"
#include "inject.h"

#define DIRECT_PEERS        32
#define DIRECT_KEEPALIVE_MS 500
#define DIRECT_DEAD_MS      2000
#define DIRECT_HELLO_MS     15000
#define DIRECT_STATS_MS     10000
#define DIRECT_FORGET_MS    120000
#define DIRECT_MARGIN_MS    5

#define DIRECT_PUNCH_MS    10000
#define DIRECT_PUNCH_EVERY 200

#define BL_CTL_HELLO 10
#define BL_CTL_PUNCH 11

enum
{
    DIRECT_CAPABLE = 1,
    DIRECT_KEY = 2,
    DIRECT_INTRO = 3,
    DIRECT_STATS = 4,
    DIRECT_OFF = 5,
    DIRECT_ROUTE = 6
};

enum
{
    PEER_FREE,
    PEER_PUNCH,
    PEER_UP,
    PEER_DOWN
};

struct direct_peer
{
    int state;
    uint8_t mac[6];
    uint8_t token[8], old_token[8];
    struct sockaddr_in cand[2];
    int ncand;
    struct sockaddr_in path;
    struct sockaddr_in heard;
    int path_lan;
    uint64_t punch_until, next_punch, last_rx, last_answer, changed;
    unsigned long out_frames;
    unsigned rtt_ms;
    unsigned relay_ms;
    int via_relay;
};

static int direct_fd = -1;
static uint16_t direct_port;
static uint8_t direct_key[8];
static int direct_keyed;
static struct direct_peer direct_peers[DIRECT_PEERS];
static pthread_mutex_t direct_lock = PTHREAD_MUTEX_INITIALIZER;

static uint64_t direct_ms(void)
{
    struct timespec t;

    clock_gettime(CLOCK_MONOTONIC, &t);

    return (uint64_t)t.tv_sec * 1000u + (uint64_t)t.tv_nsec / 1000000u;
}

static const char *direct_name(const struct sockaddr_in *a, char *out, size_t n)
{
    char ip[INET_ADDRSTRLEN] = "?";
    inet_ntop(AF_INET, &a->sin_addr, ip, sizeof ip);

    snprintf(out, n, "%s:%u", ip, ntohs(a->sin_port));

    return out;
}

static int direct_same(const struct sockaddr_in *a, const struct sockaddr_in *b)
{
    return a->sin_addr.s_addr == b->sin_addr.s_addr && a->sin_port == b->sin_port;
}

static void relay_control(const uint8_t *pkt, size_t n)
{
    pthread_mutex_lock(&tx_lock);

    if (sock_fd >= 0)
        (void)!send(sock_fd, pkt, n, MSG_DONTWAIT | MSG_NOSIGNAL);

    pthread_mutex_unlock(&tx_lock);
}

static void direct_punch(const struct sockaddr_in *to, const uint8_t token[8], int answer, uint32_t stamp)
{
    uint8_t p[2 + 6 + 8 + 1 + 4];
    p[0] = 0;
    p[1] = BL_CTL_PUNCH;
    memcpy(p + 2, local_mac, 6);
    memcpy(p + 8, token, 8);
    p[16] = (uint8_t)answer;
    memcpy(p + 17, &stamp, 4);

    (void)!sendto(direct_fd, p, sizeof p, MSG_DONTWAIT, (const struct sockaddr *)to, sizeof *to);
}

// true if that console has answered us over the home network
int direct_on_lan(const uint8_t *mac)
{
    int yes = 0;

    pthread_mutex_lock(&direct_lock);

    for (int i = 0; i < DIRECT_PEERS && !yes; i++)
        yes = direct_peers[i].state == PEER_UP && direct_peers[i].path_lan && !memcmp(direct_peers[i].mac, mac, 6);

    pthread_mutex_unlock(&direct_lock);

    return yes;
}

// decides if a peer's traffic goes direct or through the relay, whichever is faster
static void direct_choose_locked(struct direct_peer *e)
{
    int was = e->via_relay;
    char m[24];

    if (!e->relay_ms || !e->rtt_ms)
        e->via_relay = 0;
    else if (!e->via_relay && e->rtt_ms > e->relay_ms + DIRECT_MARGIN_MS)
        e->via_relay = 1;
    else if (e->via_relay && e->rtt_ms + DIRECT_MARGIN_MS < e->relay_ms)
        e->via_relay = 0;

    if (e->via_relay && !was)
        dbg("[direct] %s is quicker through the relay (%u ms against %u direct); its traffic "
            "goes that way, with the direct path kept ready",
            macstr(e->mac, m), e->relay_ms, e->rtt_ms);
    else if (was && !e->via_relay && e->state == PEER_UP)
        dbg("[direct] %s is quicker direct again (%u ms against %u through the relay)", macstr(e->mac, m), e->rtt_ms,
            e->relay_ms);
}

// how much a frame says two consoles are playing together, which is what the relay makes lobbies from:
// nothing for what goes to any console in sight (CoD-x greetings and pings, server queries), double for
// the reports only members of a CoD-x lobby get. the relay has the same rule (Server/source/main.c)
static unsigned frame_weight(const uint8_t *f, int flen)
{
    static const char *const seeing[] = {"codxhello", "codxparty",    "LMgetinfo", "getinfo",
                                         "getInfo",   "infoResponse", "getstatus", "statusResponse"};
    static const uint8_t mark[4] = {0xff, 0xff, 0xff, 0xff};

    if (flen < 42 || f[12] != 0x08 || f[13] != 0x00 || (f[14] >> 4) != 4 || f[23] != 17)
        return 1;

    int ihl = (f[14] & 0x0f) * 4;

    if (ihl < 20 || flen < 14 + ihl + 8)
        return 1;

    const uint8_t *t = f + 14 + ihl + 8;
    int n = ((t[-4] << 8) | t[-3]) - 8;

    if (n < 0 || 14 + ihl + 8 + n > flen)
        return 1;

    // Black Ops III puts one byte of its own before the mark
    int skip = n >= 4 && !memcmp(t, mark, 4) ? 4 : n >= 5 && !memcmp(t + 1, mark, 4) ? 5 : 0;

    if (!skip)
        return 1;

    t += skip;
    n -= skip;

    if (n >= 9 && !memcmp(t, "codxlobby", 9))
        return n > 9 && (t[9] == 1 || t[9] == 2) ? 2 : 0;

    for (size_t i = 0; i < sizeof seeing / sizeof *seeing; i++)
        if ((size_t)n >= strlen(seeing[i]) && !memcmp(t, seeing[i], strlen(seeing[i])))
            return 0;

    return 1;
}

int direct_send(const uint8_t *frame, int flen)
{
    if (direct_fd < 0 || (frame[0] & 1) || flen > MAX_FRAME)
        return -1;

    struct sockaddr_in to;
    int found = 0;

    pthread_mutex_lock(&direct_lock);

    for (int i = 0; i < DIRECT_PEERS; i++)
    {
        struct direct_peer *p = &direct_peers[i];

        if (p->state == PEER_UP && !p->via_relay && !memcmp(p->mac, frame, 6))
        {
            to = p->path;
            p->out_frames += frame_weight(frame, flen);

            found = 1;
            break;
        }
    }

    pthread_mutex_unlock(&direct_lock);

    if (!found)
        return -1;

    uint8_t out[2 + MAX_FRAME];
    out[0] = (uint8_t)(flen >> 8);
    out[1] = (uint8_t)flen;
    memcpy(out + 2, frame, (size_t)flen);

    ssize_t w = sendto(direct_fd, out, (size_t)flen + 2, MSG_DONTWAIT, (struct sockaddr *)&to, sizeof to);

    return w == flen + 2 ? 0 : -1;
}

static struct direct_peer *direct_find_locked(const uint8_t *mac)
{
    for (int i = 0; i < DIRECT_PEERS; i++)
        if (direct_peers[i].state != PEER_FREE && !memcmp(direct_peers[i].mac, mac, 6))
            return &direct_peers[i];

    return NULL;
}

static void direct_introduce(const uint8_t *p, size_t n)
{
    if (n < 26 || direct_fd < 0 || !direct_keyed)
        return;

    const uint8_t *mac = p;
    struct sockaddr_in pub, lan;

    memset(&pub, 0, sizeof pub);
    pub.sin_len = sizeof pub;
    pub.sin_family = AF_INET;

    lan = pub;

    memcpy(&pub.sin_addr.s_addr, p + 6, 4);
    memcpy(&pub.sin_port, p + 10, 2);

    memcpy(&lan.sin_addr.s_addr, p + 12, 4);
    memcpy(&lan.sin_port, p + 16, 2);

    const uint8_t *token = p + 18;

    if (!pub.sin_addr.s_addr || !pub.sin_port || !memcmp(mac, local_mac, 6))
        return;

    uint64_t now = direct_ms();
    pthread_mutex_lock(&direct_lock);

    struct direct_peer *e = direct_find_locked(mac);

    if (!e)
        for (int i = 0; i < DIRECT_PEERS && !e; i++)
            if (direct_peers[i].state == PEER_FREE)
                e = &direct_peers[i];

    if (!e)
        for (int i = 0; i < DIRECT_PEERS; i++)
            if (direct_peers[i].state != PEER_UP && (!e || direct_peers[i].changed < e->changed))
                e = &direct_peers[i];

    if (!e)
    {
        pthread_mutex_unlock(&direct_lock);
        return;
    }

    int was_up = e->state == PEER_UP && !memcmp(e->mac, mac, 6);

    if (was_up && !memcmp(e->token, token, 8))
    {
        pthread_mutex_unlock(&direct_lock);
        return;
    }

    if (!was_up)
    {
        unsigned relay_ms = !memcmp(e->mac, mac, 6) ? e->relay_ms : 0;

        memset(e, 0, sizeof *e);
        e->relay_ms = relay_ms;
        memcpy(e->mac, mac, 6);
        e->state = PEER_PUNCH;
        e->punch_until = now + DIRECT_PUNCH_MS;
        e->changed = now;
    }

    memcpy(e->old_token, e->token, 8);
    memcpy(e->token, token, 8);
    e->cand[0] = pub;
    e->ncand = 1;

    if (lan.sin_addr.s_addr && lan.sin_port && primary_mask_be &&
        (lan.sin_addr.s_addr & primary_mask_be) == (primary_ip_be & primary_mask_be) &&
        lan.sin_addr.s_addr != primary_ip_be)
        e->cand[e->ncand++] = lan;

    int ncand = e->ncand;
    pthread_mutex_unlock(&direct_lock);

    if (!was_up)
    {
        char m[24], a[32];
        dbg("[direct] trying a direct path to %s at %s%s", macstr(mac, m), direct_name(&pub, a, sizeof a),
            ncand > 1 ? " and on this network" : "");
    }
}

// handles hole punches, their answers, and game frames that came in over a direct path
static void direct_receive(const uint8_t *p, ssize_t n, const struct sockaddr_in *from)
{
    if (n < 2)
        return;

    uint16_t flen = (uint16_t)((p[0] << 8) | p[1]);
    uint64_t now = direct_ms();

    if (flen == BL_CTL_PUNCH)
    {
        if (n < 21)
            return;

        const uint8_t *mac = p + 2, *token = p + 8;
        int answer = p[16];
        uint32_t stamp;

        memcpy(&stamp, p + 17, 4);

        uint8_t reply[8];
        int send_reply = 0;
        char m[24], a[32];
        int became_up = 0, lan = 0;
        unsigned rtt = 0;

        pthread_mutex_lock(&direct_lock);

        struct direct_peer *e = direct_find_locked(mac);

        if (!e || e->state == PEER_DOWN || (memcmp(token, e->token, 8) && memcmp(token, e->old_token, 8)))
        {
            pthread_mutex_unlock(&direct_lock);
            return;
        }

        e->last_rx = now;
        e->heard = *from;

        if (!answer)
        {
            memcpy(reply, e->token, 8);
            send_reply = 1;
        }
        else
        {
            uint32_t took = (uint32_t)now - stamp;

            if (took < 10000)
                e->rtt_ms = e->rtt_ms ? (e->rtt_ms * 7 + took) / 8 : (took ? took : 1);

            rtt = e->rtt_ms;
            lan = e->ncand > 1 && direct_same(&e->cand[1], from);

            if (e->state != PEER_UP || (lan && !e->path_lan))
            {
                e->path = *from;
                e->path_lan = lan;
                e->state = PEER_UP;
                e->changed = now;
                e->next_punch = now + DIRECT_KEEPALIVE_MS;

                became_up = 1;
            }

            if (direct_same(&e->path, from))
                e->last_answer = now;

            direct_choose_locked(e);
        }

        pthread_mutex_unlock(&direct_lock);

        if (send_reply)
            direct_punch(from, reply, 1, stamp);

        if (became_up)
            dbg("[direct] %s is direct at %s%s, %u ms round trip", macstr(mac, m), direct_name(from, a, sizeof a),
                lan ? " on this network" : "", rtt);

        return;
    }

    if (flen < 14 || flen > MAX_FRAME || n < (ssize_t)flen + 2)
        return;

    int ok = 0;
    pthread_mutex_lock(&direct_lock);

    for (int i = 0; i < DIRECT_PEERS && !ok; i++)
    {
        struct direct_peer *e = &direct_peers[i];

        if ((e->state == PEER_UP && direct_same(&e->path, from)) ||
            (e->state == PEER_PUNCH && direct_same(&e->heard, from)))
        {
            if (!memcmp(e->mac, p + 2 + 6, 6))
            {
                e->last_rx = now;
                ok = 1;
            }
        }
    }

    pthread_mutex_unlock(&direct_lock);

    if (ok)
        frame_in(p + 2, flen);
}

static void direct_tick(uint64_t now)
{
    struct
    {
        struct sockaddr_in to;
        uint8_t token[8];
    } sends[DIRECT_PEERS * 2];

    int ns = 0;
    char m[24];

    pthread_mutex_lock(&direct_lock);

    for (int i = 0; i < DIRECT_PEERS; i++)
    {
        struct direct_peer *e = &direct_peers[i];

        if (e->state == PEER_PUNCH)
        {
            if (now >= e->punch_until)
            {
                e->state = PEER_DOWN;
                e->changed = now;

                dbg("[direct] no direct path to %s; it stays on the relay", macstr(e->mac, m));
            }
            else if (now >= e->next_punch)
            {
                e->next_punch = now + DIRECT_PUNCH_EVERY;

                for (int c = 0; c < e->ncand; c++)
                {
                    sends[ns].to = e->cand[c];
                    memcpy(sends[ns].token, e->token, 8);

                    ns++;
                }
            }
        }
        else if (e->state == PEER_UP)
        {
            if (now - e->last_answer > DIRECT_DEAD_MS)
            {
                e->state = PEER_DOWN;
                e->changed = now;

                dbg("[direct] the direct path to %s stopped answering; back through the relay", macstr(e->mac, m));
            }
            else if (now >= e->next_punch)
            {
                e->next_punch = now + DIRECT_KEEPALIVE_MS;

                sends[ns].to = e->path;
                memcpy(sends[ns].token, e->token, 8);

                ns++;
            }
        }
        else if (e->state == PEER_DOWN && now - e->changed > DIRECT_FORGET_MS)
        {
            memset(e, 0, sizeof *e);
        }
    }

    pthread_mutex_unlock(&direct_lock);

    for (int k = 0; k < ns; k++)
        direct_punch(&sends[k].to, sends[k].token, 0, (uint32_t)now);
}

static void direct_hello(void)
{
    struct sockaddr_in relay;
    socklen_t rl = sizeof relay;

    if (!direct_keyed || sock_fd < 0 || getpeername(sock_fd, (struct sockaddr *)&relay, &rl) != 0)
        return;

    uint8_t p[2 + 6 + 8 + 4 + 2];
    p[0] = 0;
    p[1] = BL_CTL_HELLO;
    memcpy(p + 2, local_mac, 6);
    memcpy(p + 8, direct_key, 8);
    memcpy(p + 16, &primary_ip_be, 4);
    memcpy(p + 20, &direct_port, 2);

    (void)!sendto(direct_fd, p, sizeof p, MSG_DONTWAIT, (struct sockaddr *)&relay, sizeof relay);
}

static void direct_stats(void)
{
    uint8_t p[4 + DIRECT_PEERS * 12];
    int k = 0;

    pthread_mutex_lock(&direct_lock);

    for (int i = 0; i < DIRECT_PEERS; i++)
    {
        struct direct_peer *e = &direct_peers[i];

        if (e->state != PEER_UP && !e->out_frames)
            continue;

        uint8_t *r = p + 4 + k * 12;
        memcpy(r, e->mac, 6);

        uint32_t v = htonl((uint32_t)e->out_frames);
        memcpy(r + 6, &v, 4);

        unsigned ms = e->rtt_ms < 1 ? 1 : e->rtt_ms > 65535 ? 65535 : e->rtt_ms;
        uint16_t rtt = htons((uint16_t)(e->state == PEER_UP && !e->via_relay ? ms : 0));

        memcpy(r + 10, &rtt, 2);
        e->out_frames = 0;
        k++;
    }

    pthread_mutex_unlock(&direct_lock);

    p[0] = 0;
    p[1] = BL_CTL_DIRECT;
    p[2] = DIRECT_STATS;
    p[3] = (uint8_t)k;
    relay_control(p, 4 + (size_t)k * 12);
}

static void direct_drop_all(void)
{
    pthread_mutex_lock(&direct_lock);
    memset(direct_peers, 0, sizeof direct_peers);
    pthread_mutex_unlock(&direct_lock);
}

void direct_control(const uint8_t *p, size_t n)
{
    if (n < 1)
        return;

    if (p[0] == DIRECT_KEY && n >= 9)
    {
        memcpy(direct_key, p + 1, 8);
        direct_keyed = 1;
        direct_hello();
    }
    else if (p[0] == DIRECT_INTRO)
    {
        direct_introduce(p + 1, n - 1);
    }
    else if (p[0] == DIRECT_ROUTE && n >= 2)
    {
        pthread_mutex_lock(&direct_lock);

        for (unsigned k = 0; k < p[1] && 2 + (size_t)(k + 1) * 8 <= n; k++)
        {
            const uint8_t *r = p + 2 + k * 8;
            struct direct_peer *e = direct_find_locked(r);

            if (!e)
                continue;

            uint16_t ms;
            memcpy(&ms, r + 6, 2);

            e->relay_ms = ntohs(ms);

            if (e->state == PEER_UP)
                direct_choose_locked(e);
        }

        pthread_mutex_unlock(&direct_lock);
    }
    else if (p[0] == DIRECT_OFF)
    {
        if (direct_keyed)
            dbg("[direct] the relay turned direct paths off; everything goes through it");

        direct_keyed = 0;
        direct_drop_all();
    }
}

void direct_announce(void)
{
    if (direct_fd < 0)
        return;

    uint8_t ask[3] = {0, BL_CTL_DIRECT, DIRECT_CAPABLE};
    relay_control(ask, sizeof ask);
}

void *direct_thread(void *arg)
{
    (void)arg;
    direct_fd = socket(AF_INET, SOCK_DGRAM, 0);

    if (direct_fd < 0 || direct_fd >= FD_SETSIZE)
    {
        dbg("[direct] no socket for direct paths, errno=%d; everything goes through the relay", errno);

        if (direct_fd >= 0)
            close(direct_fd);

        direct_fd = -1;
        return NULL;
    }

    tune_udp(direct_fd);

    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_len = sizeof a;
    a.sin_family = AF_INET;

    socklen_t al = sizeof a;

    if (bind(direct_fd, (struct sockaddr *)&a, sizeof a) != 0 ||
        getsockname(direct_fd, (struct sockaddr *)&a, &al) != 0)
    {
        dbg("[direct] cannot bind the direct socket, errno=%d", errno);

        close(direct_fd);
        direct_fd = -1;

        return NULL;
    }

    direct_port = a.sin_port;
    fcntl(direct_fd, F_SETFL, O_NONBLOCK);
    direct_announce();

    static uint8_t buf[2 + MAX_FRAME + 16];
    uint64_t next_hello = direct_ms() + DIRECT_HELLO_MS, next_stats = direct_ms() + DIRECT_STATS_MS;

    while (link_up)
    {
        fd_set r;
        FD_ZERO(&r);

        FD_SET(direct_fd, &r);

        struct timeval tv = {0, 50000};

        if (select(direct_fd + 1, &r, NULL, NULL, &tv) > 0)
            for (int batch = 0; batch < 256; batch++)
            {
                struct sockaddr_in from;
                socklen_t fl = sizeof from;
                ssize_t got = recvfrom(direct_fd, buf, sizeof buf, 0, (struct sockaddr *)&from, &fl);

                if (got < 0)
                    break;

                direct_receive(buf, got, &from);
            }
        uint64_t now = direct_ms();
        direct_tick(now);

        if (now >= next_hello)
        {
            next_hello = now + DIRECT_HELLO_MS;
            direct_hello();
        }

        if (now >= next_stats)
        {
            next_stats = now + DIRECT_STATS_MS;
            direct_stats();
        }
    }

    direct_drop_all();
    direct_keyed = 0;

    int fd = direct_fd;
    direct_fd = -1;

    close(fd);

    return NULL;
}

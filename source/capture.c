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
#include "capture.h"
#include "proxy.h"
#include "homenet.h"
#include "log.h"
#include "net.h"
#include "discovery.h"

static int cap_seen[64];
static int n_capseen = 0;
int rx_seen[64];
int n_rxseen = 0;

volatile unsigned long stall_cap_us, stall_inj_us;

int mark_seen(int *set, int *n, int port)
{
    for (int i = 0; i < *n; i++)
        if (set[i] == port)
            return 0;

    if (*n < 64)
        set[(*n)++] = port;

    return 1;
}

static void capture_to_tunnel(int port, int sport, uint32_t dst, const uint8_t *dmac, const uint8_t *payload, int plen)
{
    if (plen < 0 || plen > MAX_FRAME - 42)
        return;

    if (dst == primary_broadcast_be || dst == htonl(0x0a0dffffu))
        dst = htonl(INADDR_BROADCAST);

    uint8_t f[2 + MAX_FRAME];
    uint8_t *fr = f;

    memset(fr, 0, 42);
    memset(fr + 0, 0xff, 6);

    if (IN_MULTICAST(ntohl(dst)))
    {
        uint32_t h = ntohl(dst);

        fr[0] = 1;
        fr[1] = 0;
        fr[2] = 0x5e;
        fr[3] = (uint8_t)((h >> 16) & 0x7f);
        fr[4] = (uint8_t)(h >> 8);
        fr[5] = (uint8_t)h;
    }

    if (dmac)
        memcpy(fr, dmac, 6);

    memcpy(fr + 6, local_mac, 6);
    fr[12] = 0x08;
    fr[13] = 0x00;

    uint8_t *ip = fr + 14, *udp = ip + 20, *pl = udp + 8;
    int udplen = 8 + plen, iplen = 20 + udplen;

    ip[0] = 0x45;
    ip[2] = (uint8_t)(iplen >> 8);
    ip[3] = (uint8_t)iplen;
    ip[4] = (uint8_t)(ip_ident >> 8);
    ip[5] = (uint8_t)ip_ident;

    ip_ident++;

    ip[8] = 64;
    ip[9] = 17;

    uint32_t src = seg_self_be ? seg_self_be : primary_ip_be;

    memcpy(ip + 12, &src, 4);
    memcpy(ip + 16, &dst, 4);

    uint16_t c = csum16(ip, 20);

    ip[10] = (uint8_t)(c >> 8);
    ip[11] = (uint8_t)c;

    udp[0] = (uint8_t)(sport >> 8);
    udp[1] = (uint8_t)sport;
    udp[2] = (uint8_t)(port >> 8);
    udp[3] = (uint8_t)port;
    udp[4] = (uint8_t)(udplen >> 8);
    udp[5] = (uint8_t)udplen;
    udp[6] = 0;
    udp[7] = 0;

    memcpy(pl, payload, (size_t)plen);

    int flen = 14 + iplen;

    if (tunnel_send(fr, flen) == 0)
    {
        stat_cap++;

        if (mark_seen(cap_seen, &n_capseen, port))
        {
            for (int off = 0; off < plen && off < 512; off += 32)
            {
                char hex[97], asc[33];
                int shown = plen - off < 32 ? plen - off : 32;

                for (int i = 0; i < shown; i++)
                {
                    snprintf(hex + i * 3, 4, "%02x ", pl[off + i]);
                    asc[i] = (pl[off + i] >= 0x20 && pl[off + i] < 0x7f) ? (char)pl[off + i] : '.';
                }

                asc[shown] = 0;
                dbg("[cap] %d bytes +%03d: %s| %s", plen, off, hex, asc);
            }

            char d[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &dst, d, sizeof d);
            dbg("[cap] forwarding UDP -> %s:%d", d, port);
        }
    }
}

void *discovery_thread(void *arg)
{
    (void)arg;

    while (link_up)
    {
        auto_scan();
        usleep(50000);
        proxy_prebind_peers();

        for (int i = 0; i < 19 && link_up && !auto_game_closed(); i++)
        {
            if (i % 10 == 0)
                home_check();

            usleep(100000);
        }
    }

    return NULL;
}

uint64_t mono_us(void)
{
    struct timespec t;

    clock_gettime(CLOCK_MONOTONIC, &t);

    return (uint64_t)t.tv_sec * 1000000u + (uint64_t)t.tv_nsec / 1000u;
}

// waits on the game's ports and forwards whatever it sends to the other consoles
void *capture_thread(void *arg)
{
    (void)arg;

    uint8_t buf[2048];

    while (link_up)
    {
        uint64_t began = mono_us();
        auto_update();

        fd_set r;
        FD_ZERO(&r);

        int mx = -1;

        for (unsigned i = 0; i < auto_nwatch; i++)
        {
            FD_SET(auto_watches[i].fd, &r);

            if (auto_watches[i].fd > mx)
                mx = auto_watches[i].fd;
        }

        struct udp_proxy snapshot[MAX_PROXIES];
        int count;

        pthread_mutex_lock(&proxy_lock);
        count = n_proxies;
        memcpy(snapshot, proxies, (size_t)count * sizeof snapshot[0]);
        pthread_mutex_unlock(&proxy_lock);

        for (int i = 0; i < count; i++)
        {
            FD_SET(snapshot[i].fd, &r);

            if (snapshot[i].fd > mx)
                mx = snapshot[i].fd;
        }

        if (mx < 0)
        {
            sleep(1);
            continue;
        }

        struct timeval tv = {0, 10000};
        uint64_t setup = mono_us() - began;
        int s = select(mx + 1, &r, NULL, NULL, &tv);
        uint64_t woke = mono_us();

        if (s <= 0)
        {
            if (setup > stall_cap_us)
                stall_cap_us = (unsigned long)setup;

            continue;
        }

        for (unsigned i = 0; i < auto_nwatch; i++)
        {
            if (!FD_ISSET(auto_watches[i].fd, &r))
                continue;

            for (int batch = 0; batch < 64; batch++)
            {
                struct sockaddr_in from = {0};
                union {
                    struct cmsghdr align;
                    char bytes[128];
                } ctl;

                struct iovec io = {buf, sizeof buf};
                struct msghdr msg = {0};

                msg.msg_name = &from;
                msg.msg_namelen = sizeof from;
                msg.msg_iov = &io;
                msg.msg_iovlen = 1;
                msg.msg_control = ctl.bytes;
                msg.msg_controllen = sizeof ctl;

                ssize_t n = recvmsg(auto_watches[i].fd, &msg, MSG_DONTWAIT);

                if (n < 0)
                    break;

                if (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC))
                    continue;

                uint32_t dst = 0;

                for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm; cm = CMSG_NXTHDR(&msg, cm))
                    if (cm->cmsg_level == IPPROTO_IP && cm->cmsg_type == IP_RECVDSTADDR && cm->cmsg_len >= CMSG_LEN(4))
                        memcpy(&dst, CMSG_DATA(cm), 4);

                if (from.sin_addr.s_addr == seg_self_be && bl_echo_seen(buf, (int)n, auto_watches[i].port))
                {
                    static unsigned echoed;

                    if (echoed < 3)
                        dbg("[cap] UDP %u: dropped an echo of a packet we already handled (a peer shares "
                            "this LAN)",
                            auto_watches[i].port);

                    echoed++;
                    continue;
                }

                if (from.sin_addr.s_addr != primary_ip_be && from.sin_addr.s_addr != seg_self_be)
                {
                    static unsigned shown;

                    if (IN_MULTICAST(ntohl(dst)) || dst == htonl(INADDR_BROADCAST) || dst == primary_broadcast_be)
                        lan_heard(from.sin_addr.s_addr, IN_MULTICAST(ntohl(dst)));

                    if (shown < 6)
                    {
                        char s1[INET_ADDRSTRLEN], d1[INET_ADDRSTRLEN];

                        inet_ntop(AF_INET, &from.sin_addr.s_addr, s1, sizeof s1);
                        inet_ntop(AF_INET, &dst, d1, sizeof d1);

                        dbg("[cap] saw %s -> %s:%u (not ours, %zd bytes)", s1, d1, auto_watches[i].port, n);
                        shown++;
                    }

                    continue;
                }

                if (!IN_MULTICAST(ntohl(dst)) && dst != htonl(INADDR_BROADCAST) && dst != primary_broadcast_be &&
                    dst != htonl(0x0a0dffffu))
                    continue;

                bl_echo_note(buf, (int)n, auto_watches[i].port);
                capture_to_tunnel(auto_watches[i].port, ntohs(from.sin_port), dst, NULL, buf, (int)n);
            }
        }

        for (int i = 0; i < count; i++)
        {
            if (!FD_ISSET(snapshot[i].fd, &r))
                continue;

            for (int batch = 0; batch < 64; batch++)
            {
                struct sockaddr_in from;
                ssize_t n = timed_recv(snapshot[i].fd, buf, sizeof buf, &from, MSG_DONTWAIT, &game_queue);

                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
                    break;

                if (n < 0 || n > MAX_FRAME - 42)
                    continue;

                pthread_mutex_lock(&proxy_lock);

                int local = from.sin_addr.s_addr == primary_ip_be || from.sin_addr.s_addr == seg_self_be;

                for (int j = 0; j < n_proxies; j++)
                    if (from.sin_addr.s_addr == proxies[j].ip)
                        local = 1;

                if (!local)
                {
                    pthread_mutex_unlock(&proxy_lock);
                    continue;
                }

                int slot = -1;
                uint16_t port = ntohs(from.sin_port);

                for (int j = 0; j < 256; j++)
                    if (clients[j].port == port && clients[j].proxy == i)
                    {
                        slot = j;
                        break;
                    }
                if (slot < 0)
                {
                    slot = (int)(client_next++ % 256);
                    dbg("[proxy] game port %u -> peer port %u", port, snapshot[i].port);
                }

                clients[slot].proxy = i;
                clients[slot].port = port;
                clients[slot].ip = from.sin_addr.s_addr;

                pthread_mutex_unlock(&proxy_lock);

                auto_peer_active(snapshot[i].mac);
                capture_to_tunnel(snapshot[i].port, port, snapshot[i].ip, snapshot[i].mac, buf, (int)n);
            }
        }

        uint64_t took = setup + (mono_us() - woke);

        if (took > stall_cap_us)
            stall_cap_us = (unsigned long)took;
    }

    return NULL;
}

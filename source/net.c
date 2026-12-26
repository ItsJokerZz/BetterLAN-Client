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
#include "net.h"
#include "log.h"
#include "direct.h"

const char *macstr(const uint8_t *m, char *o)
{
    sprintf(o, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
    return o;
}

void tune_udp(int fd)
{
    int size = 64 << 10, one = 1;

    if (setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof size) < 0 ||
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof size) < 0)
        dbg("[net] UDP buffer tuning failed errno=%d", errno);

    if (setsockopt(fd, SOL_SOCKET, SO_TIMESTAMP, &one, sizeof one) < 0)
        dbg("[net] queue timestamps unavailable errno=%d", errno);
}

static void queue_note(struct msghdr *msg, struct queue_stats *stats)
{
    for (struct cmsghdr *c = CMSG_FIRSTHDR(msg); c; c = CMSG_NXTHDR(msg, c))
    {
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_TIMESTAMP &&
            c->cmsg_len >= CMSG_LEN(sizeof(struct timeval)))
        {
            struct timeval then, now;
            memcpy(&then, CMSG_DATA(c), sizeof then);
            gettimeofday(&now, NULL);

            long us = (now.tv_sec - then.tv_sec) * 1000000L + now.tv_usec - then.tv_usec;

            if (us >= 0)
            {
                stats->count++;
                stats->total_us += (unsigned long)us;

                if ((unsigned long)us > stats->max_us)
                    stats->max_us = (unsigned long)us;

                if ((unsigned long)us > stats->window_max_us)
                    stats->window_max_us = (unsigned long)us;
            }
        }
    }
}

ssize_t timed_recv(int fd, void *buf, size_t size, struct sockaddr_in *from, int flags, struct queue_stats *stats)
{
    union {
        struct cmsghdr align;
        char bytes[128];
    } control;

    struct iovec io = {buf, size};
    struct msghdr msg;

    memset(&msg, 0, sizeof msg);
    msg.msg_name = from;
    msg.msg_namelen = from ? sizeof *from : 0;
    msg.msg_iov = &io;
    msg.msg_iovlen = 1;
    msg.msg_control = control.bytes;
    msg.msg_controllen = sizeof control.bytes;

    ssize_t n = recvmsg(fd, &msg, flags);

    if (n >= 0)
    {
        queue_note(&msg, stats);

        if (msg.msg_flags & MSG_TRUNC)
        {
            errno = EMSGSIZE;
            return -1;
        }
    }

    return n;
}

int resolve_host(const char *host, struct in_addr *out)
{
    if (inet_pton(AF_INET, host, out) == 1)
        return 0;

    int rid = sceNetResolverCreate("betterlan", 0, 0);

    if (rid >= 0)
    {
        struct in_addr a;
        a.s_addr = 0;

        int rc = sceNetResolverStartNtoa(rid, host, &a, RESOLVE_TIMEO, RESOLVE_RETRY, 0);
        sceNetResolverDestroy(rid);

        if (rc >= 0 && a.s_addr)
        {
            *out = a;
            return 0;
        }
    }

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;

    if (getaddrinfo(host, NULL, &hints, &res) == 0 && res)
    {
        *out = ((struct sockaddr_in *)(void *)res->ai_addr)->sin_addr;

        freeaddrinfo(res);

        return 0;
    }

    if (res)
        freeaddrinfo(res);

    return -1;
}

static int in_segment(uint32_t ip)
{
    return (ntohl(ip) & 0xffff0000u) == 0x0a0d0000u;
}

static uint32_t iface_address(const struct ifaddrs *p)
{
    if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET)
        return 0;

    return ((struct sockaddr_in *)p->ifa_addr)->sin_addr.s_addr;
}

static void use_address(const struct ifaddrs *p)
{
    primary_ip_be = iface_address(p);

    if (p->ifa_netmask)
    {
        primary_mask_be = ((struct sockaddr_in *)p->ifa_netmask)->sin_addr.s_addr;
        primary_broadcast_be = primary_ip_be | ~primary_mask_be;
    }
}

int discover_iface(void)
{
    struct ifaddrs *ifa, *p;

    if (getifaddrs(&ifa))
    {
        dbg("[if] getifaddrs errno=%d", errno);
        return -1;
    }

    char pick[IFNAMSIZ] = "";

    for (int pass = 0; pass < 3 && !pick[0]; pass++)
        for (p = ifa; p; p = p->ifa_next)
        {
            if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET)
                continue;

            if (p->ifa_flags & IFF_LOOPBACK)
                continue;

            if (!(p->ifa_flags & IFF_UP))
                continue;

            if (pass == 0 && strcmp(p->ifa_name, "eth0"))
                continue;

            if (pass == 1 && strcmp(p->ifa_name, "wlan0"))
                continue;

            strncpy(pick, p->ifa_name, IFNAMSIZ - 1);
            break;
        }
    if (!pick[0])
    {
        freeifaddrs(ifa);
        return -1;
    }

    strncpy(ifname, pick, IFNAMSIZ - 1);

    for (p = ifa; p; p = p->ifa_next)
    {
        if (strcmp(p->ifa_name, ifname) || !p->ifa_addr)
            continue;

        if (p->ifa_addr->sa_family == AF_INET)
        {
            if (!in_segment(iface_address(p)))
                use_address(p);
        }
        else if (p->ifa_addr->sa_family == AF_LINK)
        {
            struct sockaddr_dl *s = (struct sockaddr_dl *)p->ifa_addr;

            if (s->sdl_alen == 6)
                memcpy(local_mac, LLADDR(s), 6);
        }
    }

    freeifaddrs(ifa);

    char m[24], ip[INET_ADDRSTRLEN] = "?";
    inet_ntop(AF_INET, &primary_ip_be, ip, sizeof ip);

    dbg("[if] %s mac=%s ip=%s", ifname, macstr(local_mac, m), ip);

    return 0;
}

int iface_has_address(uint32_t ip)
{
    struct ifaddrs *ifa;

    if (getifaddrs(&ifa))
        return 1;

    int found = 0;

    for (struct ifaddrs *p = ifa; p && !found; p = p->ifa_next)
        found = iface_address(p) == ip && (p->ifa_flags & IFF_UP);

    freeifaddrs(ifa);

    return found;
}

// switches to the adapter the relay link runs on, which changes between cable and Wi-Fi
int follow_iface(int fd)
{
    struct sockaddr_in used;
    socklen_t len = sizeof used;
    struct ifaddrs *ifa, *p;

    if (getsockname(fd, (struct sockaddr *)&used, &len) || getifaddrs(&ifa))
        return 0;

    const char *name = NULL;
    const struct ifaddrs *best = NULL;

    for (p = ifa; p && !name; p = p->ifa_next)
        if (used.sin_addr.s_addr && iface_address(p) == used.sin_addr.s_addr && !(p->ifa_flags & IFF_LOOPBACK))
            name = p->ifa_name;

    for (p = ifa; p && name; p = p->ifa_next)
    {
        uint32_t a = iface_address(p);

        if (a && !in_segment(a) && !strcmp(p->ifa_name, name) && (!best || a == used.sin_addr.s_addr))
            best = p;
    }

    if (best && (iface_address(best) != primary_ip_be || strcmp(best->ifa_name, ifname)))
    {
        char ip[INET_ADDRSTRLEN] = "?";

        memset(ifname, 0, IFNAMSIZ);
        strncpy(ifname, best->ifa_name, IFNAMSIZ - 1);
        use_address(best);
        inet_ntop(AF_INET, &primary_ip_be, ip, sizeof ip);

        dbg("[if] now on %s ip=%s", ifname, ip);
    }

    freeifaddrs(ifa);

    return best != NULL;
}

// hashes the MAC into a stable host address on the shared 10.13.x.x segment
uint32_t seg_host_from_mac(const uint8_t *m)
{
    uint32_t h = 2166136261u;

    for (int i = 0; i < 6; i++)
    {
        h ^= m[i];
        h *= 16777619u;
    }

    h ^= h >> 16;

    uint32_t lo = 1 + (h % 254), hi = (h >> 8) & 0xff, host = (hi << 8) | lo;

    if (host == 1)
        host = 2;

    return host;
}

static int send_all(int fd, const void *b, size_t n)
{
    ssize_t w;

    do
    {
        w = send(fd, b, n, MSG_DONTWAIT);
    } while (w < 0 && errno == EINTR);

    if (w != (ssize_t)n)
    {
        stat_tx_drop++;
        return -1;
    }

    return 0;
}

static int connect_relay(const char *host)
{
    dbg("[net] connecting %s:%d", host, RELAY_PORT);

    int s = socket(AF_INET, SOCK_DGRAM, 0);

    if (s < 0)
        return -1;

    tune_udp(s);

    struct sockaddr_in sa;
    bzero(&sa, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_len = sizeof sa;
    sa.sin_port = htons(RELAY_PORT);

    if (resolve_host(host, &sa.sin_addr) != 0)
    {
        dbg("[net] cannot resolve %s", host);

        close(s);

        return -1;
    }
    {
        static uint32_t said;

        if (said != sa.sin_addr.s_addr)
        {
            char a[INET_ADDRSTRLEN] = "?";
            said = sa.sin_addr.s_addr;
            inet_ntop(AF_INET, &sa.sin_addr, a, sizeof a);

            if (strcmp(a, host))
                dbg("[net] %s resolved to %s", host, a);
        }
    }

    if (connect(s, (struct sockaddr *)&sa, sizeof sa) != 0)
    {
        dbg("[net] connect errno=%d", errno);

        close(s);

        return -1;
    }

    struct timeval tv = {1, 0};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

    uint8_t ka[2] = {0, 0};
    uint8_t rb[64];
    int echoed = 0;

    for (int i = 0; i < CONNECT_TIMEO && !echoed && !quit; i++)
    {
        if (send(s, ka, 2, 0) != 2)
            break;

        echoed = recv(s, rb, sizeof rb, 0) >= 2;
    }

    if (!echoed)
    {
        dbg("[net] no echo");

        close(s);

        return -1;
    }

    tv.tv_sec = 1;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

    dbg("[net] connected to relay %s", host);

    return s;
}

int connect_any(void)
{
    int s = connect_relay(RELAY_HOST);

    if (s < 0)
        dbg("[net] no relay");

    return s;
}

int tunnel_send(const uint8_t *frame, int flen)
{
    if (flen < 14 || flen > MAX_FRAME)
        return -1;

    if (direct_send(frame, flen) == 0)
        return 0;

    uint8_t out[2 + MAX_FRAME];
    out[0] = (uint8_t)(flen >> 8);
    out[1] = (uint8_t)(flen & 0xff);
    memcpy(out + 2, frame, (size_t)flen);

    pthread_mutex_lock(&tx_lock);

    int rc = send_all(sock_fd, out, (size_t)(2 + flen));

    pthread_mutex_unlock(&tx_lock);

    return rc;
}

uint16_t csum16(const uint8_t *p, int n)
{
    uint32_t s = 0;

    for (int i = 0; i + 1 < n; i += 2)
        s += (uint32_t)((p[i] << 8) | p[i + 1]);

    if (n & 1)
        s += (uint32_t)(p[n - 1] << 8);

    while (s >> 16)
        s = (s & 0xffff) + (s >> 16);

    return (uint16_t)~s;
}

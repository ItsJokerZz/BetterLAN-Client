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
#include "netinfo.h"
#include "log.h"
#include "net.h"

#define BL_NAT_EVERY 180

static volatile int bl_stun_type;

volatile uint16_t bl_gw_rtt10 = 0;
volatile uint8_t bl_gw_loss = 0, bl_gw_via = 0;
volatile uint16_t bl_link_mbps = 0xffff;

static void *bl_gw_thread(void *arg);

static int bl_stun_query(int fd, const char *host, uint16_t port, uint32_t *ip, uint16_t *mport)
{
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);

    if (resolve_host(host, &sa.sin_addr) != 0)
        return -1;

    uint8_t req[20] = {0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42};

    for (int i = 8; i < 20; i++)
        req[i] = (uint8_t)(rand() & 0xff);

    for (int attempt = 0; attempt < 3; attempt++)
    {
        if (sendto(fd, req, sizeof req, 0, (struct sockaddr *)&sa, sizeof sa) != (ssize_t)sizeof req)
            continue;

        uint8_t r[512];
        ssize_t n = recv(fd, r, sizeof r, 0);

        if (n < 20 || r[0] != 0x01 || r[1] != 0x01 || memcmp(r + 8, req + 8, 12))
            continue;

        size_t len = (size_t)(r[2] << 8 | r[3]), k = 20;

        while (k + 4 <= (size_t)n && k + 4 <= 20 + len)
        {
            uint16_t type = (uint16_t)(r[k] << 8 | r[k + 1]), alen = (uint16_t)(r[k + 2] << 8 | r[k + 3]);
            const uint8_t *v = r + k + 4;

            if (k + 4 + alen > (size_t)n)
                break;

            if ((type == 0x0020 || type == 0x0001) && alen >= 8 && v[1] == 0x01)
            {
                uint16_t pt = (uint16_t)(v[2] << 8 | v[3]);
                uint32_t a = (uint32_t)v[4] << 24 | (uint32_t)v[5] << 16 | (uint32_t)v[6] << 8 | v[7];

                if (type == 0x0020)
                {
                    pt ^= 0x2112;
                    a ^= 0x2112A442u;
                }

                *ip = a;

                *mport = pt;

                return 0;
            }

            k += 4 + ((alen + 3u) & ~3u);
        }
    }

    return -1;
}

static void *bl_stun_thread(void *arg)
{
    (void)arg;

    for (;;)
    {
        int fd = socket(AF_INET, SOCK_DGRAM, 0);

        if (fd >= 0)
        {
            struct timeval tv = {1, 500000};
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

            struct sockaddr_in me;
            memset(&me, 0, sizeof me);
            me.sin_family = AF_INET;

            bind(fd, (struct sockaddr *)&me, sizeof me);

            uint32_t ip1 = 0, ip2 = 0;
            uint16_t p1 = 0, p2 = 0;
            int a = bl_stun_query(fd, "stun.l.google.com", 19302, &ip1, &p1);
            int b = bl_stun_query(fd, "stun.cloudflare.com", 3478, &ip2, &p2);

            uint32_t local = 0;
            int lf = socket(AF_INET, SOCK_DGRAM, 0);

            if (lf >= 0)
            {
                struct sockaddr_in to, got;
                memset(&to, 0, sizeof to);
                to.sin_family = AF_INET;
                to.sin_port = htons(53);
                to.sin_addr.s_addr = htonl(0x01010101);

                socklen_t gl = sizeof got;

                if (connect(lf, (struct sockaddr *)&to, sizeof to) == 0 &&
                    getsockname(lf, (struct sockaddr *)&got, &gl) == 0)
                    local = ntohl(got.sin_addr.s_addr);

                close(lf);
            }

            close(fd);

            int t = 0;

            if (a == 0 && b == 0)
                t = ip1 == local ? 1 : (ip1 == ip2 && p1 == p2) ? 2 : 3;
            else if (a == 0 || b == 0)
                t = (a == 0 ? ip1 : ip2) == local ? 1 : 0;

            dbg("[nat] stun: google=%s:%u cloudflare=%s:%u local=%u.%u.%u.%u -> %s", a == 0 ? "ok" : "none", p1,
                b == 0 ? "ok" : "none", p2, local >> 24, local >> 16 & 255, local >> 8 & 255, local & 255,
                t == 1   ? "Open"
                : t == 2 ? "Moderate"
                : t == 3 ? "Strict"
                         : "unknown");

            if (t)
                bl_stun_type = t;
        }

        sleep(bl_stun_type ? 600 : 60);
    }

    return NULL;
}

// NAT type from our own STUN test: 1 open, 2 moderate, 3 strict
int bl_nat(uint8_t *type, uint8_t *status)
{
    static time_t at;
    static int inited, have, ipc_size = -1;
    static uint8_t t, st;
    time_t now = time(NULL);

    if (!at || now - at >= (have ? BL_NAT_EVERY : 30))
    {
        at = now;

        if (!inited)
        {
            int r = sceNetCtlInit();
            dbg("[nat] sceNetCtlInit ret=0x%x", (unsigned)r);

            pthread_t th;

            if (pthread_create(&th, NULL, bl_stun_thread, NULL) == 0)
                pthread_detach(th);

            inited = 1;
        }

        have = 0;

        uint32_t buf[64];

        if (ipc_size < 0)
        {
            for (int sz = 16; sz <= (int)sizeof buf && ipc_size < 0; sz += 4)
            {
                memset(buf, 0, sizeof buf);
                buf[0] = (uint32_t)sz;

                int r = sceNetCtlGetNatInfoIpcInt(buf);

                if ((unsigned)r != BL_NETCTL_INVALID_SIZE)
                {
                    ipc_size = sz;
                    dbg("[nat] ipc: size %d accepted, ret=0x%x words: %u %u %u %u %u %u", sz, (unsigned)r, buf[1],
                        buf[2], buf[3], buf[4], buf[5], buf[6]);
                }
            }

            if (ipc_size < 0)
            {
                ipc_size = 0;
                dbg("[nat] ipc: no size accepted");
            }
        }

        if (ipc_size > 0)
        {
            memset(buf, 0, sizeof buf);
            buf[0] = (uint32_t)ipc_size;

            if (sceNetCtlGetNatInfoIpcInt(buf) == 0 && buf[1] == 2 && buf[2] >= 1 && buf[2] <= 3)
            {
                t = (uint8_t)buf[2];
                st = 2;
                have = 1;
            }
        }

        if (!have && bl_stun_type)
        {
            t = (uint8_t)bl_stun_type;
            st = 2;
            have = 1;
        }
    }

    *type = t;

    *status = st;

    return have;
}

static int bl_netctl_get(int code, uint8_t *b, size_t size)
{
    static int which = -1;
    static unsigned logged;

    for (int pass = 0; pass < 2; pass++)
    {
        int ipc = which >= 0 ? (pass ? !which : which) : pass;
        memset(b, 0, size);

        int r = ipc ? sceNetCtlGetInfoIpcInt(code, b) : sceNetCtlGetInfo(code, b);

        if (r == 0)
        {
            if (which != ipc)
                dbg("[net] network info answered by the %s", ipc ? "system service (ipc)" : "library");

            which = ipc;
            return 1;
        }

        if (!(logged & (1u << (ipc * 16 + (code & 15)))))
        {
            logged |= 1u << (ipc * 16 + (code & 15));
            dbg("[net] %s code %d refused: 0x%x", ipc ? "ipc" : "lib", code, (unsigned)r);
        }
    }

    return 0;
}

int bl_netinfo(uint8_t *out)
{
    static time_t at;
    static uint8_t keep[BL_NET_LEN];
    static int have;
    time_t now = time(NULL);

    if (at && now - at < 60)
    {
        memcpy(out, keep, BL_NET_LEN);
        return have;
    }

    at = now;

    static int inited;

    if (!inited)
    {
        (void)sceNetCtlInit();
        inited = 1;

        pthread_t th;

        if (pthread_create(&th, NULL, bl_gw_thread, NULL) == 0)
            pthread_detach(th);
    }

    uint8_t b[512];
    uint8_t o[BL_NET_LEN];

    memset(o, 0xff, sizeof o);

    int ok = 0;
#define BL_GET(code) bl_netctl_get((code), b, sizeof b)
    if (BL_GET(BL_NC_DEVICE))
    {
        o[0] = (uint8_t)b[0];
        ok = 1;
    }

    if (o[0] == 1)
    {
        if (BL_GET(BL_NC_RSSI_PCT))
            o[1] = b[0];

        if (BL_GET(BL_NC_RSSI_DBM))
            o[2] = b[0];

        if (BL_GET(BL_NC_CHANNEL))
            o[3] = b[0];
    }

    if (BL_GET(BL_NC_MTU))
    {
        uint32_t m;
        memcpy(&m, b, 4);

        o[4] = (uint8_t)(m >> 8);
        o[5] = (uint8_t)m;
    }

    if (BL_GET(BL_NC_IP_CONFIG))
        o[6] = b[0];

    if (o[0] == 0)
    {
        uint32_t mode = 0;
        memset(b, 0, sizeof b);

        int r = sceNetCtlGetEtherLinkMode(b);
        memcpy(&mode, b, 4);

        if (r == 0)
        {
            o[7] = (uint8_t)(mode >> 24);
            o[8] = (uint8_t)(mode >> 16);
            o[9] = (uint8_t)(mode >> 8);
            o[10] = (uint8_t)mode;
        }
    }

    for (int d = 0; d < 2; d++)
        if (BL_GET(d ? BL_NC_DNS2 : BL_NC_DNS1))
        {
            struct in_addr a;
            b[sizeof b - 1] = 0;

            if (inet_pton(AF_INET, (const char *)b, &a) == 1)
                memcpy(o + 11 + 4 * d, &a, 4);
        }
#undef BL_GET
    if (memcmp(o, keep, sizeof o) || !have)
        dbg("[net] device=%u signal=%u%% -%udBm ch=%u mtu=%u ipcfg=%u ether=%02x%02x%02x%02x", o[0], o[1], o[2], o[3],
            (unsigned)(o[4] << 8 | o[5]), o[6], o[7], o[8], o[9], o[10]);

    memcpy(keep, o, sizeof o);
    have = ok;

    memcpy(out, keep, BL_NET_LEN);

    return have;
}

static uint16_t bl_icmp_sum(const uint8_t *b, size_t n)
{
    uint32_t s = 0;

    for (size_t i = 0; i + 1 < n; i += 2)
        s += (uint32_t)(b[i] << 8 | b[i + 1]);

    if (n & 1)
        s += (uint32_t)(b[n - 1] << 8);

    while (s >> 16)
        s = (s & 0xffff) + (s >> 16);

    return (uint16_t)~s;
}

static double bl_ms_now(void)
{
    struct timespec t;

    clock_gettime(CLOCK_MONOTONIC, &t);

    return t.tv_sec * 1000.0 + t.tv_nsec / 1e6;
}

// pings the router once, ICMP if we're allowed, UDP if not
static double bl_gw_probe(int raw, int fd, struct in_addr gw, int seq)
{
    struct sockaddr_in to;
    memset(&to, 0, sizeof to);
    to.sin_family = AF_INET;
    to.sin_addr = gw;

    double t0 = bl_ms_now();

    if (raw)
    {
        uint8_t pk[16] = {8, 0, 0, 0, 0xB1, 0x2A, (uint8_t)(seq >> 8), (uint8_t)seq};
        uint16_t c = bl_icmp_sum(pk, sizeof pk);

        pk[2] = (uint8_t)(c >> 8);
        pk[3] = (uint8_t)c;

        if (sendto(fd, pk, sizeof pk, 0, (struct sockaddr *)&to, sizeof to) < 0)
            return -1;

        for (;;)
        {
            uint8_t r[256];
            ssize_t n = recv(fd, r, sizeof r, 0);

            if (n < 0)
                return -1;

            if (n < 28)
                continue;

            size_t hl = (size_t)(r[0] & 15) * 4;

            if ((size_t)n < hl + 8)
                continue;

            const uint8_t *ic = r + hl;

            if (ic[0] == 0 && ic[4] == 0xB1 && ic[5] == 0x2A && ic[6] == (uint8_t)(seq >> 8) && ic[7] == (uint8_t)seq)
                return bl_ms_now() - t0;

            if (bl_ms_now() - t0 > 1000)
                return -1;
        }
    }

    to.sin_port = htons((uint16_t)(33434 + seq % 64));

    if (connect(fd, (struct sockaddr *)&to, sizeof to) != 0)
        return -1;

    uint8_t x = 0;

    if (send(fd, &x, 1, 0) < 0)
        return errno == ECONNREFUSED ? bl_ms_now() - t0 : -1;

    uint8_t r[16];
    ssize_t n = recv(fd, r, sizeof r, 0);

    if (n < 0 && errno == ECONNREFUSED)
        return bl_ms_now() - t0;

    return -1;
}

// ethernet link speed; Wi-Fi reports a fake rate so it's skipped
static void bl_link_rate(void)
{
    if (!strncmp(ifname, "wlan", 4))
    {
        bl_link_mbps = 0xffff;
        return;
    }

    struct ifaddrs *ia = NULL;

    if (getifaddrs(&ia) != 0)
        return;

    for (struct ifaddrs *i = ia; i; i = i->ifa_next)
    {
        if (!i->ifa_addr || i->ifa_addr->sa_family != AF_LINK || !i->ifa_data || strcmp(i->ifa_name, ifname))
            continue;

        const struct if_data *d = (const struct if_data *)i->ifa_data;
        uint64_t mbps = (uint64_t)d->ifi_baudrate / 1000000u;

        bl_link_mbps = mbps && mbps < 0xffff ? (uint16_t)mbps : 0xffff;

        static uint64_t last = 1;

        if (mbps != last)
            dbg("[gw] %s link rate %llu Mbps (in errors %llu, out errors %llu)", ifname, (unsigned long long)mbps,
                (unsigned long long)d->ifi_ierrors, (unsigned long long)d->ifi_oerrors);

        last = mbps;
        break;
    }

    freeifaddrs(ia);
}

static void *bl_gw_thread(void *arg)
{
    (void)arg;

    int raw = -1;

    for (;;)
    {
        bl_link_rate();

        char b[512];
        memset(b, 0, sizeof b);

        struct in_addr gw;

        if (sceNetCtlGetInfo(BL_NC_ROUTE, b) == 0 && (b[sizeof b - 1] = 0, inet_pton(AF_INET, b, &gw) == 1))
        {
            if (raw < 0)
            {
                int t = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
                raw = t >= 0;

                if (t >= 0)
                    close(t);

                dbg("[gw] router ping by %s", raw ? "ICMP" : "UDP (closed port)");
            }

            int fd = raw ? socket(AF_INET, SOCK_RAW, IPPROTO_ICMP) : socket(AF_INET, SOCK_DGRAM, 0);

            if (fd >= 0)
            {
                struct timeval tv = {1, 0};
                setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

                double sum = 0;
                int got = 0;
                static int seq;

                for (int k = 0; k < 5; k++)
                {
                    double ms = bl_gw_probe(raw, fd, gw, ++seq);

                    if (ms >= 0)
                    {
                        sum += ms;
                        got++;
                    }

                    usleep(200000);
                }

                close(fd);

                if (got)
                {
                    double avg = sum / got;
                    bl_gw_rtt10 = (uint16_t)(avg * 10 > 65000 ? 65000 : avg * 10 + 0.5);
                    bl_gw_via = (uint8_t)(raw ? 1 : 2);
                }
                else if (!raw)
                {
                    bl_gw_via = 0;
                }

                bl_gw_loss = (uint8_t)((5 - got) * 20);

                static int said;

                if (!said++ || !got)
                    dbg("[gw] router %s: %d of 5 answered, avg %.1f ms", b, got, got ? sum / got : 0.0);
            }
        }

        sleep(20);
    }

    return NULL;
}

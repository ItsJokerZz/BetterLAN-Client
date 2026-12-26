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
#include "arp.h"
#include "log.h"
#include "net.h"

#ifndef SIOCAIFADDR
#define SIOCAIFADDR _IOW('i', 43, struct bl_aliasreq)
#endif

#define BL_AIFADDR_V _IOW('i', 43, struct bl_aliasreq_v)

struct bl_aliasreq
{
    char n[IFNAMSIZ];
    struct sockaddr_in addr, bcast, mask;
};

struct bl_aliasreq_v
{
    char n[IFNAMSIZ];
    struct sockaddr_in addr, bcast, mask;
    int vhid;
};

static void gratuitous_arp(void)
{
    if (!seg_self_be)
        return;

    uint8_t r[42];
    memset(r, 0, sizeof r);
    memset(r, 0xff, 6);
    memcpy(r + 6, local_mac, 6);
    r[12] = 0x08;
    r[13] = 0x06;

    uint8_t *a = r + 14;
    a[0] = 0;
    a[1] = 1;
    a[2] = 0x08;
    a[3] = 0x00;
    a[4] = 6;
    a[5] = 4;
    a[6] = 0;
    a[7] = 1;
    memcpy(a + 8, local_mac, 6);
    memcpy(a + 14, &seg_self_be, 4);
    memset(a + 18, 0, 6);
    memcpy(a + 24, &seg_self_be, 4);

    tunnel_send(r, 42);
}

int handle_arp(const uint8_t *f, int flen)
{
    if (f[12] != 0x08 || f[13] != 0x06)
        return 0;

    if (flen < 42)
        return 1;

    const uint8_t *a = f + 14;
    uint16_t op = (uint16_t)((a[6] << 8) | a[7]);
    const uint8_t *sha = a + 8;
    uint32_t spa, tpa;

    memcpy(&spa, a + 14, 4);
    memcpy(&tpa, a + 24, 4);

    if (op == 1 && tpa == seg_self_be)
    {
        uint8_t r[42];
        memset(r, 0, sizeof r);
        memcpy(r, sha, 6);
        memcpy(r + 6, local_mac, 6);
        r[12] = 0x08;
        r[13] = 0x06;

        uint8_t *ra = r + 14;
        ra[0] = 0;
        ra[1] = 1;
        ra[2] = 0x08;
        ra[3] = 0x00;
        ra[4] = 6;
        ra[5] = 4;
        ra[6] = 0;
        ra[7] = 2;
        memcpy(ra + 8, local_mac, 6);
        memcpy(ra + 14, &seg_self_be, 4);
        memcpy(ra + 18, sha, 6);
        memcpy(ra + 24, &spa, 4);

        tunnel_send(r, 42);

        static unsigned answered;

        if (answered < 3)
        {
            char t[INET_ADDRSTRLEN] = "?";
            inet_ntop(AF_INET, &spa, t, sizeof t);
            dbg("[arp] answered who-has us, told %s", t);
        }

        answered++;
    }

    return 1;
}

void *garp_thread(void *arg)
{
    (void)arg;

    while (!quit)
    {
        for (int i = 0; i < 2 && !quit; i++)
            sleep(1);

        if (link_up)
            gratuitous_arp();
    }

    return NULL;
}

static void fill_sin(struct sockaddr_in *s, const char *a)
{
    memset(s, 0, sizeof *s);
    s->sin_family = AF_INET;
    s->sin_len = sizeof *s;

    inet_pton(AF_INET, a, &s->sin_addr);
}

int add_ifalias(const char *ifn, const char *addr)
{
    int s = socket(AF_INET, SOCK_DGRAM, 0);

    if (s < 0)
        return -1;

    struct bl_aliasreq_v rq;
    memset(&rq, 0, sizeof rq);
    strncpy(rq.n, ifn, IFNAMSIZ - 1);
    fill_sin(&rq.addr, addr);
    fill_sin(&rq.mask, "255.255.0.0");
    fill_sin(&rq.bcast, "10.13.255.255");

    unsigned long tries[2] = {(unsigned long)SIOCAIFADDR, (unsigned long)BL_AIFADDR_V};
    int last = 0;

    for (int i = 0; i < 2; i++)
    {
        if (ioctl(s, tries[i], &rq) == 0)
        {
            dbg("[seg] alias %s added on %s", addr, ifn);

            close(s);

            return 0;
        }

        last = errno;
    }

    dbg("[seg] could not add alias %s errno=%d (peers may be unreachable for unicast)", addr, last);

    close(s);

    return -1;
}

static int remove_ifalias(int s, const char *ifn, uint32_t ip)
{
    struct ifreq rq;
    memset(&rq, 0, sizeof rq);
    strncpy(rq.ifr_name, ifn, IFNAMSIZ - 1);

    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_len = sizeof a;
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = ip;

    memcpy(&rq.ifr_addr, &a, sizeof a);

    return ioctl(s, SIOCDIFADDR, &rq);
}

// keeps the segment address on the adapter in use and off any other
void place_ifalias(void)
{
    struct ifaddrs *ifa;
    int s = socket(AF_INET, SOCK_DGRAM, 0), present = 0;

    if (s < 0)
        return;

    if (getifaddrs(&ifa))
    {
        close(s);
        return;
    }

    for (struct ifaddrs *p = ifa; p; p = p->ifa_next)
    {
        if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET || (p->ifa_flags & IFF_LOOPBACK) ||
            ((struct sockaddr_in *)p->ifa_addr)->sin_addr.s_addr != seg_self_be)
            continue;

        if (!strcmp(p->ifa_name, ifname))
            present = 1;
        else if (remove_ifalias(s, p->ifa_name, seg_self_be) < 0)
            dbg("[seg] could not take the alias off %s errno=%d", p->ifa_name, errno);
    }

    freeifaddrs(ifa);
    close(s);

    if (!present)
    {
        char t[INET_ADDRSTRLEN] = "?";

        inet_ntop(AF_INET, &seg_self_be, t, sizeof t);
        add_ifalias(ifname, t);
    }
}

int peer_alias(uint32_t ip, int add)
{
    int s = socket(AF_INET, SOCK_DGRAM, 0);

    if (s < 0)
        return -1;

    int rc;

    if (add)
    {
        struct bl_aliasreq_v rq;
        memset(&rq, 0, sizeof rq);
        strcpy(rq.n, "lo0");
        rq.addr.sin_len = sizeof rq.addr;
        rq.addr.sin_family = AF_INET;
        rq.addr.sin_addr.s_addr = ip;
        rq.bcast = rq.addr;
        fill_sin(&rq.mask, "255.255.255.255");

        rc = ioctl(s, BL_AIFADDR_V, &rq);

        if (rc < 0)
            rc = ioctl(s, SIOCAIFADDR, &rq);
    }
    else
        rc = remove_ifalias(s, "lo0", ip);

    if (rc < 0)
        dbg("[proxy] alias %s failed errno=%d", add ? "add" : "remove", errno);

    close(s);
    return rc;
}

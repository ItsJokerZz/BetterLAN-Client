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
#include "inject.h"
#include "notify.h"
#include "proxy.h"
#include "log.h"
#include "net.h"
#include "direct.h"
#include "discovery.h"
#include "capture.h"
#include "arp.h"
#include "logsend.h"

static int valid_udp_frame(const uint8_t *f, int n)
{
    if (n < 42 || f[12] != 8 || f[13] != 0 || (f[14] >> 4) != 4 || f[23] != 17)
        return 0;

    int h = (f[14] & 15) * 4, len = (f[16] << 8) | f[17];
    return h >= 20 && len >= h + 8 && 14 + len <= n && !(f[20] & 0x3f) && !f[21];
}

static int bl_announce_seen(const char *msg)
{
    static char last[161];
    static time_t last_at;
    time_t now = time(NULL);

    if (!strcmp(last, msg) && now - last_at < 30)
        return 1;

    snprintf(last, sizeof last, "%s", msg);

    last_at = now;

    return 0;
}

void *inject_thread(void *arg)
{
    (void)arg;

    static uint8_t dg[2 + MAX_FRAME];
    uint64_t handling = 0;

    while (link_up)
    {
        if (handling)
        {
            uint64_t took = mono_us() - handling;

            if (took > stall_inj_us)
                stall_inj_us = (unsigned long)took;
        }

        ssize_t dn = timed_recv(sock_fd, dg, sizeof dg, NULL, 0, &relay_queue);
        handling = mono_us();

        if (dn < 0)
        {
            if (errno == EINTR || errno == EMSGSIZE || errno == EAGAIN || errno == EWOULDBLOCK)
                continue;

            break;
        }

        if (dn < 2)
            continue;

        relay_heard = time(NULL);

        uint16_t flen = (uint16_t)((dg[0] << 8) | dg[1]);

        if (flen == 0)
            continue;

        if (flen == 6 || flen == 8)
        {
            bl_send_async(flen == 8 ? BL_SEND_KERNEL : dn >= 3 && dg[2] == 1 ? BL_SEND_PREVIOUS : BL_SEND_LOG);
            continue;
        }

        if (flen == BL_CTL_DIRECT)
        {
            direct_control(dg + 2, (size_t)dn - 2);
            continue;
        }

        if (flen == 3 || flen == 4)
        {
            size_t avail = (size_t)dn - 2;
            char msg[161];
            size_t k = avail < sizeof msg - 1 ? avail : sizeof msg - 1;

            memcpy(msg, dg + 2, k);
            msg[k] = 0;

            for (size_t i = 0; msg[i]; i++)
                if ((unsigned char)msg[i] < 0x20 || (unsigned char)msg[i] == 0x7f)
                    msg[i] = ' ';

            if (msg[0] && (flen == 3 || !bl_announce_seen(msg)))
                notify("%s", msg);

            if (flen == 4)
            {
                uint8_t ack[2] = {0, 5};
                pthread_mutex_lock(&tx_lock);

                if (sock_fd >= 0)
                    (void)!send(sock_fd, ack, sizeof ack, MSG_DONTWAIT | MSG_NOSIGNAL);

                pthread_mutex_unlock(&tx_lock);
            }

            continue;
        }

        if (flen < 14 || flen > MAX_FRAME || dn < (ssize_t)flen + 2)
            continue;

        frame_in(dg + 2, flen);
    }

    link_up = 0;

    return NULL;
}

void frame_in(const uint8_t *f, int flen)
{
    stat_rx_all++;

    uint16_t et = (uint16_t)((f[12] << 8) | f[13]);

    if (et == 0x88b5)
    {
        auto_receive(f, flen);
        return;
    }

    if (stat_rx_all <= 20)
    {
        int dp = -1, sp = -1;
        char who[INET_ADDRSTRLEN] = "";

        if (valid_udp_frame(f, flen))
        {
            int ihl = (f[14] & 0x0f) * 4;
            sp = (f[14 + ihl] << 8) | f[14 + ihl + 1];
            dp = (f[14 + ihl + 2] << 8) | f[14 + ihl + 3];
        }

        if (et == 0x0806 && flen >= 42)
        {
            uint32_t tpa;
            memcpy(&tpa, f + 14 + 24, 4);

            inet_ntop(AF_INET, &tpa, who, sizeof who);
        }

        dbg("[rx] relay->us type=0x%04x %s sport=%d dport=%d len=%u %s", et,
            et == 0x0806   ? "ARP who-has"
            : et == 0x0800 ? "IPv4"
                           : "?",
            sp, dp, flen, who);
    }

    if (et == 0x0806)
    {
        handle_arp(f, flen);
        return;
    }

    if (valid_udp_frame(f, flen))
    {
        int ihl = (f[14] & 0x0f) * 4;
        int dp = (f[14 + ihl + 2] << 8) | f[14 + ihl + 3];

        if (mark_seen(rx_seen, &n_rxseen, dp))
            dbg("[rx] NEW udp dport %d from relay (peer sends here)", dp);
    }

    tunnel_to_local(f, flen);
}

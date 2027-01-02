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
#include "homenet.h"
#include "discovery.h"
#include "proxy.h"
#include "log.h"

// many homes use the same addresses, so another player's console can have one that belongs to our own
// network too. games hand that address out and join it, and it only reaches them if we stand in for it.
// that would cut off whatever has it in this house, so we ask first: a console looks for an address
// before it sends there, and when nobody answers, sending fails

#define HOME_ADDRESSES 64
#define HOME_ASKS      12
#define HOME_FAILS     3
#define HOME_AGAIN     300
#define HOME_RELAY     5

struct home_address
{
    uint32_t ip;
    int fd;
    int asks, fails;
    int unused;
    time_t done;
};

static struct home_address home[HOME_ADDRESSES];
static uint32_t home_self;
static pthread_mutex_t home_lock = PTHREAD_MUTEX_INITIALIZER;

int home_range(uint32_t ip)
{
    return primary_mask_be && (ip & primary_mask_be) == (primary_ip_be & primary_mask_be);
}

// 1 if nothing in this house uses the address, 0 if something does, -1 while we're still asking
int home_unused(uint32_t ip)
{
    int unused = -1;

    pthread_mutex_lock(&home_lock);

    for (unsigned i = 0; i < HOME_ADDRESSES && home_self == primary_ip_be; i++)
        if (home[i].ip == ip && home[i].done)
            unused = home[i].unused;

    pthread_mutex_unlock(&home_lock);

    return unused;
}

static void home_hang_up(struct home_address *h)
{
    if (h->fd >= 0)
        close(h->fd);

    h->fd = -1;
}

static void home_forget(struct home_address *h)
{
    if (h->ip)
        home_hang_up(h);

    memset(h, 0, sizeof *h);
    h->fd = -1;
}

static void home_decide(struct home_address *h, int unused)
{
    char a[INET_ADDRSTRLEN];

    if (!h->done || h->unused != unused)
        dbg("[home] a player's address %s is in our own range; %s", inet_ntop(AF_INET, &h->ip, a, sizeof a),
            unused ? "nothing here uses it, so we can stand in for it"
                   : "something here uses it, so we leave it alone");

    h->unused = unused;
    h->done = time(NULL);
    h->asks = h->fails = 0;
    home_hang_up(h);
}

static void home_ask(struct home_address *h)
{
    // nobody answers while our own network is down either, so that says nothing. the relay talks to us
    // every few seconds when it's up
    if (time(NULL) - relay_heard > HOME_RELAY)
    {
        h->asks = h->fails = 0;
        return;
    }

    h->asks++;

    if (h->fd < 0)
    {
        struct sockaddr_in to;
        memset(&to, 0, sizeof to);
        to.sin_len = sizeof to;
        to.sin_family = AF_INET;
        to.sin_addr.s_addr = h->ip;
        to.sin_port = htons(9);

        h->fd = socket(AF_INET, SOCK_DGRAM, 0);

        if (h->fd >= 0 && connect(h->fd, (struct sockaddr *)&to, sizeof to) < 0)
            home_hang_up(h);
    }

    if (h->fd >= 0 && send(h->fd, "", 0, MSG_DONTWAIT) < 0)
    {
        if (errno == EHOSTDOWN || errno == EHOSTUNREACH)
            h->fails++;
        else if (errno == ECONNREFUSED)
            h->asks = HOME_ASKS;
    }

    if (h->fails >= HOME_FAILS)
        home_decide(h, 1);
    else if (h->asks >= HOME_ASKS)
        home_decide(h, 0);
}

// called about once a second: asks once about every player's address that is in our range
void home_check(void)
{
    uint32_t want[AUTO_PEERS];
    unsigned n = 0;
    time_t now = time(NULL);

    pthread_mutex_lock(&auto_lock);

    for (unsigned i = 0; i < AUTO_PEERS; i++)
    {
        uint32_t ip = auto_peers[i].lan_ip;
        int listed = 0;

        for (unsigned j = 0; j < n && !listed; j++)
            listed = want[j] == ip;

        if (!listed && auto_peers[i].seen && now - auto_peers[i].seen <= AUTO_TTL && ip && ip != primary_ip_be &&
            home_range(ip))
            want[n++] = ip;
    }

    pthread_mutex_unlock(&auto_lock);
    pthread_mutex_lock(&home_lock);

    int moved = home_self != primary_ip_be;
    home_self = primary_ip_be;

    for (unsigned i = 0; i < HOME_ADDRESSES; i++)
    {
        int keep = !moved && home[i].done && now - home[i].done <= HOME_AGAIN;

        for (unsigned j = 0; j < n && !moved && !keep; j++)
            keep = home[i].ip == want[j];

        if (!keep)
            home_forget(&home[i]);
    }

    for (unsigned j = 0; j < n; j++)
    {
        struct home_address *h = NULL, *spare = NULL;

        for (unsigned i = 0; i < HOME_ADDRESSES && !h; i++)
        {
            int wanted = 0;

            for (unsigned k = 0; k < n && !wanted; k++)
                wanted = home[i].ip == want[k];

            if (home[i].ip == want[j])
                h = &home[i];
            else if (!wanted && (!spare || home[i].done < spare->done))
                spare = &home[i];
        }

        if (!h)
        {
            h = spare;
            home_forget(h);
            h->ip = want[j];
        }

        // while we stand in for it, asking would only reach ourselves
        if ((!h->done || now - h->done > HOME_AGAIN) && !proxy_stands_in(h->ip))
            home_ask(h);
    }

    pthread_mutex_unlock(&home_lock);
}

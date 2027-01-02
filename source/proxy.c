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
#include "proxy.h"
#include "log.h"
#include "net.h"
#include "discovery.h"
#include "arp.h"
#include "direct.h"
#include "homenet.h"

#define BL_ECHO_SLOTS 256
#define BL_ECHO_SECS  2

#define LAN_HEARD 30
#define LAN_WAIT  10

struct bl_echo
{
    uint32_t hash;
    uint16_t port;
    time_t at;
};

// who we hear broadcasting on the home network, [0] broadcast and [1] multicast
struct lan_talker
{
    uint32_t ip;
    time_t heard[2];
    time_t waiting[2];
};

struct udp_proxy proxies[MAX_PROXIES];
int n_proxies = 0;
pthread_mutex_t proxy_lock = PTHREAD_MUTEX_INITIALIZER;

struct client_binding clients[256];
unsigned client_next = 0;

static struct bl_echo bl_echoes[BL_ECHO_SLOTS];
static unsigned bl_echo_next;
static pthread_mutex_t bl_echo_lock = PTHREAD_MUTEX_INITIALIZER;

// which address our game knows a console by, kept for as long as we stand in for it
struct known_as
{
    uint8_t mac[6];
    uint32_t lan;
    int at_home;
};

static struct known_as known[AUTO_PEERS];
static unsigned known_next;

static struct lan_talker lan_talkers[AUTO_PEERS];
static pthread_mutex_t lan_lock = PTHREAD_MUTEX_INITIALIZER;

// finds or creates the local socket that stands in for a peer's ip:port
static int proxy_get(uint32_t ip, uint16_t port, const uint8_t *mac)
{
    pthread_mutex_lock(&proxy_lock);

    int has_alias = 0;

    for (int i = 0; i < n_proxies; i++)
    {
        if (proxies[i].ip != ip)
            continue;

        has_alias = 1;

        if (memcmp(proxies[i].mac, mac, 6))
        {
            pthread_mutex_unlock(&proxy_lock);
            return -1;
        }

        if (proxies[i].port == port)
        {
            pthread_mutex_unlock(&proxy_lock);
            return i;
        }
    }

    if (n_proxies == MAX_PROXIES || ip == seg_self_be || !port || (mac[0] & 1) || !auto_proxy_port_ok(mac, port))
    {
        pthread_mutex_unlock(&proxy_lock);
        return -1;
    }

    pthread_mutex_unlock(&proxy_lock);

    int added_alias = 0;

    if (!has_alias)
    {
        if (peer_alias(ip, 1) < 0)
            return -1;

        added_alias = 1;
    }

    int s = socket(AF_INET, SOCK_DGRAM, 0), one = 1;

    if (s < 0)
        goto fail;

    if (s >= FD_SETSIZE)
    {
        close(s);
        goto fail;
    }

    tune_udp(s);
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);

    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_len = sizeof a;
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = ip;
    a.sin_port = htons(port);

    if (bind(s, (struct sockaddr *)&a, sizeof a) < 0)
    {
        dbg("[proxy] bind %s:%u failed errno=%d", inet_ntoa(a.sin_addr), port, errno);

        close(s);
        goto fail;
    }

    fcntl(s, F_SETFL, O_NONBLOCK);
    pthread_mutex_lock(&proxy_lock);

    for (int j = 0; j < n_proxies; j++)
        if (proxies[j].ip == ip && proxies[j].port == port)
        {
            pthread_mutex_unlock(&proxy_lock);

            close(s);

            return j;
        }
    if (n_proxies == MAX_PROXIES)
    {
        pthread_mutex_unlock(&proxy_lock);

        close(s);
        goto fail;
    }

    int i = n_proxies++;

    proxies[i].fd = s;
    proxies[i].ip = ip;
    proxies[i].port = port;
    memcpy(proxies[i].mac, mac, 6);

    pthread_mutex_unlock(&proxy_lock);

    dbg("[proxy] forwarding peer %s:%u", inet_ntoa(a.sin_addr), port);

    return i;

fail:

    if (added_alias)
    {
        pthread_mutex_lock(&proxy_lock);

        int used = 0;

        for (int j = 0; j < n_proxies && !used; j++)
            used = proxies[j].ip == ip;

        if (!used)
            peer_alias(ip, 0);

        pthread_mutex_unlock(&proxy_lock);
    }

    return -1;
}

static uint32_t bl_echo_hash(const uint8_t *p, int n)
{
    uint32_t h = 2166136261u;

    for (int i = 0; i < n; i++)
    {
        h ^= p[i];
        h *= 16777619u;
    }

    return h;
}

void bl_echo_note(const uint8_t *p, int n, uint16_t port)
{
    uint32_t h = bl_echo_hash(p, n);
    pthread_mutex_lock(&bl_echo_lock);

    bl_echoes[bl_echo_next % BL_ECHO_SLOTS].hash = h;
    bl_echoes[bl_echo_next % BL_ECHO_SLOTS].port = port;
    bl_echoes[bl_echo_next % BL_ECHO_SLOTS].at = time(NULL);

    bl_echo_next++;
    pthread_mutex_unlock(&bl_echo_lock);
}

// true if this is a packet we just sent or passed on, so we don't pass on our own echo
int bl_echo_seen(const uint8_t *p, int n, uint16_t port)
{
    uint32_t h = bl_echo_hash(p, n);
    time_t now = time(NULL);
    int hit = 0;

    pthread_mutex_lock(&bl_echo_lock);

    for (unsigned i = 0; i < BL_ECHO_SLOTS && !hit; i++)
        if (bl_echoes[i].hash == h && bl_echoes[i].port == port && now - bl_echoes[i].at <= BL_ECHO_SECS)
            hit = 1;

    pthread_mutex_unlock(&bl_echo_lock);
    return hit;
}

static struct lan_talker *lan_talker_locked(uint32_t ip)
{
    struct lan_talker *oldest = &lan_talkers[0];
    time_t age = 0;

    for (unsigned i = 0; i < AUTO_PEERS; i++)
    {
        struct lan_talker *t = &lan_talkers[i];
        time_t last = 0;

        if (t->ip == ip)
            return t;

        for (int k = 0; k < 2; k++)
        {
            if (t->heard[k] > last)
                last = t->heard[k];

            if (t->waiting[k] > last)
                last = t->waiting[k];
        }

        if (!i || last < age)
        {
            oldest = t;
            age = last;
        }
    }

    memset(oldest, 0, sizeof *oldest);
    oldest->ip = ip;

    return oldest;
}

// notes a broadcast that reached us over the home network itself
void lan_heard(uint32_t ip, int group)
{
    pthread_mutex_lock(&lan_lock);

    struct lan_talker *t = lan_talker_locked(ip);

    t->heard[!!group] = time(NULL);
    t->waiting[!!group] = 0;

    pthread_mutex_unlock(&lan_lock);
}

// true if our game gets this console's broadcasts from the home network already. handing it ours as well
// shows that console twice in any game, and since ours go out on the network too, back to the console
// they came from, which then finds itself. a console we share a network with but never hear (some routers
// keep wireless clients apart) is passed on as usual after LAN_WAIT
static int lan_carries(const uint8_t *mac, int group)
{
    uint32_t ip = auto_peer_lan(mac);

    if (!ip || !direct_on_lan(mac))
        return 0;

    time_t now = time(NULL);
    pthread_mutex_lock(&lan_lock);

    struct lan_talker *t = lan_talker_locked(ip);
    int k = !!group, yes = t->heard[k] && now - t->heard[k] <= LAN_HEARD;

    if (!yes)
    {
        if (!t->waiting[k])
            t->waiting[k] = now;

        yes = now - t->waiting[k] < LAN_WAIT;
    }

    pthread_mutex_unlock(&lan_lock);

    return yes;
}

int proxy_stands_in(uint32_t ip)
{
    int yes = 0;

    pthread_mutex_lock(&proxy_lock);

    for (int i = 0; i < n_proxies && !yes; i++)
        yes = proxies[i].ip == ip;

    pthread_mutex_unlock(&proxy_lock);

    return yes;
}

// whether our game knows this console by its home address, the one games tell each other to join.
// 0 means by its 10.13 address, -1 that we can't tell yet. the answer may not change while we stand in
// for the console, or a match with it would break off
static int proxy_at_home(const uint8_t *mac, uint32_t lan)
{
    if (!lan || lan == primary_ip_be || lan == seg_self_be)
        return 0;

    int busy = 0, taken = 0, at_home = -1;

    pthread_mutex_lock(&proxy_lock);

    for (int i = 0; i < n_proxies; i++)
        if (!memcmp(proxies[i].mac, mac, 6))
            busy = 1;
        else if (proxies[i].ip == lan)
            taken = 1;

    for (unsigned i = 0; i < AUTO_PEERS && busy; i++)
        if (known[i].lan == lan && !memcmp(known[i].mac, mac, 6))
            at_home = known[i].at_home;

    pthread_mutex_unlock(&proxy_lock);

    // another player has the same address and came first
    if (taken)
        at_home = 0;
    else if (at_home >= 0)
        return at_home;
    else if (!home_range(lan))
        at_home = 1;
    else
        at_home = direct_on_lan(mac) ? 0 : home_unused(lan);

    if (at_home < 0)
        return -1;

    pthread_mutex_lock(&proxy_lock);

    struct known_as *k = NULL;

    for (unsigned i = 0; i < AUTO_PEERS && !k; i++)
        if (known[i].lan && !memcmp(known[i].mac, mac, 6))
            k = &known[i];

    if (!k)
        k = &known[known_next++ % AUTO_PEERS];

    memcpy(k->mac, mac, 6);
    k->lan = lan;
    k->at_home = at_home;

    pthread_mutex_unlock(&proxy_lock);

    return at_home;
}

void proxy_cleanup(void)
{
    pthread_mutex_lock(&proxy_lock);

    for (int i = 0; i < n_proxies; i++)
    {
        close(proxies[i].fd);

        int first = 1;

        for (int j = 0; j < i; j++)
            if (proxies[j].ip == proxies[i].ip)
                first = 0;

        if (first)
            peer_alias(proxies[i].ip, 0);
    }

    n_proxies = 0;
    memset(clients, 0, sizeof clients);
    client_next = 0;
    pthread_mutex_unlock(&proxy_lock);
}

// drops every proxy flagged in drop[], fixing up client bindings and
// releasing arp aliases no remaining proxy still needs; proxy_lock held
static void proxy_drop(const int *drop, const char *reason)
{
    int moved[MAX_PROXIES], kept = 0, released = 0;
    uint32_t dropped[MAX_PROXIES];

    for (int i = 0; i < n_proxies; i++)
    {
        if (drop[i])
        {
            char a[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &proxies[i].ip, a, sizeof a);
            dbg("[proxy] released peer %s:%u; %s", a, proxies[i].port, reason);
            close(proxies[i].fd);
            dropped[released++] = proxies[i].ip;
            moved[i] = -1;
        }
        else
        {
            moved[i] = kept;
            proxies[kept++] = proxies[i];
        }
    }

    if (!released)
        return;

    for (int j = 0; j < 256; j++)
    {
        if (!clients[j].ip || clients[j].proxy < 0 || clients[j].proxy >= n_proxies)
            continue;

        if (moved[clients[j].proxy] < 0)
            memset(&clients[j], 0, sizeof clients[j]);
        else
            clients[j].proxy = moved[clients[j].proxy];
    }

    n_proxies = kept;

    for (int r = 0; r < released; r++)
    {
        int still = 0;

        for (int i = 0; i < n_proxies && !still; i++)
            still = proxies[i].ip == dropped[r];

        for (int q = 0; q < r && !still; q++)
            still = dropped[q] == dropped[r];

        if (!still)
            peer_alias(dropped[r], 0);
    }
}

void proxy_release_ports(const struct auto_endpoints *gone)
{
    pthread_mutex_lock(&proxy_lock);

    int drop[MAX_PROXIES];

    for (int i = 0; i < n_proxies; i++)
        drop[i] = auto_has_port(gone, proxies[i].port);

    proxy_drop(drop, "this console's game let that port go and may bind it again");

    pthread_mutex_unlock(&proxy_lock);
}

// drops stand-ins for one peer that no longer apply: ep is the peer's
// current advertised ports (NULL if the peer left entirely) and lan_ip its
// current LAN address, so a port it stopped advertising or an address it no
// longer uses is freed instead of sitting on the table forever
void proxy_release_peer(const uint8_t *mac, const struct auto_endpoints *ep, uint32_t lan_ip)
{
    uint32_t alias_ip = htonl(0x0a0d0000u | seg_host_from_mac(mac));

    pthread_mutex_lock(&proxy_lock);

    int drop[MAX_PROXIES];

    for (int i = 0; i < n_proxies; i++)
        drop[i] = !memcmp(proxies[i].mac, mac, 6) &&
                  (!ep || !auto_has_port(ep, proxies[i].port) || (proxies[i].ip != alias_ip && proxies[i].ip != lan_ip));

    proxy_drop(drop, ep ? "peer stopped advertising that port or address" : "peer is gone");

    pthread_mutex_unlock(&proxy_lock);
}

// unwraps a frame from another console and hands it to our game
void tunnel_to_local(const uint8_t *fr, int flen)
{
    if (flen < 42)
        return;

    if (fr[12] != 0x08 || fr[13] != 0x00)
        return;

    const uint8_t *ip = fr + 14;

    if ((ip[0] >> 4) != 4)
        return;

    int ihl = (ip[0] & 0x0f) * 4, iplen = (ip[2] << 8) | ip[3];

    if (ihl < 20 || iplen < ihl + 8 || 14 + iplen > flen || ip[9] != 17 || (ip[6] & 0x3f) || ip[7])
        return;

    const uint8_t *udp = ip + ihl;
    int dport = (udp[2] << 8) | udp[3];
    int match = !memcmp(fr, local_mac, 6) || auto_allowed((uint16_t)dport);

    if (!match)
        return;

    int udplen = (udp[4] << 8) | udp[5];

    if (udplen < 8)
        return;

    int plen = udplen - 8;

    if (plen < 0 || ihl + udplen > iplen)
        return;

    const uint8_t *pl = udp + 8;

    // the address our game last used to reach this console from that port, if it has. such a port is
    // ours even when the game only just opened it and the next scan hasn't found it yet
    uint32_t asked = 0;

    pthread_mutex_lock(&proxy_lock);

    for (unsigned k = 0; k < 256; k++)
    {
        int j = (int)((client_next - 1 - k) % 256);

        if (clients[j].ip && clients[j].port == dport && clients[j].proxy >= 0 && clients[j].proxy < n_proxies &&
            !memcmp(proxies[clients[j].proxy].mac, fr + 6, 6))
        {
            asked = proxies[clients[j].proxy].ip;
            break;
        }
    }
    pthread_mutex_unlock(&proxy_lock);

    uint16_t lport = asked ? (uint16_t)dport : auto_translate_port(fr + 6, (uint16_t)dport);

    if (!lport)
        return;

    if (lport != dport)
    {
        static uint16_t said_from, said_to;

        if (said_from != dport || said_to != lport)
        {
            said_from = (uint16_t)dport;
            said_to = lport;
            dbg("[inj] peer game is on UDP %d, ours on %u: delivering there", dport, lport);
        }
    }

    // it's talking to our game, which makes it active before proxy_get() asks. games often search and
    // join from a port picked at random, and waiting for a first delivery would refuse that one forever
    auto_peer_active(fr + 6);

    uint32_t odst;
    memcpy(&odst, ip + 16, 4);

    int group = IN_MULTICAST(ntohl(odst));
    int bcast = odst == htonl(INADDR_BROADCAST) || odst == primary_broadcast_be || odst == htonl(0x0a0dffffu);

    if ((group || bcast) && lport == dport && lan_carries(fr + 6, group))
    {
        static int said;

        if (!said)
        {
            char m[24];

            said = 1;
            dbg("[inj] %s is on this network: our game hears its broadcasts there, so they aren't repeated",
                macstr(fr + 6, m));
        }

        return;
    }

    struct sockaddr_in to;
    bzero(&to, sizeof to);
    to.sin_family = AF_INET;
    to.sin_len = sizeof to;
    to.sin_addr.s_addr = primary_ip_be;

    uint32_t peer = htonl(0x0a0d0000u | seg_host_from_mac(fr + 6));

    if (asked)
        peer = asked;
    else
    {
        uint32_t lan = auto_peer_lan(fr + 6);
        int at_home = proxy_at_home(fr + 6, lan);

        // showing it at one address now and another in a few seconds would look like two consoles
        if (at_home < 0)
            return;

        if (at_home)
            peer = lan;
    }

    uint16_t sport = (uint16_t)((udp[0] << 8) | udp[1]);
    int pi = proxy_get(peer, sport, fr + 6);

    if (pi < 0)
    {
        static uint16_t said[32];
        static unsigned nsaid;
        unsigned n = nsaid;

        for (unsigned k = 0; k < n; k++)
            if (said[k] == sport)
                return;

        if (n < sizeof said / sizeof said[0])
        {
            char m[24];

            said[n] = sport;
            nsaid = n + 1;
            dbg("[inj] not delivered: %s sent from UDP %u to %d, and we can't stand in for that port yet",
                macstr(fr + 6, m), sport, dport);
        }

        return;
    }

    to.sin_port = htons(lport);

    pthread_mutex_lock(&proxy_lock);

    if (group)
        to.sin_addr.s_addr = odst;
    else if (bcast)
        to.sin_addr.s_addr = primary_broadcast_be ? primary_broadcast_be : odst;
    else
        for (unsigned k = 0; k < 256; k++)
        {
            int j = (int)((client_next - 1 - k) % 256);

            if (clients[j].port == dport && clients[j].proxy == pi)
            {
                to.sin_addr.s_addr = clients[j].ip;
                break;
            }
        }
    int fd = proxies[pi].fd;

    for (int j = 0; j < n_proxies; j++)
        if (to.sin_addr.s_addr == proxies[j].ip)
        {
            to.sin_addr.s_addr = primary_ip_be;
            break;
        }
    pthread_mutex_unlock(&proxy_lock);

    if (group)
    {
        struct in_addr ifa;
        ifa.s_addr = primary_ip_be;

        // a multicast with no hops left reaches our game and stays off the network
        unsigned char loop = 1, hops = 0;

        setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &ifa, sizeof ifa);
        setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof loop);
        setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &hops, sizeof hops);
    }
    else if (bcast)
    {
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof one);
    }

    if (sendto(fd, pl, (size_t)plen, 0, (struct sockaddr *)&to, sizeof to) == plen)
    {
        stat_inj++;
        bl_echo_note(pl, plen, (uint16_t)dport);

        if (stat_inj <= 10)
        {
            char d[INET_ADDRSTRLEN], o[INET_ADDRSTRLEN];
            uint32_t orig;

            memcpy(&orig, ip + 16, 4);

            inet_ntop(AF_INET, &to.sin_addr.s_addr, d, sizeof d);
            inet_ntop(AF_INET, &orig, o, sizeof o);

            dbg("[inj] peer UDP -> %s:%d, %d bytes (peer sent it to %s)", d, dport, plen, o);
        }
    }
    else
    {
        stat_inj_drop++;

        if (stat_inj_drop <= 5)
            dbg("[inj] proxy delivery port %d failed errno=%d", dport, errno);
    }
}

// opens proxies for known peers before the game needs them
void proxy_prebind_peers(void)
{
    struct
    {
        uint8_t mac[6];
        uint16_t ports[AUTO_PORTS];
        unsigned np;
        uint32_t lan_ip;
    } want[AUTO_PEERS];

    unsigned nwant = 0;
    time_t now = time(NULL);
    struct auto_endpoints held;

    pthread_mutex_lock(&auto_lock);
    held = auto_local;

    for (unsigned i = 0; i < AUTO_PEERS && nwant < AUTO_PEERS; i++)
    {
        if (!auto_peers[i].seen || now - auto_peers[i].seen > AUTO_TTL || !auto_peers[i].ep.np)
            continue;

        memcpy(want[nwant].mac, auto_peers[i].mac, 6);
        want[nwant].np = auto_peers[i].ep.np;
        memcpy(want[nwant].ports, auto_peers[i].ep.ports, sizeof want[nwant].ports);
        want[nwant].lan_ip = auto_peers[i].lan_ip;

        nwant++;
    }

    pthread_mutex_unlock(&auto_lock);

    pthread_mutex_lock(&proxy_lock);

    int room = n_proxies < MAX_PROXIES - 16;
    pthread_mutex_unlock(&proxy_lock);

    if (!room)
    {
        static int said;

        if (!said)
        {
            said = 1;
            dbg("[proxy] proxy table nearly full; not pre-binding any more peer ports");
        }

        return;
    }

    unsigned bound = 0, refused = 0;

    for (unsigned i = 0; i < nwant; i++)
    {
        uint32_t ip = htonl(0x0a0d0000u | seg_host_from_mac(want[i].mac));

        if (ip == seg_self_be)
            continue;

        int same_mode = held.np && want[i].np;

        if (!same_mode)
            continue;

        for (unsigned j = 0; j < want[i].np; j++)
        {
            if (proxy_get(ip, want[i].ports[j], want[i].mac) >= 0)
                bound++;
            else
                refused++;
        }

        uint32_t lan = want[i].lan_ip;

        if (proxy_at_home(want[i].mac, lan) != 1)
            continue;

        for (unsigned j = 0; j < want[i].np; j++)
        {
            if (proxy_get(lan, want[i].ports[j], want[i].mac) >= 0)
                bound++;
            else
                refused++;
        }
    }

    static unsigned last_peers = 0xffffu, last_bound = 0xffffu, last_refused = 0xffffu;

    if (nwant != last_peers || bound != last_bound || refused != last_refused)
    {
        dbg("[proxy] %u peer(s) advertising ports; %u alias port(s) bound, %u refused", nwant, bound, refused);
        last_peers = nwant;
        last_bound = bound;
        last_refused = refused;
    }
}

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
#include "discovery.h"
#include "proxy.h"
#include "log.h"
#include "net.h"

#define AUTO_SOCKETS 512
#define AUTO_ADDRS   (2 + AUTO_GROUPS)

struct auto_peer auto_peers[AUTO_PEERS];
struct auto_endpoints auto_local, auto_wanted;
static struct auto_endpoints auto_joined;
static struct auto_endpoints auto_ever;
pthread_mutex_t auto_lock = PTHREAD_MUTEX_INITIALIZER;

struct auto_watch auto_watches[AUTO_WATCHES];
unsigned auto_nwatch;

char auto_owner[AUTO_PORTS][AUTO_TITLE];
static uint16_t auto_quiet[AUTO_PORTS];
static unsigned auto_nquiet;

static int auto_scan_failed;
static unsigned auto_scan_gen;
static int auto_scan_pid;

// when the game's ports last changed, and whether they've stayed put for AUTO_SETTLE since
static time_t auto_changed_at;
static int auto_settled;

static struct auto_endpoints auto_scanned;
static char auto_scanned_owner[AUTO_PORTS][AUTO_TITLE];
static int auto_scanned_ok;

static void auto_port_add(struct auto_endpoints *e, uint16_t p)
{
    if (!p || p == RELAY_PORT || p == CONTROL_PORT || p == 9032)
        return;

    for (unsigned i = 0; i < e->np; i++)
        if (e->ports[i] == p)
            return;

    if (e->np < AUTO_PORTS)
        e->ports[e->np++] = p;
}

static void auto_group_add(struct auto_endpoints *e, uint32_t g)
{
    if (!IN_MULTICAST(ntohl(g)) || (ntohl(g) & 0xffffff00u) == 0xe0000000u)
        return;

    for (unsigned i = 0; i < e->ng; i++)
        if (e->groups[i] == g)
            return;

    if (e->ng < AUTO_GROUPS)
        e->groups[e->ng++] = g;
}

int auto_has_port(const struct auto_endpoints *e, uint16_t p)
{
    for (unsigned i = 0; i < e->np; i++)
        if (e->ports[i] == p)
            return 1;

    return 0;
}

static int auto_game_pid(int pid, char *title)
{
    uint8_t info[1024] = {0};

    if (pid <= 0 || pid == getpid() || sceKernelGetAppInfo(pid, info) != 0)
        return 0;

    if (memcmp(info + 16, "CUSA", 4) && memcmp(info + 16, "PPSA", 4))
        return 0;

    if (title)
    {
        memcpy(title, info + 16, AUTO_TITLE - 1);
        title[AUTO_TITLE - 1] = 0;

        for (unsigned i = 0; i < AUTO_TITLE - 1; i++)
            if (title[i] < 0x20 || title[i] > 0x7e)
            {
                title[i] = 0;
                break;
            }
    }

    return 1;
}

static int auto_read_local(struct auto_endpoints *e, char owner[][AUTO_TITLE])
{
    static uint8_t records[AUTO_SOCKETS * 160];

    auto_scan_pid = 0;

    int n = sceNetGetSockInfo(-1, records, AUTO_SOCKETS, 7);

    if (n < 0 || n > AUTO_SOCKETS)
        return -1;

    memset(e, 0, sizeof *e);

    for (int i = 0; i < n; i++)
    {
        const uint8_t *r = records + i * 160;
        int pid, sfd;
        uint16_t port;
        uint32_t addr;

        memcpy(&pid, r + 32, 4);
        memcpy(&sfd, r + 36, 4);
        memcpy(&addr, r + 52, 4);
        memcpy(&port, r + 60, 2);

        if (!memcmp(r, "GoldHEN", 7))
            continue;

        char title[AUTO_TITLE] = {0};

        if (!auto_game_pid(pid, title))
            continue;

        if (r[40] != SOCK_DGRAM || (ntohl(addr) >> 24) == 127)
            continue;

        unsigned before = e->np;
        auto_port_add(e, ntohs(port));

        if (e->np > before)
        {
            memcpy(owner[e->np - 1], title, sizeof title);
            auto_scan_pid = pid;
        }
    }

    int mib[] = {CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_IFMALIST, 0};
    uint8_t buf[16384];
    size_t size = sizeof buf;

    if (sysctl(mib, 6, buf, &size, NULL, 0) != 0)
        return 0;

    unsigned index = if_nametoindex(ifname);

    for (size_t off = 0; off + sizeof(struct ifma_msghdr) <= size;)
    {
        struct ifma_msghdr h;
        memcpy(&h, buf + off, sizeof h);

        if (h.ifmam_msglen < sizeof h || h.ifmam_msglen > size - off)
            break;

        size_t pos = off + sizeof h, end = off + h.ifmam_msglen;

        if (h.ifmam_index == index)
            for (int a = 0; a < RTAX_MAX; a++)
            {
                if (!(h.ifmam_addrs & (1 << a)))
                    continue;

                if (pos + 2 > end)
                    break;

                unsigned len = buf[pos], family = buf[pos + 1];
                size_t step = len ? (len + sizeof(long) - 1) & ~(sizeof(long) - 1) : sizeof(long);

                if (step > end - pos)
                    break;

                if (family == AF_INET && len >= sizeof(struct sockaddr_in))
                {
                    uint32_t g;
                    memcpy(&g, buf + pos + 4, 4);

                    int ours = 0;

                    for (unsigned j = 0; j < auto_joined.ng; j++)
                        if (auto_joined.groups[j] == g)
                            ours = 1;

                    if (!ours)
                        auto_group_add(e, g);
                }

                pos += step;
            }
        off = end;
    }

    return 0;
}

// maps the port a peer's game sent to onto the port our game is actually using
uint16_t auto_translate_port(const uint8_t *mac, uint16_t port)
{
    uint16_t out = 0;
    unsigned spare = 0;
    int shared = 0;
    time_t now = time(NULL);

    pthread_mutex_lock(&auto_lock);

    if (auto_has_port(&auto_local, port))
    {
        pthread_mutex_unlock(&auto_lock);
        return port;
    }

    for (unsigned i = 0; i < AUTO_PEERS; i++)
    {
        if (!auto_peers[i].seen || now - auto_peers[i].seen > AUTO_TTL || memcmp(auto_peers[i].mac, mac, 6))
            continue;

        if (!auto_has_port(&auto_peers[i].ep, port))
            break;

        for (unsigned j = 0; j < auto_local.np; j++)
        {
            if (!auto_has_port(&auto_peers[i].ep, auto_local.ports[j]))
            {
                out = auto_local.ports[j];
                spare++;
            }
            else
            {
                shared = 1;
            }
        }

        break;
    }

    pthread_mutex_unlock(&auto_lock);

    return shared && spare == 1 ? out : 0;
}

void auto_peer_active(const uint8_t *mac)
{
    time_t now = time(NULL);
    pthread_mutex_lock(&auto_lock);

    for (unsigned i = 0; i < AUTO_PEERS; i++)
        if (auto_peers[i].seen && !memcmp(auto_peers[i].mac, mac, 6))
        {
            auto_peers[i].active = now;
            break;
        }
    pthread_mutex_unlock(&auto_lock);
}

int auto_proxy_port_ok(const uint8_t *mac, uint16_t port)
{
    time_t now = time(NULL);
    pthread_mutex_lock(&auto_lock);

    int ok = auto_has_port(&auto_local, port);

    if (!ok && auto_settled && !auto_has_port(&auto_ever, port))
        for (unsigned i = 0; i < AUTO_PEERS; i++)
            if (auto_peers[i].seen && !memcmp(auto_peers[i].mac, mac, 6))
            {
                ok = auto_peers[i].active && now - auto_peers[i].active <= AUTO_TTL * 2;
                break;
            }
    pthread_mutex_unlock(&auto_lock);
    return ok;
}

uint32_t auto_peer_lan(const uint8_t *mac)
{
    uint32_t ip = 0;
    time_t now = time(NULL);

    pthread_mutex_lock(&auto_lock);

    for (unsigned i = 0; i < AUTO_PEERS; i++)
        if (auto_peers[i].seen && now - auto_peers[i].seen <= AUTO_TTL && !memcmp(auto_peers[i].mac, mac, 6))
        {
            ip = auto_peers[i].lan_ip;
            break;
        }
    pthread_mutex_unlock(&auto_lock);
    return ip;
}

void auto_receive(const uint8_t *f, int len)
{
    if (len < 20 || (f[6] & 1) || !memcmp(f + 6, local_mac, 6))
        return;

    int v2 = !memcmp(f + 14, "BLP2", 4);

    if (!v2 && memcmp(f + 14, "BLP1", 4))
        return;

    unsigned np = f[18], ng = f[19];
    int head = v2 ? 24 : 20;

    if (np > AUTO_PORTS || ng > AUTO_GROUPS || len != head + (int)np * 2 + (int)ng * 4)
        return;

    uint32_t lan_ip = 0;

    if (v2)
        memcpy(&lan_ip, f + 20, 4);

    struct auto_endpoints ep = {0};

    for (unsigned i = 0; i < np; i++)
        auto_port_add(&ep, (uint16_t)(f[head + i * 2] << 8 | f[head + 1 + i * 2]));

    for (unsigned i = 0; i < ng; i++)
    {
        uint32_t g;
        memcpy(&g, f + head + np * 2 + i * 4, 4);

        auto_group_add(&ep, g);
    }

    time_t now = time(NULL);
    pthread_mutex_lock(&auto_lock);

    int slot = -1, evict = 0;
    uint8_t evicted_mac[6] = {0};

    for (unsigned i = 0; i < AUTO_PEERS; i++)
    {
        if (!memcmp(auto_peers[i].mac, f + 6, 6))
        {
            slot = (int)i;
            break;
        }

        if (slot < 0 && (!auto_peers[i].seen || now - auto_peers[i].seen > AUTO_TTL))
            slot = (int)i;
    }

    if (slot >= 0)
    {
        if (memcmp(auto_peers[slot].mac, f + 6, 6))
        {
            auto_peers[slot].active = 0;

            if (auto_peers[slot].seen && !auto_peers[slot].proxy_freed)
            {
                evict = 1;
                memcpy(evicted_mac, auto_peers[slot].mac, 6);
            }
        }

        memcpy(auto_peers[slot].mac, f + 6, 6);
        auto_peers[slot].seen = now;
        auto_peers[slot].lan_ip = lan_ip;
        auto_peers[slot].ep = ep;
        auto_peers[slot].proxy_freed = 0;
    }

    pthread_mutex_unlock(&auto_lock);

    // reconcile outside auto_lock: proxy_get() takes proxy_lock then auto_lock,
    // so freeing proxies must never happen the other way around
    if (evict)
        proxy_release_peer(evicted_mac, NULL, 0);

    if (slot >= 0)
        proxy_release_peer(f + 6, &ep, lan_ip);
}

int auto_allowed(uint16_t port)
{
    pthread_mutex_lock(&auto_lock);

    int yes = auto_has_port(&auto_local, port) || auto_has_port(&auto_wanted, port);

    pthread_mutex_unlock(&auto_lock);

    return yes;
}

static void auto_advertise(const struct auto_endpoints *e)
{
    uint8_t f[24 + AUTO_PORTS * 2 + AUTO_GROUPS * 4] = {0};
    memset(f, 255, 6);
    memcpy(f + 6, local_mac, 6);
    f[12] = 0x88;
    f[13] = 0xb5;
    memcpy(f + 14, "BLP2", 4);
    f[18] = (uint8_t)e->np;
    f[19] = (uint8_t)e->ng;
    memcpy(f + 20, &primary_ip_be, 4);

    for (unsigned i = 0; i < e->np; i++)
    {
        f[24 + i * 2] = (uint8_t)(e->ports[i] >> 8);
        f[25 + i * 2] = (uint8_t)e->ports[i];
    }

    memcpy(f + 24 + e->np * 2, e->groups, e->ng * 4);
    tunnel_send(f, 24 + (int)e->np * 2 + (int)e->ng * 4);
}

static void auto_join_groups(int fd, const struct auto_endpoints *e)
{
    for (unsigned i = 0; i < e->ng; i++)
    {
        struct ip_mreq m = {0};
        m.imr_multiaddr.s_addr = e->groups[i];
        m.imr_interface.s_addr = primary_ip_be;

        if (setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &m, sizeof m) == 0)
        {
            int local = 0;

            for (unsigned j = 0; j < auto_local.ng; j++)
                if (auto_local.groups[j] == e->groups[i])
                    local = 1;

            if (!local)
                auto_group_add(&auto_joined, e->groups[i]);
        }
    }
}

static int auto_open_capture(uint16_t p, uint32_t addr, const struct auto_endpoints *w)
{
    int s = socket(AF_INET, SOCK_DGRAM, 0), one = 1;

    if (s < 0)
        return -1;

    if (s >= FD_SETSIZE)
    {
        close(s);
        return -1;
    }

    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
    setsockopt(s, SOL_SOCKET, SO_BROADCAST, &one, sizeof one);

    if (setsockopt(s, IPPROTO_IP, IP_RECVDSTADDR, &one, sizeof one) < 0)
    {
        int e = errno;
        close(s);

        errno = e;

        return -1;
    }

    if (addr == htonl(INADDR_BROADCAST))
        setsockopt(s, IPPROTO_IP, IP_BINDANY, &one, sizeof one);

    struct sockaddr_in a = {0};
    a.sin_len = sizeof a;
    a.sin_family = AF_INET;
    a.sin_port = htons(p);
    a.sin_addr.s_addr = addr;

    if (bind(s, (void *)&a, sizeof a) < 0)
    {
        int e = errno;
        close(s);

        errno = e;

        return -1;
    }

    if (addr == INADDR_ANY || IN_MULTICAST(ntohl(addr)))
        auto_join_groups(s, w);

    fcntl(s, F_SETFL, O_NONBLOCK);
    return s;
}

static const char *auto_addrname(uint32_t addr, char *out, size_t len)
{
    if (addr == INADDR_ANY)
        return "all addresses";

    inet_ntop(AF_INET, &addr, out, (socklen_t)len);
    return out;
}

// the groups to watch a port on that our game doesn't hold. a socket of ours on a port keeps the game
// from getting it, so none until the game has all of its own, none for a port it has had before, and
// only the groups of a peer that holds the port itself
static void auto_port_groups(uint16_t p, time_t now, struct auto_endpoints *out)
{
    memset(out, 0, sizeof *out);
    pthread_mutex_lock(&auto_lock);

    if (auto_settled && !auto_has_port(&auto_ever, p))
        for (unsigned i = 0; i < AUTO_PEERS; i++)
            if (auto_peers[i].seen && now - auto_peers[i].seen <= AUTO_TTL && auto_has_port(&auto_peers[i].ep, p))
                for (unsigned j = 0; j < auto_peers[i].ep.ng; j++)
                    auto_group_add(out, auto_peers[i].ep.groups[j]);

    pthread_mutex_unlock(&auto_lock);
}

static int auto_has_group(const struct auto_endpoints *e, uint32_t g)
{
    for (unsigned i = 0; i < e->ng; i++)
        if (e->groups[i] == g)
            return 1;

    return 0;
}

// true once the game the last scan found is gone. it may be restarting, and can't have its ports back
// until the next scan lets go of them
int auto_game_closed(void)
{
    return auto_scan_pid > 0 && kill(auto_scan_pid, 0) != 0 && errno == ESRCH;
}

void auto_scan(void)
{
    struct auto_endpoints e;
    static char owner[AUTO_PORTS][AUTO_TITLE];

    memset(owner, 0, sizeof owner);

    int ok = auto_read_local(&e, owner) >= 0;
    pthread_mutex_lock(&auto_lock);

    if (ok)
    {
        auto_scanned = e;
        memcpy(auto_scanned_owner, owner, sizeof owner);
    }

    auto_scanned_ok = ok;
    auto_scan_gen++;
    pthread_mutex_unlock(&auto_lock);
}

// rescans the game's sockets and opens or closes capture sockets to match
void auto_update(void)
{
    static unsigned applied;
    time_t now = time(NULL);
    struct auto_endpoints local = {0}, wanted = {0};

    pthread_mutex_lock(&auto_lock);

    if (auto_scan_gen == applied)
    {
        pthread_mutex_unlock(&auto_lock);
        return;
    }

    applied = auto_scan_gen;

    int scan_ok = auto_scanned_ok;

    if (scan_ok)
    {
        local = auto_scanned;
        memcpy(auto_owner, auto_scanned_owner, sizeof auto_owner);
    }

    pthread_mutex_unlock(&auto_lock);

    if (!scan_ok)
    {
        if (!auto_scan_failed)
            dbg("[auto] socket enumeration unavailable; keeping the last known ports");

        auto_scan_failed = 1;
    }
    else
    {
        if (auto_scan_failed)
            dbg("[auto] socket enumeration recovered");

        auto_scan_failed = 0;
    }

    pthread_mutex_lock(&auto_lock);

    if (!scan_ok)
        local = auto_local;

    int changed = memcmp(&auto_local, &local, sizeof local) != 0;

    struct auto_endpoints gone = {0};

    for (unsigned i = 0; i < auto_local.np; i++)
        if (!auto_has_port(&local, auto_local.ports[i]))
            auto_port_add(&gone, auto_local.ports[i]);

    int moved = gone.np != 0;

    for (unsigned i = 0; i < local.np; i++)
        if (!auto_has_port(&auto_local, local.ports[i]))
            moved = 1;

    if (moved)
        auto_changed_at = now;

    auto_settled = local.np && now - auto_changed_at >= AUTO_SETTLE;

    // no game, so none of ours may stay on a port the next one could want, stand-ins for peers included
    if (!local.np)
        for (unsigned i = 0; i < auto_wanted.np; i++)
            auto_port_add(&gone, auto_wanted.ports[i]);

    for (unsigned i = 0; i < local.np; i++)
        auto_port_add(&auto_ever, local.ports[i]);

    auto_local = local;
    wanted = local;

    int peers_live = 0, shared_port = 0;
    uint8_t timed_out[AUTO_PEERS][6];
    unsigned ntimed = 0;

    for (unsigned i = 0; i < AUTO_PEERS; i++)
        if (auto_peers[i].seen && now - auto_peers[i].seen <= AUTO_TTL)
        {
            peers_live++;

            for (unsigned j = 0; j < auto_peers[i].ep.np; j++)
            {
                if (auto_has_port(&local, auto_peers[i].ep.ports[j]))
                    shared_port = 1;

                auto_port_add(&wanted, auto_peers[i].ep.ports[j]);
            }

            for (unsigned j = 0; j < auto_peers[i].ep.ng; j++)
                auto_group_add(&wanted, auto_peers[i].ep.groups[j]);
        }
        else if (auto_peers[i].seen && !auto_peers[i].proxy_freed)
        {
            auto_peers[i].proxy_freed = 1;
            memcpy(timed_out[ntimed++], auto_peers[i].mac, 6);
        }
    pthread_mutex_unlock(&auto_lock);

    // peer timed out without another peer's packet reusing its slot (see
    // auto_receive); free its stand-ins here instead
    for (unsigned i = 0; i < ntimed; i++)
        proxy_release_peer(timed_out[i], NULL, 0);

    static int auto_mismatch_said;

    if (peers_live && local.np && !shared_port)
    {
        if (!auto_mismatch_said)
        {
            auto_mismatch_said = 1;
            dbg("[auto] no peer holds a UDP port this console's game holds; the game picks "
                "its port at launch, so peer traffic is translated to ours on arrival");
        }
    }
    else
        auto_mismatch_said = 0;

    if (changed)
    {
        char list[256];
        int n = 0;

        for (unsigned i = 0; i < local.np && n < (int)sizeof list - 8; i++)
            n += snprintf(list + n, sizeof list - (size_t)n, "%s%u(%s)", n ? "," : "", local.ports[i],
                          auto_owner[i][0] ? auto_owner[i] : "?");

        dbg("[auto] discovered %u game UDP port(s) [%s], %u multicast group(s)", local.np, n ? list : "-", local.ng);
        auto_nquiet = 0;
    }

    auto_advertise(&local);

    int groups_changed = wanted.ng != auto_wanted.ng || memcmp(wanted.groups, auto_wanted.groups, sizeof wanted.groups);

    for (unsigned i = 0; i < auto_wanted.ng; i++)
    {
        int keep = 0;

        for (unsigned j = 0; j < wanted.ng; j++)
            if (auto_wanted.groups[i] == wanted.groups[j])
                keep = 1;

        if (keep)
            continue;

        struct ip_mreq m = {0};
        m.imr_multiaddr.s_addr = auto_wanted.groups[i];
        m.imr_interface.s_addr = primary_ip_be;
    }

    for (unsigned i = 0; i < auto_nwatch;)
    {
        uint32_t a = auto_watches[i].addr;
        int broadcast = a == htonl(INADDR_BROADCAST) || (a && a == primary_broadcast_be);
        int keep = broadcast;

        if (!auto_has_port(&local, auto_watches[i].port))
        {
            struct auto_endpoints theirs;
            auto_port_groups(auto_watches[i].port, now, &theirs);

            keep = !broadcast && auto_has_group(&theirs, a);
        }

        if (groups_changed || !keep)
        {
            close(auto_watches[i].fd);
            auto_watches[i] = auto_watches[--auto_nwatch];
        }
        else
            i++;
    }

    if (gone.np)
        proxy_release_ports(&gone);

    auto_wanted = wanted;

    for (unsigned i = 0; i < auto_joined.ng;)
    {
        int used = 0;

        for (unsigned j = 0; j < wanted.ng; j++)
            if (auto_joined.groups[i] == wanted.groups[j])
                used = 1;

        if (!used)
            auto_joined.groups[i] = auto_joined.groups[--auto_joined.ng];
        else
            i++;
    }

    for (unsigned i = 0; i < wanted.np; i++)
    {
        uint16_t p = wanted.ports[i];

        int held = auto_has_port(&local, p);

        if (held)
        {
            int said = 0;

            for (unsigned j = 0; j < auto_nquiet; j++)
                if (auto_quiet[j] == p)
                    said = 1;

            if (!said && auto_nquiet < AUTO_PORTS)
            {
                auto_quiet[auto_nquiet++] = p;
                dbg("[auto] UDP %u held by the game: broadcast only, no group", p);
            }
        }

        uint32_t addrs[AUTO_ADDRS];
        unsigned na = 0;
        struct auto_endpoints theirs = {0};

        if (held)
        {
            addrs[na++] = htonl(INADDR_BROADCAST);

            if (primary_broadcast_be && primary_broadcast_be != htonl(INADDR_BROADCAST))
                addrs[na++] = primary_broadcast_be;
        }

        if (!held)
        {
            auto_port_groups(p, now, &theirs);

            for (unsigned j = 0; j < theirs.ng && na < AUTO_ADDRS; j++)
                addrs[na++] = theirs.groups[j];
        }

        if (!na)
            continue;

        char ip[INET_ADDRSTRLEN];
        int opened = 0;

        for (unsigned k = 0; k < na && auto_nwatch < AUTO_WATCHES; k++)
        {
            int have = 0;

            for (unsigned j = 0; j < auto_nwatch; j++)
                if (auto_watches[j].port == p && auto_watches[j].addr == addrs[k])
                    have = 1;

            if (have)
            {
                opened = 1;
                continue;
            }

            int s = auto_open_capture(p, addrs[k], &theirs);

            if (s < 0)
                continue;

            auto_watches[auto_nwatch++] = (struct auto_watch){s, p, addrs[k], now};
            opened = 1;
            dbg("[auto] watching UDP %u on %s", p, auto_addrname(addrs[k], ip, sizeof ip));
        }

        if (opened)
            continue;

        int said = 0;

        for (unsigned j = 0; j < auto_nquiet; j++)
            if (auto_quiet[j] == p)
                said = 1;

        if (!said && auto_nquiet < AUTO_PORTS)
        {
            auto_quiet[auto_nquiet++] = p;
            dbg("[auto] UDP %u not capturable: every bind failed, last errno=%d", p, errno);
        }
    }
}

void auto_close(void)
{
    for (unsigned i = 0; i < auto_nwatch; i++)
        close(auto_watches[i].fd);

    for (unsigned i = 0; i < auto_joined.ng; i++)
    {
        struct ip_mreq m = {0};
        m.imr_multiaddr.s_addr = auto_joined.groups[i];
        m.imr_interface.s_addr = primary_ip_be;
    }

    auto_nwatch = 0;
    auto_nquiet = 0;
    memset(&auto_joined, 0, sizeof auto_joined);
}

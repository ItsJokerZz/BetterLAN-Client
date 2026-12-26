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
#include "notify.h"
#include "proxy.h"
#include "log.h"
#include "net.h"
#include "direct.h"
#include "discovery.h"
#include "capture.h"
#include "arp.h"
#include "inject.h"
#include "identity.h"
#include "updater.h"
#include "control.h"
#include "process.h"
#include "nphook.h"

#define RELAY_SILENT_SEC 35
#define KEEPALIVE_SEC    10
#define RECONNECT_SEC    3

#define SEG_PREFIX0 10
#define SEG_PREFIX1 13

#define MAX_PORTS 160

uint8_t local_mac[6];
char ifname[IFNAMSIZ];
uint32_t primary_ip_be = 0;
uint32_t primary_broadcast_be = 0;
uint32_t primary_mask_be = 0;
uint32_t seg_self_be = 0;
uint16_t ip_ident = 1;

int sock_fd = -1;
volatile int link_up = 0;
volatile int quit = 0;
static volatile int address_known = 0;
static time_t link_since = 0;
volatile time_t relay_heard = 0;
pthread_mutex_t tx_lock = PTHREAD_MUTEX_INITIALIZER;

unsigned long stat_cap = 0, stat_inj = 0, stat_rx_all = 0;
unsigned long stat_tx_drop = 0, stat_inj_drop = 0, stat_reconnects = 0;
struct queue_stats game_queue, relay_queue;

static void *heartbeat_thread(void *arg)
{
    (void)arg;

    unsigned long last_tx = 0, last_rx = 0;

    while (!quit)
    {
        for (int i = 0; i < KEEPALIVE_SEC && !quit; i++)
            sleep(1);

        if (quit)
            break;

        if (link_up && sock_fd >= 0)
        {
            uint8_t ka[2] = {0, 0};
            pthread_mutex_lock(&tx_lock);
            (void)!send(sock_fd, ka, 2, MSG_DONTWAIT);
            pthread_mutex_unlock(&tx_lock);
            send_identity();
            direct_announce();

            int lost = address_known && !iface_has_address(primary_ip_be);

            if (lost || (relay_heard && time(NULL) - relay_heard > RELAY_SILENT_SEC))
            {
                if (lost)
                    dbg("[net] %s lost its address - reconnecting", ifname);
                else
                    dbg("[net] relay silent %lds - reconnecting", (long)(time(NULL) - relay_heard));

                relay_heard = 0;
                link_up = 0;
                shutdown(sock_fd, SHUT_RDWR);
            }
        }

        if (link_up)
            dbg(BL_HEARTBEAT_FORMAT, link_since ? (unsigned long)(time(NULL) - link_since) : 0, stat_cap,
                (stat_cap - last_tx) / KEEPALIVE_SEC, stat_inj, (stat_inj - last_rx) / KEEPALIVE_SEC, stat_reconnects);

        last_tx = stat_cap;
        last_rx = stat_inj;

        if (link_up)
            dbg("[latency] socket queue us: game avg=%lu max=%lu worst=%lu n=%lu relay avg=%lu "
                "max=%lu worst=%lu n=%lu; stall us capture=%lu inject=%lu; drops tx=%lu inj=%lu",
                game_queue.count ? game_queue.total_us / game_queue.count : 0, game_queue.max_us,
                game_queue.window_max_us, game_queue.count,
                relay_queue.count ? relay_queue.total_us / relay_queue.count : 0, relay_queue.max_us,
                relay_queue.window_max_us, relay_queue.count, stall_cap_us, stall_inj_us, stat_tx_drop, stat_inj_drop);

        game_queue.window_max_us = relay_queue.window_max_us = 0;
        stall_cap_us = stall_inj_us = 0;
    }

    return NULL;
}

static void bl_leave(void)
{
    log_close();
    pthread_mutex_lock(&log_lock);

    for (int i = 0; i < n_logc; i++)
        close(log_clients[i]);

    n_logc = 0;

    if (log_fd >= 0)
        close(log_fd);

    log_fd = -1;
    pthread_mutex_unlock(&log_lock);

    if (bl_own_process)
        _exit(0);

    pthread_exit(NULL);
}

int main(void)
{
    log_init();
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdout, NULL, _IONBF, 0);

    dbg("[boot] BetterLAN | capture=UDP proxy | transport=UDP");
    dbg("[boot] built %s %s", __DATE__, __TIME__);

    bl_name_process();
    kill_previous();
    bl_end_older_instances();

    if (bl_other_copy_running())
    {
        dbg("[boot] another BetterLAN is still running on this console and will not stop; "
            "this copy steps aside rather than run twice");
        notify("BetterLAN is already running");
        bl_leave();
    }

    sceKernelLoadStartModule("/system/common/lib/libSceNet.sprx", 0, NULL, 0, NULL, NULL);

    if (discover_iface() != 0)
    {
        dbg("[boot] no network interface available");

        log_flush();

        return 1;
    }

    seg_self_be = htonl(((uint32_t)SEG_PREFIX0 << 24) | ((uint32_t)SEG_PREFIX1 << 16) | seg_host_from_mac(local_mac));
    {
        char t[INET_ADDRSTRLEN] = "?";
        inet_ntop(AF_INET, &seg_self_be, t, sizeof t);
        dbg("[seg] segment address %s (from MAC)", t);
        add_ifalias(ifname, t);
    }

    dbg("[cap] discovering game UDP endpoints automatically");
    dbg("[inj] peer UDP proxy delivery enabled");

    update_init();
    notify(BL_NOTIFY_LOADED);

restart_workers:;
    pthread_t services[6];
    int service_started[6] = {0};
    void *(*service_fns[6])(void *) = {log_server_thread, control_thread, heartbeat_thread,
                                       garp_thread,       update_thread,  nphook_thread};

    for (int i = 0; i < 6; i++)
        service_started[i] = pthread_create(&services[i], NULL, service_fns[i], NULL) == 0;

    while (!quit)
    {
        sock_fd = connect_any();

        if (quit)
        {
            if (sock_fd >= 0)
                close(sock_fd);

            sock_fd = -1;
            break;
        }

        if (sock_fd < 0)
        {
            sleep(RECONNECT_SEC);
            continue;
        }

        address_known = follow_iface(sock_fd);
        place_ifalias();

        link_up = 1;
        relay_heard = time(NULL);
        send_identity();
        link_since = time(NULL);

        if (stat_reconnects)
            notify(BL_NOTIFY_RECONNECTED);

        dbg("[main] LINK UP iface=%s port=%d", ifname, RELAY_PORT);

        pthread_t tc, ti, td, tx;
        int ri = pthread_create(&ti, NULL, inject_thread, NULL);
        int rc = ri ? ri : pthread_create(&tc, NULL, capture_thread, NULL);
        int rd = ri || rc ? -1 : pthread_create(&td, NULL, discovery_thread, NULL);

        if (ri || rc || rd)
        {
            dbg("[main] worker startup failed errno=%d", ri ? ri : rc ? rc : rd);
            link_up = 0;
            shutdown(sock_fd, SHUT_RDWR);
        }

        int rx = link_up ? pthread_create(&tx, NULL, direct_thread, NULL) : -1;

        if (!ri)
            pthread_join(ti, NULL);

        link_up = 0;

        if (!rc)
            pthread_join(tc, NULL);

        if (!rd)
            pthread_join(td, NULL);

        if (!rx)
            pthread_join(tx, NULL);

        auto_close();
        dbg("[main] LINK DOWN tx=%lu rx=%lu", stat_cap, stat_inj);

        if (!quit)
        {
            stat_reconnects++;
            notify(BL_NOTIFY_DISCONNECTED);
        }

        if (sock_fd >= 0)
        {
            close(sock_fd);
            sock_fd = -1;
        }

        if (!quit)
            sleep(RECONNECT_SEC);
    }

    for (int i = 0; i < 6; i++)
        if (service_started[i])
            pthread_join(services[i], NULL);

    proxy_cleanup();

    int handed_off = update_handoff();

    if (handed_off < 0)
    {
        quit = 0;
        goto restart_workers;
    }

    bl_leave();

    return 0;
}

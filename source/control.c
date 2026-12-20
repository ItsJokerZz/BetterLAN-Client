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
#include "control.h"
#include "notify.h"
#include "log.h"
#include "nphook.h"

// listens on the control port; a new build connects here and sends 'kill' to take over
void *control_thread(void *arg)
{
    (void)arg;

    int ls = socket(AF_INET, SOCK_STREAM, 0);

    if (ls < 0)
        return NULL;

    int one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);

    struct sockaddr_in sa;
    bzero(&sa, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_len = sizeof sa;
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    sa.sin_port = htons(CONTROL_PORT);

    if (bind(ls, (struct sockaddr *)&sa, sizeof sa) < 0 || listen(ls, 4) < 0)
    {
        close(ls);
        return NULL;
    }

    dbg("[ctl] control on %d (send 'kill')", CONTROL_PORT);

    while (!quit)
    {
        fd_set ready;
        FD_ZERO(&ready);

        FD_SET(ls, &ready);

        struct timeval wait = {0, 250000};
        int available = select(ls + 1, &ready, NULL, NULL, &wait);

        if (available < 0 && errno != EINTR)
            break;

        if (available <= 0)
            continue;

        int cs = accept(ls, NULL, NULL);

        if (cs < 0)
        {
            if (errno == EINTR)
                continue;

            break;
        }

        struct timeval timeout = {2, 0};
        setsockopt(cs, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);

        char cmd[32];
        bzero(cmd, sizeof cmd);

        ssize_t n = recv(cs, cmd, sizeof cmd - 1, 0);

        if (n > 0)
        {
            for (ssize_t i = n - 1; i >= 0 && (cmd[i] == '\n' || cmd[i] == '\r' || cmd[i] == ' '); i--)
                cmd[i] = 0;

            if (!strcmp(cmd, "kill") || !strcmp(cmd, "stop") || !strcmp(cmd, "quit"))
            {
                (void)!send(cs, "stopping\n", 9, 0);
                close(cs);

                notify(BL_NOTIFY_STOPPED);
                quit = 1;
                link_up = 0;

                if (sock_fd >= 0)
                {
                    uint8_t bye[2] = {0, 1};

                    (void)!send(sock_fd, bye, 2, 0);
                    shutdown(sock_fd, SHUT_RDWR);
                }

                break;
            }
            else if (!strcmp(cmd, "ping"))
                (void)!send(cs, "pong\n", 5, MSG_NOSIGNAL);
            else if (!strcmp(cmd, "status"))
            {
                char status[288];
                int len = snprintf(status, sizeof status, "link=%d tx=%lu rx=%lu reconn=%lu\n", link_up, stat_cap,
                                   stat_inj, stat_reconnects);

                if (len > 0 && (size_t)len < sizeof status)
                    len += nphook_status(status + len, sizeof status - (size_t)len);

                if (len < 0 || (size_t)len >= sizeof status)
                    len = (int)strlen(status);

                (void)!send(cs, status, (size_t)len, MSG_NOSIGNAL);
            }
            else
            {
                const char *help = "commands: ping status kill\n";
                (void)!send(cs, help, strlen(help), MSG_NOSIGNAL);
            }
        }

        close(cs);
    }

    close(ls);

    return NULL;
}

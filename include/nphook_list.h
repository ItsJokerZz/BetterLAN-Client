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

#ifndef BETTERLAN_NPHOOK_LIST_H
#define BETTERLAN_NPHOOK_LIST_H

#include <stdint.h>

#define NPH_HOOKS(X)                                                                                                   \
    X(sceNpGetState)                                                                                                   \
    X(sceNpIsPlusMember)                                                                                               \
    X(sceNpHasSignedUp)                                                                                                \
    X(sceNpGetGamePresenceStatus)                                                                                      \
    X(sceNpGetGamePresenceStatusA)                                                                                     \
    X(sceNpGetNpReachabilityState)                                                                                     \
    X(sceNpGetUserIdByAccountId)                                                                                       \
    X(sceNpGetUserIdByOnlineId)                                                                                        \
    X(sceNpGetAccountId)                                                                                               \
    X(sceNpGetAccountIdA)                                                                                              \
    X(sceNpGetOnlineId)                                                                                                \
    X(sceNpGetNpId)                                                                                                    \
    X(sceNpRegisterStateCallback)                                                                                      \
    X(sceNpRegisterStateCallbackA)                                                                                     \
    X(sceNpRegisterNpReachabilityStateCallback)                                                                        \
    X(sceNpCheckNpAvailability)                                                                                        \
    X(sceNpCheckNpAvailabilityA)                                                                                       \
    X(sceNpCheckNpReachability)                                                                                        \
    X(sceNpCheckPlus)

enum
{
#define NPH_INDEX(name) NPH_##name,
    NPH_HOOKS(NPH_INDEX)
#undef NPH_INDEX
        NPH_COUNT
};

#define NPH_MAGIC     0x4b4f4f48504e4c42ull
#define NPH_NAME_SIZE 16

struct nph_config
{
    uint64_t magic;
    int32_t user_id;
    uint32_t reserved;
    uint64_t account_id;
    char online_id[NPH_NAME_SIZE];
};

#endif

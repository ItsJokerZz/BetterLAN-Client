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

#include <stdbool.h>
#include <stdint.h>

#include "nphook_list.h"
#include "orbis_np.h"

#define NPH_EXPORT __attribute__((visibility("default"), used))
#define NPH_HIT(name) __atomic_fetch_add(&nph_hits[NPH_##name], 1, __ATOMIC_RELAXED)

NPH_EXPORT struct nph_config nph_cfg = {.magic = NPH_MAGIC};
NPH_EXPORT uint32_t nph_hits[NPH_COUNT];

NPH_EXPORT int nph_entry(void)
{
    return 0;
}

static void nph_zero(void *dst, uint64_t n)
{
    volatile uint8_t *d = dst;

    while (n--)
        *d++ = 0;
}

static void nph_name(char *dst)
{
    for (int i = 0; i < NPH_NAME_SIZE; i++)
        dst[i] = nph_cfg.online_id[i];
}

static void nph_np_id(OrbisNpId *id)
{
    nph_zero(id, sizeof *id);
    nph_name(id->handle.data);
}

NPH_EXPORT int32_t nph_sceNpGetState(int32_t user_id, int32_t *state)
{
    (void)user_id;
    NPH_HIT(sceNpGetState);

    if (!state)
        return -1;

    *state = ORBIS_NP_STATE_SIGNED_IN;
    return ORBIS_OK;
}

NPH_EXPORT int32_t nph_sceNpIsPlusMember(int32_t user_id, bool *result)
{
    (void)user_id;
    NPH_HIT(sceNpIsPlusMember);

    if (!result)
        return -1;

    *result = true;
    return ORBIS_OK;
}

NPH_EXPORT int32_t nph_sceNpHasSignedUp(int32_t user_id, bool *has_signed_up)
{
    (void)user_id;
    NPH_HIT(sceNpHasSignedUp);

    if (!has_signed_up)
        return -1;

    *has_signed_up = true;
    return ORBIS_OK;
}

NPH_EXPORT int32_t nph_sceNpGetGamePresenceStatus(const OrbisNpOnlineId *online_id, int32_t *status)
{
    (void)online_id;
    NPH_HIT(sceNpGetGamePresenceStatus);

    if (!status)
        return -1;

    *status = ORBIS_NP_GAME_PRESENCE_ONLINE;
    return ORBIS_OK;
}

NPH_EXPORT int32_t nph_sceNpGetGamePresenceStatusA(int32_t user_id, int32_t *status)
{
    (void)user_id;
    NPH_HIT(sceNpGetGamePresenceStatusA);

    if (!status)
        return -1;

    *status = ORBIS_NP_GAME_PRESENCE_ONLINE;
    return ORBIS_OK;
}

NPH_EXPORT int32_t nph_sceNpGetNpReachabilityState(int32_t user_id, int32_t *state)
{
    (void)user_id;
    NPH_HIT(sceNpGetNpReachabilityState);

    if (!state)
        return -1;

    *state = ORBIS_NP_REACHABILITY_REACHABLE;
    return ORBIS_OK;
}

NPH_EXPORT int32_t nph_sceNpGetUserIdByAccountId(OrbisNpAccountId account_id, int32_t *user_id)
{
    (void)account_id;
    NPH_HIT(sceNpGetUserIdByAccountId);

    if (!user_id)
        return -1;

    *user_id = nph_cfg.user_id;
    return ORBIS_OK;
}

NPH_EXPORT int32_t nph_sceNpGetUserIdByOnlineId(const OrbisNpOnlineId *online_id, int32_t *user_id)
{
    (void)online_id;
    NPH_HIT(sceNpGetUserIdByOnlineId);

    if (!user_id)
        return -1;

    *user_id = nph_cfg.user_id;
    return ORBIS_OK;
}

NPH_EXPORT int32_t nph_sceNpGetAccountId(const OrbisNpOnlineId *online_id, OrbisNpAccountId *account_id)
{
    (void)online_id;
    NPH_HIT(sceNpGetAccountId);

    if (!account_id)
        return -1;

    *account_id = nph_cfg.account_id;
    return ORBIS_OK;
}

NPH_EXPORT int32_t nph_sceNpGetAccountIdA(int32_t user_id, OrbisNpAccountId *account_id)
{
    (void)user_id;
    NPH_HIT(sceNpGetAccountIdA);

    if (!account_id)
        return -1;

    *account_id = nph_cfg.account_id;
    return ORBIS_OK;
}

NPH_EXPORT int32_t nph_sceNpGetOnlineId(int32_t user_id, OrbisNpOnlineId *online_id)
{
    (void)user_id;
    NPH_HIT(sceNpGetOnlineId);

    if (!online_id)
        return -1;

    nph_zero(online_id, sizeof *online_id);
    nph_name(online_id->data);
    return ORBIS_OK;
}

NPH_EXPORT int32_t nph_sceNpGetNpId(int32_t user_id, OrbisNpId *np_id)
{
    (void)user_id;
    NPH_HIT(sceNpGetNpId);

    if (!np_id)
        return -1;

    nph_np_id(np_id);
    return ORBIS_OK;
}

NPH_EXPORT int32_t nph_sceNpRegisterStateCallback(OrbisNpStateCallback callback, void *userdata)
{
    NPH_HIT(sceNpRegisterStateCallback);

    if (callback)
    {
        OrbisNpId id;

        nph_np_id(&id);
        callback(nph_cfg.user_id, ORBIS_NP_STATE_SIGNED_IN, &id, userdata);
    }

    return ORBIS_OK;
}

NPH_EXPORT int32_t nph_sceNpRegisterStateCallbackA(OrbisNpStateCallbackA callback, void *userdata)
{
    NPH_HIT(sceNpRegisterStateCallbackA);

    if (callback)
        callback(nph_cfg.user_id, ORBIS_NP_STATE_SIGNED_IN, userdata);

    return ORBIS_OK;
}

NPH_EXPORT int32_t nph_sceNpRegisterNpReachabilityStateCallback(OrbisNpReachabilityStateCallback callback,
                                                                void *userdata)
{
    NPH_HIT(sceNpRegisterNpReachabilityStateCallback);

    if (callback)
        callback(nph_cfg.user_id, ORBIS_NP_REACHABILITY_REACHABLE, userdata);

    return ORBIS_OK;
}

NPH_EXPORT int32_t nph_sceNpCheckNpAvailability(int32_t req_id, const OrbisNpOnlineId *online_id)
{
    (void)req_id;
    (void)online_id;
    NPH_HIT(sceNpCheckNpAvailability);

    return ORBIS_OK;
}

NPH_EXPORT int32_t nph_sceNpCheckNpAvailabilityA(int32_t req_id, int32_t user_id)
{
    (void)req_id;
    (void)user_id;
    NPH_HIT(sceNpCheckNpAvailabilityA);

    return ORBIS_OK;
}

NPH_EXPORT int32_t nph_sceNpCheckNpReachability(int32_t req_id, int32_t user_id)
{
    (void)req_id;
    (void)user_id;
    NPH_HIT(sceNpCheckNpReachability);

    return ORBIS_OK;
}

NPH_EXPORT int32_t nph_sceNpCheckPlus(int32_t req_id, const OrbisNpCheckPlusParameter *param,
                                      OrbisNpCheckPlusResult *result)
{
    (void)req_id;
    (void)param;
    NPH_HIT(sceNpCheckPlus);

    if (!result)
        return -1;

    nph_zero(result, sizeof *result);
    result->authorized = true;
    return ORBIS_OK;
}

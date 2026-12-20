#ifndef NPLAN_ORBIS_NP_H
#define NPLAN_ORBIS_NP_H

#include <stdbool.h>
#include <stdint.h>

#define ORBIS_NP_ONLINEID_MAX_LENGTH 16
#define ORBIS_OK                     0

typedef struct
{
    char data[ORBIS_NP_ONLINEID_MAX_LENGTH];
    int8_t term;
    int8_t dummy[3];
} OrbisNpOnlineId;

typedef struct
{
    OrbisNpOnlineId handle;
    uint8_t opt[8];
    uint8_t reserved[8];
} OrbisNpId;

typedef uint64_t OrbisNpAccountId;

enum
{
    ORBIS_NP_STATE_NOT_SIGNED_UP = 0,
    ORBIS_NP_STATE_SIGNED_OUT = 1,
    ORBIS_NP_STATE_SIGNED_IN = 2,
};

enum
{
    ORBIS_NP_REACHABILITY_UNAVAILABLE = 0,
    ORBIS_NP_REACHABILITY_AVAILABLE = 1,
    ORBIS_NP_REACHABILITY_REACHABLE = 2,
};

enum
{
    ORBIS_NP_GAME_PRESENCE_OFFLINE = 0,
    ORBIS_NP_GAME_PRESENCE_ONLINE = 1,
};

typedef void (*OrbisNpStateCallback)(int32_t user_id, int32_t state, OrbisNpId *np_id, void *userdata);
typedef void (*OrbisNpStateCallbackA)(int32_t user_id, int32_t state, void *userdata);
typedef void (*OrbisNpReachabilityStateCallback)(int32_t user_id, int32_t state, void *userdata);

typedef struct
{
    uint64_t size;
    int32_t user_id;
    uint8_t padding[4];
    uint64_t features;
    uint8_t reserved[32];
} OrbisNpCheckPlusParameter;

typedef struct
{
    bool authorized;
    uint8_t reserved[32];
} OrbisNpCheckPlusResult;

#endif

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

#ifndef BETTERLAN_SDK_H
#define BETTERLAN_SDK_H

#include "includes.h"

#if defined(__PROSPERO__)
#define BL_PLATFORM             5
#define BL_LOG_SINK(line, size) ((void)send(STDOUT_FILENO, line, size, MSG_DONTWAIT | MSG_NOSIGNAL))
#include <ps5/kernel.h>
#define BL_HAVE_KERNEL_RW 1
#elif defined(__ORBIS__)
#define BL_PLATFORM             4
int32_t sceKernelDebugOutText(int32_t, const char *, ...);
#define BL_LOG_SINK(line, size) sceKernelDebugOutText(0, "%s", line)
#include <ps4/kernel.h>
#define BL_HAVE_KERNEL_RW 1
#else
#error Unsupported console SDK
#endif

#if defined(__PROSPERO__)
#define SCE_NOTIFICATION_LOCAL_USER_ID_SYSTEM 0xFE
int sceNotificationSend(int user, bool logged, const char *payload);
#endif

#define BL_MAX_LOGIN_USERS        4
#define BL_SYSMODULE_USER_SERVICE 0x80000011u
#define BL_NETCTL_INVALID_SIZE    0x80412111u

typedef struct bl_notification
{
    int32_t type;
    char reserved[40];
    uint8_t use_icon;
    char message[1024];
    char icon_uri[1024];
    char padding[1024];
} bl_notification;

typedef bl_notification notify_request_t;

struct bl_user_init
{
    int priority;
};

struct bl_login_users
{
    int32_t user_id[BL_MAX_LOGIN_USERS];
};

typedef struct
{
    uint32_t size;
    int32_t stun_status;
    int32_t nat_type;
    uint32_t mapped_addr;
} bl_nat_info;

enum
{
    BL_NC_DEVICE = 1,
    BL_NC_MTU = 3,
    BL_NC_LINK = 4,
    BL_NC_RSSI_DBM = 8,
    BL_NC_RSSI_PCT = 9,
    BL_NC_CHANNEL = 10,
    BL_NC_IP_CONFIG = 11,
    BL_NC_DNS1 = 17,
    BL_NC_DNS2 = 18
};

enum
{
    BL_NC_ROUTE = 16
};

_Static_assert(sizeof(bl_notification) == 3120, "notification size");

int sceKernelSendNotificationRequest(int, notify_request_t *, size_t, int);
void sceKernelSetProcessName(const char *name);
int sceKernelGetAppInfo(int, void *);
int sceKernelLoadStartModule(const char *, size_t, const void *, unsigned int, const void *, int *);
int sceKernelDlsym(int, const char *, void **);

int sceNetResolverCreate(const char *name, int memid, int flags);
int sceNetResolverDestroy(int rid);
int sceNetGetSockInfo(int, void *, int, int);
int sceNetCtlInit(void);
int sceNetCtlGetNatInfo(bl_nat_info *info);
int sceNetCtlGetNatInfoIpcInt(void *info);
int sceNetCtlGetInfo(int code, void *info);
int sceNetCtlGetInfoIpcInt(int code, void *info);
int sceNetCtlGetEtherLinkMode(void *mode);

int sceNetResolverStartNtoa(int rid, const char *host, struct in_addr *addr, int timeout, int retry, int flags);

uint32_t sceSysmoduleLoadModuleInternal(uint32_t id);
int32_t sceSysmoduleIsLoadedInternal(uint32_t id);

int sceUserServiceInitialize(struct bl_user_init *);
int sceUserServiceGetForegroundUser(int *);
int sceUserServiceGetInitialUser(int *);
int sceUserServiceGetLoginUserIdList(struct bl_login_users *);
int sceUserServiceGetUserName(int, char *, size_t);

#endif

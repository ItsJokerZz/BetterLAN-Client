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
#include "log.h"

#define BL_ICON_URI "https://itsjokerzz.github.io/betterlan-site/brand/bn.png"

#if defined(__PROSPERO__)

static void json_text(char *out, size_t size, const char *in)
{
    size_t n = 0;

    for (; *in && n + 7 < size; in++)
    {
        unsigned char c = (unsigned char)*in;

        if (c == '"' || c == '\\')
        {
            out[n++] = '\\';
            out[n++] = (char)c;
        }
        else if (c == '\n')
        {
            out[n++] = '\\';
            out[n++] = 'n';
        }
        else if (c < 0x20)
            n += (size_t)snprintf(out + n, size - n, "\\u%04x", c);
        else
            out[n++] = (char)c;
    }

    out[n] = 0;
}

static int ps5_toast(const char *message)
{
    char body[1100], made[32], ends[32], json[2600];
    json_text(body, sizeof body, message);

    struct timeval tv;
    gettimeofday(&tv, NULL);

    time_t at = tv.tv_sec;
    int ms = (int)(tv.tv_usec / 1000);
    struct tm tm;

    gmtime_r(&at, &tm);
    snprintf(made, sizeof made, "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
             tm.tm_hour, tm.tm_min, tm.tm_sec, ms);

    at += 30;
    gmtime_r(&at, &tm);

    snprintf(ends, sizeof ends, "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
             tm.tm_hour, tm.tm_min, tm.tm_sec, ms);

    int n = snprintf(json, sizeof json,
                     "{\"rawData\":{\"viewTemplateType\":\"InteractiveToastTemplateB\",\"channelType\":\"Downloads\","
                     "\"useCaseId\":null,\"toastOverwriteType\":\"No\",\"isImmediate\":true,\"priority\":100,"
                     "\"viewData\":{\"icon\":{\"type\":\"Url\",\"parameters\":{\"url\":\"%s\"}},"
                     "\"message\":{\"body\":\"%s\"},\"subMessage\":{\"body\":\"BetterLAN by ItsJokerZz\"}},"
                     "\"platformViews\":{\"previewDisabled\":{\"viewData\":{"
                     "\"icon\":{\"type\":\"Predefined\",\"parameters\":{\"icon\":\"download\"}},"
                     "\"message\":{\"body\":\"BetterLAN Notification\"}}}}},"
                     "\"createdDateTime\":\"%s\",\"updatedDateTime\":\"%s\",\"expirationDateTime\":\"%s\","
                     "\"localNotificationId\":\"%u\"}",
                     BL_ICON_URI, body, made, made, ends, 0x05F5E100u + arc4random_uniform(0x3B9AC9FFu));

    if (n <= 0 || n >= (int)sizeof json)
        return -1;

    return sceNotificationSend(SCE_NOTIFICATION_LOCAL_USER_ID_SYSTEM, true, json);
}
#endif

void notify(const char *fmt, ...)
{
    notify_request_t r;
    bzero(&r, sizeof r);

    va_list ap;
    va_start(ap, fmt);

    vsnprintf(r.message, sizeof r.message, fmt, ap);
    va_end(ap);
    dbg("[notify] %s", r.message);

#if defined(__PROSPERO__)
    if (ps5_toast(r.message) >= 0)
        return;
#endif

    r.use_icon = 1;
    snprintf(r.icon_uri, sizeof r.icon_uri, "%s", BL_ICON_URI);

    sceKernelSendNotificationRequest(0, &r, sizeof r, 0);
}

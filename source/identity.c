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
#include "identity.h"
#include "log.h"
#include "discovery.h"
#include "updater.h"
#include "netinfo.h"
#include "process.h"

#define BL_TITLE_MAX    48
#define BL_VER_MAX      16
#define BL_NAME_SCRATCH 96
#define BL_TIME_FLOOR   1420070400

#define BL_CTL_ABOUT   12
#define BL_ABOUT_PORTS 16
#define BL_USER_NAME   16
#define BL_USERS_LEN   (BL_MAX_LOGIN_USERS * (5 + BL_USER_NAME))

struct bl_app
{
    char name[BL_TITLE_MAX];
    char ver[BL_VER_MAX];
    int media;
};

enum
{
    ABOUT_BUILD = 1,
    ABOUT_UPDATE = 2,
    ABOUT_PORTS = 3,
    ABOUT_LINK = 4,
    ABOUT_RECONNECTS = 5,
    ABOUT_DROPS = 6,
    ABOUT_NAT = 9,
    ABOUT_NET = 10,
    ABOUT_GW = 11,
    ABOUT_APP_VER = 12,
    ABOUT_USERS = 13
};

static char bl_app_ver[BL_VER_MAX];

static pthread_mutex_t bl_user_lock = PTHREAD_MUTEX_INITIALIZER;
static int bl_name_err;
static int bl_init_rc, bl_module_ok, bl_user_ready;

static void bl_user_setup(void)
{
    if (bl_user_ready)
        return;

    if (!bl_module_ok)
    {
        if (sceSysmoduleIsLoadedInternal(BL_SYSMODULE_USER_SERVICE) == 0)
            bl_module_ok = 1;
        else
            bl_module_ok = sceSysmoduleLoadModuleInternal(BL_SYSMODULE_USER_SERVICE) == 0;

        if (!bl_module_ok)
            bl_module_ok =
                sceKernelLoadStartModule("/system/common/lib/libSceUserService.sprx", 0, NULL, 0, NULL, NULL) >= 0;
    }

    struct bl_user_init params = {0x100};
    bl_init_rc = sceUserServiceInitialize(&params);
}

static int bl_shorten(const char *in, char *out, size_t n)
{
    size_t k = strlen(in);

    if (k >= n)
    {
        k = n - 1;

        while (k && ((unsigned char)in[k] & 0xc0) == 0x80)
            k--;
    }

    memcpy(out, in, k);
    out[k] = 0;

    return out[0] != 0;
}

// newest real file change under an account's home, used to guess who's signed in
static time_t bl_home_activity(const char *dir, int depth, int *budget, char *what, size_t wn)
{
    DIR *d = opendir(dir);

    if (!d)
        return 0;

    time_t newest = 0;
    struct dirent *e;

    while (*budget > 0 && (e = readdir(d)) != NULL)
    {
        if (e->d_name[0] == '.')
            continue;

        char path[512];
        snprintf(path, sizeof path, "%s/%s", dir, e->d_name);

        struct stat st;

        if (stat(path, &st) != 0)
            continue;

        (*budget)--;

        if (st.st_mtime > BL_TIME_FLOOR && st.st_mtime > newest)
        {
            newest = st.st_mtime;
            snprintf(what, wn, "%s", path);
        }

        if (depth > 0 && S_ISDIR(st.st_mode))
        {
            char sub[512] = "";
            time_t t = bl_home_activity(path, depth - 1, budget, sub, sizeof sub);

            if (t > newest)
            {
                newest = t;
                snprintf(what, wn, "%s", sub);
            }
        }
    }

    closedir(d);

    return newest;
}

// reads the signed in name off disk when the user service won't answer
static int bl_name_from_disk(char *out, size_t n)
{
    static char cached[BL_NAME_SCRATCH];
    static time_t cached_at;
    time_t now = time(NULL);

    if (cached[0] && now - cached_at < 60)
        return bl_shorten(cached, out, n);

    DIR *d = opendir("/user/home");

    if (!d)
        return 0;

    char best[BL_NAME_SCRATCH];
    time_t best_at = -1;
    int accounts = 0;

    best[0] = 0;

    char seen[4][96];

    struct dirent *e;

    while ((e = readdir(d)) != NULL)
    {
        if (e->d_name[0] == '.')
            continue;

        char path[300];
        snprintf(path, sizeof path, "/user/home/%s/username.dat", e->d_name);

        int fd = open(path, O_RDONLY);

        if (fd < 0)
            continue;

        char buf[BL_NAME_SCRATCH];
        ssize_t got = read(fd, buf, sizeof buf - 1);

        close(fd);

        if (got <= 0)
            continue;

        buf[got] = 0;

        while (got > 0 && (unsigned char)buf[got - 1] <= 0x20)
            buf[--got] = 0;

        if (!buf[0])
            continue;

        char home[300], what[512] = "";
        int budget = 400;

        snprintf(home, sizeof home, "/user/home/%s", e->d_name);

        time_t active = bl_home_activity(home, 2, &budget, what, sizeof what);

        if (accounts < 4)
            snprintf(seen[accounts], sizeof seen[accounts], "%s=%s@%ld", e->d_name, buf, (long)active);

        accounts++;

        if (active > best_at)
        {
            best_at = active;
            memcpy(best, buf, (size_t)got + 1);
        }
    }

    closedir(d);

    if (!best[0])
        return 0;

    if (accounts > 1 && strcmp(best, cached))
    {
        dbg("[user] %d accounts on disk, taking '%s' as signed in (newest activity)", accounts, best);

        for (int i = 0; i < accounts && i < 4; i++)
            dbg("[user]   %s", seen[i]);
    }

    memcpy(cached, best, sizeof cached);

    cached_at = now;

    return bl_shorten(best, out, n);
}

static int bl_name_of(int user, char *out, size_t n)
{
    char big[BL_NAME_SCRATCH];
    big[0] = 0;

    int rc = sceUserServiceGetUserName(user, big, sizeof big);

    if (rc < 0 || !big[0])
    {
        big[0] = 0;
        rc = sceUserServiceGetUserName(user, big, 17);

        if (rc < 0 || !big[0])
        {
            bl_name_err = rc;
            return 0;
        }
    }

    return bl_shorten(big, out, n);
}

static int bl_user_name(char *out, size_t n)
{
    int user = -1;
    bl_name_err = 0;
    bl_user_setup();

    if (sceUserServiceGetForegroundUser(&user) >= 0 && user >= 0 && bl_name_of(user, out, n))
        return bl_user_ready = 1;

    user = -1;

    if (sceUserServiceGetInitialUser(&user) >= 0 && user >= 0 && bl_name_of(user, out, n))
        return bl_user_ready = 1;

    struct bl_login_users list;

    for (int i = 0; i < BL_MAX_LOGIN_USERS; i++)
        list.user_id[i] = -1;

    int lrc = sceUserServiceGetLoginUserIdList(&list);

    if (lrc >= 0)
        for (int i = 0; i < BL_MAX_LOGIN_USERS; i++)
            if (list.user_id[i] >= 0 && bl_name_of(list.user_id[i], out, n))
                return bl_user_ready = 1;

    if (bl_name_from_disk(out, n))
    {
        static int told;

        if (!told)
        {
            told = 1;
            dbg("[user] service unusable (initialize=%d); read the name from disk instead", bl_init_rc);
        }

        return bl_user_ready = 1;
    }

    static int said;
    int why = lrc < 0 ? lrc : bl_name_err;

    if (said != why)
    {
        said = why;
        dbg("[user] no name available: module=%d initialize=%d loginlist=%d lastname=%d", bl_module_ok, bl_init_rc, lrc,
            bl_name_err);
    }

    out[0] = 0;

    return 0;
}

// finds a key in a param.sfo and hands back where its value is
static int bl_sfo_find(const uint8_t *sfo, size_t got, const char *key, size_t *off, size_t *len)
{
    uint32_t keys, data, count;

    if (got < 20 || memcmp(sfo, "\0PSF", 4))
        return 0;

    memcpy(&keys, sfo + 8, 4);
    memcpy(&data, sfo + 12, 4);
    memcpy(&count, sfo + 16, 4);

    if (keys >= got || data >= got || count > 512)
        return 0;

    size_t klen = strlen(key) + 1;

    for (uint32_t i = 0; i < count; i++)
    {
        size_t entry = 20 + (size_t)i * 16;
        uint16_t key_off;
        uint32_t vlen, val_off;

        if (entry + 16 > got)
            break;

        memcpy(&key_off, sfo + entry, 2);
        memcpy(&vlen, sfo + entry + 4, 4);
        memcpy(&val_off, sfo + entry + 12, 4);

        size_t k = keys + key_off;
        size_t v = data + val_off;

        if (k >= got || got - k < klen || memcmp(sfo + k, key, klen))
            continue;

        if (v >= got || !vlen)
            return 0;

        *off = v;
        *len = vlen < got - v ? vlen : got - v;

        return 1;
    }

    return 0;
}

static int bl_sfo_str(const uint8_t *sfo, size_t got, const char *key, char *out, size_t outlen)
{
    size_t off, len;

    out[0] = 0;

    if (!bl_sfo_find(sfo, got, key, &off, &len))
        return 0;

    size_t n = len < outlen ? len : outlen - 1;

    memcpy(out, sfo + off, n);
    out[n] = 0;

    return out[0] != 0;
}

static long bl_sfo_int(const uint8_t *sfo, size_t got, const char *key)
{
    size_t off, len;
    uint32_t v;

    if (!bl_sfo_find(sfo, got, key, &off, &len) || len < 4)
        return -1;

    memcpy(&v, sfo + off, 4);

    return (long)v;
}

static size_t bl_json_string_end(const char *b, size_t n, size_t i)
{
    for (i++; i < n; i++)
    {
        if (b[i] == '\\')
        {
            i++;
            continue;
        }

        if (b[i] == '"')
            return i + 1;
    }

    return n;
}

static size_t bl_json_end(const char *b, size_t n, size_t i)
{
    int depth = 0;

    for (; i < n; i++)
    {
        if (b[i] == '"')
        {
            i = bl_json_string_end(b, n, i) - 1;
            continue;
        }

        if (b[i] == '{' || b[i] == '[')
            depth++;
        else if ((b[i] == '}' || b[i] == ']') && --depth <= 0)
            return i + 1;
    }

    return n;
}

static size_t bl_json_value(const char *b, size_t n, size_t from, size_t to, const char *key)
{
    size_t klen = strlen(key);

    if (to > n)
        to = n;

    for (size_t i = from; i + klen + 1 < to; i++)
    {
        if (b[i] != '"')
            continue;

        if (!memcmp(b + i + 1, key, klen) && b[i + 1 + klen] == '"')
        {
            size_t j = i + klen + 2;

            while (j < to && (b[j] == ' ' || b[j] == '\t' || b[j] == '\n' || b[j] == '\r'))
                j++;

            if (j < to && b[j] == ':')
            {
                for (j++; j < to && (b[j] == ' ' || b[j] == '\t' || b[j] == '\n' || b[j] == '\r'); j++)
                    ;

                if (j < to)
                    return j;
            }
        }

        i = bl_json_string_end(b, n, i) - 1;
    }

    return 0;
}

static int bl_json_str(const char *b, size_t n, size_t i, char *out, size_t outlen)
{
    size_t o = 0;

    out[0] = 0;

    if (i >= n || b[i] != '"')
        return 0;

    for (i++; i < n && o + 1 < outlen; i++)
    {
        char c = b[i];

        if (c == '"')
            break;

        if (c == '\\')
        {
            if (++i >= n)
                break;

            switch (b[i])
            {
                case 'u':
                    i += 4;

                    c = '?';
                    break;
                case 'n':
                case 'r':
                case 't':
                case 'b':
                case 'f':
                    c = ' ';
                    break;
                default:
                    c = b[i];
            }
        }

        out[o++] = c;
    }

    out[o] = 0;

    return out[0] != 0;
}

static int bl_json_title(const char *b, size_t n, char *out, size_t outlen)
{
    static const char *langs[] = {"en-US", "en-GB"};
    size_t loc = bl_json_value(b, n, 0, n, "localizedParameters");
    char def[24];

    out[0] = 0;

    if (loc && b[loc] == '{')
    {
        size_t end = bl_json_end(b, n, loc);

        for (unsigned l = 0; l < sizeof langs / sizeof *langs; l++)
        {
            size_t o = bl_json_value(b, n, loc, end, langs[l]);

            if (!o || b[o] != '{')
                continue;

            size_t t = bl_json_value(b, n, o, bl_json_end(b, n, o), "titleName");

            if (t && bl_json_str(b, n, t, out, outlen))
                return 1;
        }

        size_t d = bl_json_value(b, n, loc, end, "defaultLanguage");

        if (d && bl_json_str(b, n, d, def, sizeof def) && def[0])
        {
            size_t o = bl_json_value(b, n, loc, end, def);

            if (o && b[o] == '{')
            {
                size_t t = bl_json_value(b, n, o, bl_json_end(b, n, o), "titleName");

                if (t && bl_json_str(b, n, t, out, outlen))
                    return 1;
            }
        }
    }

    size_t t = bl_json_value(b, n, 0, n, "titleName");

    return t && bl_json_str(b, n, t, out, outlen);
}

// keeps plain ASCII only (some titles carry Sony's private symbols), one space between words
static void bl_ascii_only(char *s)
{
    size_t w = 0;

    for (size_t r = 0; s[r]; r++)
    {
        unsigned char c = (unsigned char)s[r];

        if (c < 0x20 || c > 0x7e)
            continue;

        if (c == ' ' && (!w || s[w - 1] == ' '))
            continue;

        s[w++] = (char)c;
    }

    while (w && s[w - 1] == ' ')
        w--;

    s[w] = 0;
}

static long bl_json_int(const char *b, size_t n, const char *key)
{
    size_t i = bl_json_value(b, n, 0, n, key);

    if (!i || i >= n || b[i] < '0' || b[i] > '9')
        return -1;

    long v = 0;

    for (; i < n && b[i] >= '0' && b[i] <= '9' && v < 100000000L; i++)
        v = v * 10 + (b[i] - '0');

    return v;
}

// PS4: a game is CATEGORY gd (gdO for PS2 classics, gp once updated) and isn't filed under TV & Video
static void bl_sfo_app(const uint8_t *sfo, size_t got, struct bl_app *app)
{
    static const char *names[] = {"TITLE_01", "TITLE_18", "TITLE"};
    char cat[8];

    for (unsigned i = 0; i < sizeof names / sizeof *names && !app->name[0]; i++)
        bl_sfo_str(sfo, got, names[i], app->name, sizeof app->name);

    // APP_VER is meant to be the installed version and VERSION the master, but
    // packages disagree: an installed update raises APP_VER (01.00 -> 01.41) while
    // many merged packages raise VERSION instead and leave APP_VER at 01.00. Both
    // are "NN.NN", so the higher one is the version the console actually runs.
    char master[sizeof app->ver];

    bl_sfo_str(sfo, got, "APP_VER", app->ver, sizeof app->ver);

    if (bl_sfo_str(sfo, got, "VERSION", master, sizeof master) &&
        (!app->ver[0] || (strlen(master) == strlen(app->ver) && strcmp(master, app->ver) > 0)))
        memcpy(app->ver, master, sizeof master);

    // once an update is installed the console swaps in the patch's param.sfo, whose
    // CATEGORY is gp - an updated game is still a game
    if (bl_sfo_str(sfo, got, "CATEGORY", cat, sizeof cat) && strcmp(cat, "gd") && strcmp(cat, "gdO") &&
        strcmp(cat, "gp") && strcmp(cat, "gpO"))
        app->media = 1;

    if (bl_sfo_int(sfo, got, "DISP_LOCATION_1") == 1)
        app->media = 1;
}

// PS5: applicationCategoryType 0 is a game, everything else is a media or system app
static void bl_json_app(const char *b, size_t n, struct bl_app *app)
{
    bl_json_title(b, n, app->name, sizeof app->name);

    size_t v = bl_json_value(b, n, 0, n, "contentVersion");

    if (v)
        bl_json_str(b, n, v, app->ver, sizeof app->ver);

    if (bl_json_int(b, n, "applicationCategoryType") > 0)
        app->media = 1;
}

// looks up a running title's name, version and whether it's a game, from param.sfo or param.json
static int bl_app_info(const char *id, struct bl_app *app)
{
    static const char *shapes[] = {
        "/system_data/priv/appmeta/%s/param.sfo",
        "/system_data/priv/appmeta/%s/param.json",
        "/user/appmeta/%s/param.sfo",
        "/user/appmeta/%s/param.json",
        "/system_data/priv/appmeta/external/%s/param.sfo",
        "/system_data/priv/appmeta/external/%s/param.json",
        "/user/appmeta/external/%s/param.sfo",
        "/user/appmeta/external/%s/param.json",
        "/system_ex/app/%s/sce_sys/param.sfo",
        "/system_ex/app/%s/sce_sys/param.json",
        "/system/vsh/app/%s/sce_sys/param.sfo",
        "/system/vsh/app/%s/sce_sys/param.json",
    };

    static uint8_t meta[65536];

    memset(app, 0, sizeof *app);

    if (!id || !id[0])
        return 0;

    for (unsigned d = 0; d < sizeof shapes / sizeof *shapes; d++)
    {
        char path[256];
        snprintf(path, sizeof path, shapes[d], id);

        int fd = open(path, O_RDONLY);

        if (fd < 0)
            continue;

        ssize_t n = read(fd, meta, sizeof meta);
        close(fd);

        if (n <= 20)
            continue;

        if (memcmp(meta, "\0PSF", 4))
            bl_json_app((const char *)meta, (size_t)n, app);
        else
            bl_sfo_app(meta, (size_t)n, app);

        bl_ascii_only(app->name);
        bl_ascii_only(app->ver);

        if (app->name[0])
            return 1;

        memset(app, 0, sizeof *app);
    }

    return 0;
}

// everyone signed in, whoever is playing first. each is a 4 byte user id, the name's length and the name.
// the id stays the same when somebody renames, so the relay can tell a new name from a new person
static int bl_put_users(uint8_t *out, size_t *len)
{
    struct bl_login_users list;
    int first = -1;

    *len = 0;

    for (int i = 0; i < BL_MAX_LOGIN_USERS; i++)
        list.user_id[i] = -1;

    if (sceUserServiceGetLoginUserIdList(&list) < 0)
        return 0;

    if ((sceUserServiceGetForegroundUser(&first) < 0 || first < 0) && sceUserServiceGetInitialUser(&first) < 0)
        first = -1;

    for (int rest = 0; rest < 2; rest++)
        for (int i = 0; i < BL_MAX_LOGIN_USERS; i++)
        {
            int id = list.user_id[i];
            char name[BL_USER_NAME + 1];

            if (id < 0 || (id != first) != rest || !bl_name_of(id, name, sizeof name))
                continue;

            size_t nl = strlen(name);

            out[(*len)++] = (uint8_t)(id >> 24);
            out[(*len)++] = (uint8_t)(id >> 16);
            out[(*len)++] = (uint8_t)(id >> 8);
            out[(*len)++] = (uint8_t)id;
            out[(*len)++] = (uint8_t)nl;
            memcpy(out + *len, name, nl);

            *len += nl;
        }

    return 1;
}

static void send_about(void)
{
    static const char build[] = __DATE__ " " __TIME__;
    uint8_t p[2 + 2 + sizeof build + 3 + 2 + 2 * BL_ABOUT_PORTS + 2 + IFNAMSIZ + 6 + 6 + 10 + 6 + 2 + BL_NET_LEN + 8 + 2 + BL_VER_MAX +
              2 + BL_USERS_LEN] =
        {0, BL_CTL_ABOUT};
    size_t n = 2;

    p[n++] = ABOUT_BUILD;
    p[n++] = (uint8_t)(sizeof build - 1);
    memcpy(p + n, build, sizeof build - 1);

    n += sizeof build - 1;

    p[n++] = ABOUT_UPDATE;
    p[n++] = 1;
    p[n++] = (uint8_t)bl_update_state;

    uint16_t open_ports[BL_ABOUT_PORTS];
    unsigned np = 0;

    pthread_mutex_lock(&auto_lock);

    for (unsigned i = 0; i < auto_local.np && np < BL_ABOUT_PORTS; i++)
        open_ports[np++] = auto_local.ports[i];

    pthread_mutex_unlock(&auto_lock);

    p[n++] = ABOUT_PORTS;
    p[n++] = (uint8_t)(np * 2);

    for (unsigned i = 0; i < np; i++)
    {
        p[n++] = (uint8_t)(open_ports[i] >> 8);
        p[n++] = (uint8_t)open_ports[i];
    }

    size_t il = strnlen(ifname, IFNAMSIZ);

    p[n++] = ABOUT_LINK;
    p[n++] = (uint8_t)il;
    memcpy(p + n, ifname, il);

    n += il;

    uint32_t counts[2] = {(uint32_t)stat_reconnects, (uint32_t)(stat_tx_drop + stat_inj_drop)};

    for (int c = 0; c < 2; c++)
    {
        p[n++] = (uint8_t)(c ? ABOUT_DROPS : ABOUT_RECONNECTS);
        p[n++] = 4;
        p[n++] = (uint8_t)(counts[c] >> 24);
        p[n++] = (uint8_t)(counts[c] >> 16);
        p[n++] = (uint8_t)(counts[c] >> 8);
        p[n++] = (uint8_t)counts[c];
    }

    uint8_t net[BL_NET_LEN];

    if (bl_netinfo(net))
    {
        p[n++] = ABOUT_NET;
        p[n++] = BL_NET_LEN;
        memcpy(p + n, net, BL_NET_LEN);

        n += BL_NET_LEN;
    }

    if (bl_gw_via || bl_link_mbps != 0xffff)
    {
        p[n++] = ABOUT_GW;
        p[n++] = 6;
        p[n++] = (uint8_t)(bl_gw_rtt10 >> 8);
        p[n++] = (uint8_t)bl_gw_rtt10;
        p[n++] = bl_gw_loss;
        p[n++] = bl_gw_via;
        p[n++] = (uint8_t)(bl_link_mbps >> 8);
        p[n++] = (uint8_t)bl_link_mbps;
    }

    size_t vl = strnlen(bl_app_ver, sizeof bl_app_ver);

    p[n++] = ABOUT_APP_VER;
    p[n++] = (uint8_t)vl;
    memcpy(p + n, bl_app_ver, vl);

    n += vl;

    uint8_t nat_type, nat_status;

    if (bl_nat(&nat_type, &nat_status))
    {
        p[n++] = ABOUT_NAT;
        p[n++] = 2;
        p[n++] = nat_type;
        p[n++] = nat_status;
    }

    size_t ul;

    if (bl_put_users(p + n + 2, &ul))
    {
        p[n++] = ABOUT_USERS;
        p[n++] = (uint8_t)ul;

        n += ul;
    }

    pthread_mutex_lock(&tx_lock);

    if (sock_fd >= 0)
        (void)!send(sock_fd, p, n, MSG_DONTWAIT);

    pthread_mutex_unlock(&tx_lock);
}

int bl_np_identity(char *name, size_t n, int32_t *user)
{
    pthread_mutex_lock(&bl_user_lock);

    int found = bl_user_name(name, n);
    int id = -1;

    if (sceUserServiceGetForegroundUser(&id) < 0 || id < 0)
    {
        id = -1;

        if (sceUserServiceGetInitialUser(&id) < 0 || id < 0)
            id = -1;
    }

    *user = id;
    pthread_mutex_unlock(&bl_user_lock);

    return found;
}

void send_identity(void)
{
    pthread_mutex_lock(&bl_user_lock);

    uint8_t packet[29 + BL_TITLE_MAX + 17] = {0, 2, 'B', 'L', 'U', '4'};

#if defined(__PROSPERO__)
    packet[6] = 5;
#elif defined(__ORBIS__)
    packet[6] = 4;
#else
#error Unsupported console SDK
#endif

    memcpy(packet + 7, local_mac, 6);
    memcpy(packet + 13, &seg_self_be, 4);
    memcpy(packet + 17, &primary_ip_be, 4);

    uint32_t fw = htonl(kernel_get_fw_version());
    memcpy(packet + 21, &fw, 4);

    struct timespec up_now = log_started;
    clock_gettime(CLOCK_MONOTONIC, &up_now);

    uint32_t up = htonl((uint32_t)(up_now.tv_sec - log_started.tv_sec));
    memcpy(packet + 25, &up, 4);

    char title_id[AUTO_TITLE] = {0};
    pthread_mutex_lock(&auto_lock);

    if (auto_local.np && auto_owner[0][0])
        memcpy(title_id, auto_owner[0], sizeof title_id);

    pthread_mutex_unlock(&auto_lock);
    title_id[sizeof title_id - 1] = 0;

    // the port scan only names a game while it has a LAN socket open; in menus or
    // between matches it has none, so fall back to whichever game is running
    if (!title_id[0])
        bl_running_game(title_id, sizeof title_id);

    char *label = (char *)packet + 29;
    struct bl_app app;
    int known = bl_app_info(title_id, &app);

    // media apps (YouTube, Netflix...) count as not playing anything
    if (known && app.media)
        title_id[0] = 0;

    if (known && !app.media)
        snprintf(label, BL_TITLE_MAX, "%s", app.name);
    else if (title_id[0])
        snprintf(label, BL_TITLE_MAX, "%s", title_id);

    label[BL_TITLE_MAX - 1] = 0;
    snprintf(bl_app_ver, sizeof bl_app_ver, "%s", known && !app.media ? app.ver : "");

    char *name = (char *)packet + 29 + BL_TITLE_MAX;

    if (!bl_user_name(name, 17))
        snprintf(name, 17, "UNKNOWN");

    name[16] = 0;
    pthread_mutex_lock(&tx_lock);

    if (sock_fd >= 0)
        (void)!send(sock_fd, packet, 30 + BL_TITLE_MAX + strlen(name), MSG_DONTWAIT);

    pthread_mutex_unlock(&tx_lock);
    send_about();
    pthread_mutex_unlock(&bl_user_lock);
}

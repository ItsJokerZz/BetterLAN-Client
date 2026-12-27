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

#include <elf.h>
#include <sys/mman.h>
#include <sys/proc.h>

#include <ptrace.h>

#include "betterlan.h"
#include "identity.h"
#include "log.h"
#include "nines_bridge.h"
#include "nphook.h"
#include "nphook_list.h"
#include "process.h"

#define NPH_MODULE      "libSceNpManager.sprx"
#define NPH_MODULE_PATH "/system/common/lib/" NPH_MODULE
#define NPH_STUB_LEN    14
#define NPH_PAGE        0x4000ul
#define NPH_HITS_SEC    30
#define NPH_NO_NP_SEC   60
#define NPH_POLL_MS     250
#define NPH_TRIES       8

extern const unsigned char nphook_elf[];
extern const unsigned long nphook_elf_size;

static const char *const nph_names[NPH_COUNT] = {
#define NPH_NAME(name) #name,
    NPH_HOOKS(NPH_NAME)
#undef NPH_NAME
};

static pthread_mutex_t nph_lock = PTHREAD_MUTEX_INITIALIZER;
static char nph_state[96] = "idle";

static void nph_set_state(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

static void nph_set_state(const char *fmt, ...)
{
    va_list ap;

    pthread_mutex_lock(&nph_lock);
    va_start(ap, fmt);
    vsnprintf(nph_state, sizeof nph_state, fmt, ap);
    va_end(ap);
    pthread_mutex_unlock(&nph_lock);
}

int nphook_status(char *out, size_t n)
{
    pthread_mutex_lock(&nph_lock);
    int len = snprintf(out, n, "np=%s\n", nph_state);
    pthread_mutex_unlock(&nph_lock);

    return len;
}

static void nph_log(const char *line)
{
    dbg("[np] nineS: %s", line);
}

// looks a symbol up in the embedded hook image's symtab
static int nph_symbol(const char *name, uint64_t *value)
{
    const uint8_t *elf = nphook_elf;
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)elf;

    if (nphook_elf_size < sizeof *eh || memcmp(eh->e_ident, ELFMAG, SELFMAG) || eh->e_shentsize != sizeof(Elf64_Shdr) ||
        eh->e_shoff > nphook_elf_size || eh->e_shnum > (nphook_elf_size - eh->e_shoff) / sizeof(Elf64_Shdr))
        return -1;

    const Elf64_Shdr *sh = (const Elf64_Shdr *)(elf + eh->e_shoff);

    for (unsigned i = 0; i < eh->e_shnum; i++)
    {
        if (sh[i].sh_type != SHT_SYMTAB || sh[i].sh_link >= eh->e_shnum || sh[i].sh_offset > nphook_elf_size ||
            sh[i].sh_size > nphook_elf_size - sh[i].sh_offset)
            continue;

        const Elf64_Shdr *str = &sh[sh[i].sh_link];

        if (str->sh_offset > nphook_elf_size || str->sh_size > nphook_elf_size - str->sh_offset)
            continue;

        const Elf64_Sym *sym = (const Elf64_Sym *)(elf + sh[i].sh_offset);
        const char *names = (const char *)elf + str->sh_offset;

        for (uint64_t k = 0; k < sh[i].sh_size / sizeof *sym; k++)
            if (sym[k].st_shndx != SHN_UNDEF && sym[k].st_name < str->sh_size &&
                !strncmp(names + sym[k].st_name, name, str->sh_size - sym[k].st_name))
            {
                *value = sym[k].st_value;
                return 0;
            }
    }

    return -1;
}

static int nph_image_ok(void)
{
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)nphook_elf;
    const Elf64_Phdr *ph = (const Elf64_Phdr *)(nphook_elf + eh->e_phoff);

    for (unsigned i = 0; i < eh->e_phnum; i++)
        if (ph[i].p_type == PT_LOAD && ph[i].p_memsz)
            return ph[i].p_vaddr == 0;

    return 0;
}

// asks the console's own NP state from this process; -1 when it can't tell
// a PS5 payload can't: sceNpGetState hits an unresolved import there and the kernel stops BetterLAN
static int nph_console_signed_in(int32_t user)
{
#if BL_PLATFORM == 5
    (void)user;

    return -1;
#else
    typedef int32_t (*get_state_t)(int32_t, int32_t *);
    static get_state_t get_state;
    static int tried;

    if (!tried)
    {
        tried = 1;

        void *addr = NULL;
        int h = sceKernelLoadStartModule(NPH_MODULE_PATH, 0, NULL, 0, NULL, NULL);

        if (h >= 0 && sceKernelDlsym(h, "sceNpGetState", &addr) == 0 && addr)
            get_state = (get_state_t)addr;
        else
            dbg("[np] can't ask the console for its PSN state (load=%#x); patching every game", (unsigned)h);
    }

    if (!get_state || user < 0)
        return -1;

    int32_t state = -1;
    int32_t rc = get_state(user, &state);

    if (rc < 0)
    {
        dbg("[np] sceNpGetState(%#x) failed %#x; treating the console as signed out", (unsigned)user, (unsigned)rc);
        return -1;
    }

    return state == 2;
#endif
}

static uint64_t nph_account_id(const char *name, int32_t user)
{
    uint64_t h = 0xcbf29ce484222325ull;

    for (int i = 0; i < 6; i++)
        h = (h ^ local_mac[i]) * 0x100000001b3ull;

    for (int i = 0; i < 4; i++)
        h = (h ^ (uint8_t)((uint32_t)user >> (8 * i))) * 0x100000001b3ull;

    for (; *name; name++)
        h = (h ^ (uint8_t)*name) * 0x100000001b3ull;

    h &= 0x7fffffffffffffffull;

    return h ? h : 1;
}

static int nph_write_text(pid_t pid, uintptr_t at, const void *bytes, size_t len)
{
    uintptr_t page = at & ~(NPH_PAGE - 1);
    size_t span = ((at + len - page) + NPH_PAGE - 1) & ~(NPH_PAGE - 1);

    if (kernel_mprotect(pid, page, span, PROT_READ | PROT_WRITE | PROT_EXEC))
        return -1;

    int rc = pt_copyin(pid, bytes, (intptr_t)at, len);

    if (rc)
        rc = kernel_proc_copyin(pid, bytes, at, len);

    kernel_mprotect(pid, page, span, PROT_READ | PROT_EXEC);

    return rc ? -1 : 0;
}

enum nph_result
{
    NPH_DONE,
    NPH_WAIT,
    NPH_RETRY
};

struct nph_game
{
    pid_t pid;
    int tries;
    char title[16];
    unsigned handle;
    uintptr_t hits;
};

// a debugger or loader still has the game, or it's still being started
static int nph_game_busy(pid_t pid)
{
    long flags = bl_process_flags(pid);

    return flags == -1 || (flags & (P_TRACED | P_INEXEC | P_WEXIT));
}

// the stopped game hasn't run its first instruction yet, so whoever started it may still need it
static int nph_game_at_entry(pid_t pid)
{
    unsigned long entry = kernel_dynlib_entry_addr(pid, 0), base = kernel_dynlib_mapbase_addr(pid, 0);
    struct reg regs;

    if (entry < base)
        entry += base;

    return entry && !pt_getregs(pid, &regs) && (unsigned long)regs.r_rip == entry;
}

// maps the hook image into the stopped game and points each NP export at its replacement
static enum nph_result nph_inject(struct nph_game *g)
{
    uint64_t off_cfg = 0, off_hits = 0, off_fn[NPH_COUNT];
    long target[NPH_COUNT];
    int resolved = 0;

    if (!nph_image_ok() || nph_symbol("nph_cfg", &off_cfg) || nph_symbol("nph_hits", &off_hits))
    {
        dbg("[np] the hook image in this build is broken; not patching");
        nph_set_state("broken image");
        return NPH_DONE;
    }

    for (int i = 0; i < NPH_COUNT; i++)
    {
        char fn[64];

        snprintf(fn, sizeof fn, "nph_%s", nph_names[i]);

        if (nph_symbol(fn, &off_fn[i]))
        {
            dbg("[np] the hook image has no %s; not patching", fn);
            nph_set_state("broken image");
            return NPH_DONE;
        }

        target[i] = kernel_dynlib_dlsym(g->pid, g->handle, nph_names[i]);

        if (target[i] <= 0)
            dbg("[np] %s isn't exported by %s's %s; left alone", nph_names[i], g->title, NPH_MODULE);
        else
            resolved++;
    }

    if (!resolved)
    {
        dbg("[np] none of the PSN checks could be found in %s; nothing to patch", g->title);
        nph_set_state("%s: nothing to patch", g->title);
        return NPH_DONE;
    }

    struct nph_config cfg;
    char name[NPH_NAME_SIZE + 1] = {0};

    memset(&cfg, 0, sizeof cfg);
    cfg.magic = NPH_MAGIC;

    if (!bl_np_identity(name, sizeof name, &cfg.user_id))
        dbg("[np] no local user name; the game will see an empty PSN name");

    memcpy(cfg.online_id, name, strnlen(name, NPH_NAME_SIZE));
    cfg.account_id = nph_account_id(name, cfg.user_id);

#if BL_PLATFORM == 4
    static int ptrace_ready;

    if (!ptrace_ready)
    {
        if (patch_ps4_ptrace())
        {
            dbg("[np] can't enable ptrace on this firmware (errno=%d); PSN patching is off", errno);
            nph_set_state("ptrace unavailable");
            return NPH_DONE;
        }

        ptrace_ready = 1;
    }
#endif

    uintptr_t authid = nb_raise_authid();

    if (pt_attach(g->pid))
    {
        dbg("[np] can't attach to %s (pid %d, errno=%d)", g->title, (int)g->pid, errno);
        nb_restore_authid(authid);
        nph_set_state("%s: attach failed", g->title);
        return NPH_RETRY;
    }

    if (nph_game_at_entry(g->pid))
    {
        pt_detach(g->pid, 0);
        nb_restore_authid(authid);
        return NPH_WAIT;
    }

    int first = 0;

    while (target[first] <= 0)
        first++;

    uint8_t head[2] = {0};

    if (!pt_copyout(g->pid, target[first], head, sizeof head) && head[0] == 0x49 && head[1] == 0xbb)
    {
        pt_detach(g->pid, 0);
        nb_restore_authid(authid);
        dbg("[np] %s was already patched by an earlier BetterLAN", g->title);
        nph_set_state("%s: patched earlier", g->title);
        return NPH_DONE;
    }

    struct nb_image img;

    if (nb_map_image(g->pid, nphook_elf, nphook_elf_size, &img))
    {
        pt_detach(g->pid, 0);
        nb_restore_authid(authid);
        dbg("[np] couldn't map the hooks into %s (nineS error %d)", g->title, img.error);
        nph_set_state("%s: map failed", g->title);
        return NPH_RETRY;
    }

    if (pt_copyin(g->pid, &cfg, img.base + (intptr_t)off_cfg, sizeof cfg))
    {
        pt_munmap(g->pid, img.base, img.size);
        pt_detach(g->pid, 0);
        nb_restore_authid(authid);
        dbg("[np] couldn't write the hook settings into %s (errno=%d)", g->title, errno);
        nph_set_state("%s: map failed", g->title);
        return NPH_RETRY;
    }

    int hooked = 0;

    for (int i = 0; i < NPH_COUNT; i++)
    {
        if (target[i] <= 0)
            continue;

        int alias = 0;

        for (int k = 0; k < i; k++)
            alias |= target[k] == target[i];

        if (alias)
            continue;

        uint8_t stub[NPH_STUB_LEN] = {0x49, 0xbb};
        uint64_t to = (uint64_t)img.base + off_fn[i];

        memcpy(stub + 2, &to, sizeof to);
        stub[10] = 0x41;
        stub[11] = 0xff;
        stub[12] = 0xe3;
        stub[13] = 0x90;

        if (nph_write_text(g->pid, (uintptr_t)target[i], stub, sizeof stub) == 0)
            hooked++;
        else
            dbg("[np] couldn't patch %s in %s (errno=%d)", nph_names[i], g->title, errno);
    }

    if (!hooked)
        pt_munmap(g->pid, img.base, img.size);

    pt_detach(g->pid, 0);
    nb_restore_authid(authid);

    if (!hooked)
    {
        nph_set_state("%s: patch failed", g->title);
        return NPH_RETRY;
    }

    g->hits = (uintptr_t)img.base + off_hits;

    dbg("[np] %s: %d/%d PSN checks now report signed in as '%s' (image %#lx+%#zx)", g->title, hooked, resolved,
        name, (unsigned long)img.base, img.size);
    nph_set_state("%s: %d/%d patched", g->title, hooked, resolved);

    return NPH_DONE;
}

static void nph_report_hits(const struct nph_game *g, uint32_t *last_total)
{
    uint32_t hits[NPH_COUNT], total = 0;

    if (!g->hits || kernel_proc_copyout(g->pid, g->hits, hits, sizeof hits))
        return;

    for (int i = 0; i < NPH_COUNT; i++)
        total += hits[i];

    if (total == *last_total)
        return;

    *last_total = total;

    char line[400];
    size_t used = 0;

    for (int i = 0; i < NPH_COUNT && used < sizeof line; i++)
        if (hits[i])
            used += (size_t)snprintf(line + used, sizeof line - used, " %s=%u", nph_names[i] + 5, hits[i]);

    dbg("[np] %s asked:%s", g->title, used ? line : " nothing yet");
}

void *nphook_thread(void *arg)
{
    (void)arg;

    struct nph_game g;
    pid_t done = 0, seen = 0;
    time_t seen_at = 0, hits_at = 0;
    unsigned wait_ms = 1000;
    uint32_t last_total = 0;
    int was_off = -1, told_no_np = 0;

    memset(&g, 0, sizeof g);
    nb_set_logger(nph_log);

    while (!quit)
    {
        usleep(wait_ms * 1000);
        wait_ms = 1000;

        int off = access(NPH_OFF_FILE, F_OK) == 0;

        if (off != was_off)
        {
            dbg(off ? "[np] PSN patching is off (%s exists)" : "[np] PSN patching is on (create %s to turn it off)",
                NPH_OFF_FILE);
            nph_set_state(off ? "off" : "idle");
            was_off = off;
        }

        if (off)
            continue;

        char title[16];
        pid_t pid = bl_running_game_pid(title, sizeof title);

        if (pid <= 0)
        {
            if (seen)
            {
                dbg("[np] %s closed", g.title[0] ? g.title : "the game");
                nph_set_state("idle");
            }

            memset(&g, 0, sizeof g);
            done = seen = 0;
            continue;
        }

        time_t now = time(NULL);

        if (pid == done)
        {
            if (g.hits && now - hits_at >= NPH_HITS_SEC)
            {
                hits_at = now;
                nph_report_hits(&g, &last_total);
            }

            continue;
        }

        if (pid != seen)
        {
            memset(&g, 0, sizeof g);
            g.pid = seen = pid;
            snprintf(g.title, sizeof g.title, "%s", title);
            seen_at = now;
            told_no_np = 0;
            last_total = 0;
            nph_set_state("%s: waiting for %s", g.title, NPH_MODULE);
        }

        if (kernel_dynlib_handle(pid, NPH_MODULE, &g.handle) != 0)
        {
            if (!told_no_np && now - seen_at >= NPH_NO_NP_SEC)
            {
                told_no_np = 1;
                dbg("[np] %s hasn't loaded %s; nothing to patch yet", g.title, NPH_MODULE);
            }

            continue;
        }

        if (nph_game_busy(pid))
        {
            wait_ms = NPH_POLL_MS;
            continue;
        }

        char name[NPH_NAME_SIZE + 1];
        int32_t user = -1;

        bl_np_identity(name, sizeof name, &user);

        if (nph_console_signed_in(user) == 1)
        {
            dbg("[np] this console is signed in to PSN; leaving %s's PSN checks alone", g.title);
            nph_set_state("%s: signed in, not patched", g.title);
            done = pid;
            continue;
        }

        enum nph_result result = nph_inject(&g);

        if (result == NPH_WAIT)
        {
            wait_ms = NPH_POLL_MS;
        }
        else if (result == NPH_RETRY && ++g.tries < NPH_TRIES)
        {
            wait_ms = (unsigned)g.tries * 2 * NPH_POLL_MS;
        }
        else
        {
            if (result == NPH_RETRY)
                dbg("[np] giving up on %s after %d tries", g.title, g.tries);

            done = pid;
            hits_at = now;
        }
    }

    return NULL;
}

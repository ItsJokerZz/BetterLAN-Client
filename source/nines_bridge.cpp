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

#include <cstring>
#include <sys/mman.h>

#include <nineS.hpp>

#ifdef __ORBIS__
#include <ps4/kernel.h>
#else
#include <ps5/kernel.h>
#endif

#include "nines_bridge.h"

namespace {

void (*g_sink)(const char *line);
pid_t g_protect_pid;
const ElfMap *g_protect_map;

void forward(const char *line) {
  if (!g_sink)
    return;

  char copy[256];
  size_t n = strnlen(line, sizeof copy - 1);

  memcpy(copy, line, n);

  while (n && (copy[n - 1] == '\n' || copy[n - 1] == '\r'))
    n--;

  copy[n] = 0;
  g_sink(copy);
}

void protect(uintptr_t offset, size_t size, int prot) {
  if ((prot & PROT_EXEC) && g_protect_map && g_protect_map->base)
    kernel_mprotect(g_protect_pid, g_protect_map->base + offset, size, prot);
}

} // namespace

extern "C" void nb_set_logger(void (*sink)(const char *line)) {
  g_sink = sink;
  set_logger(sink ? forward : nullptr);
}

extern "C" uintptr_t nb_raise_authid(void) {
#ifdef __PROSPERO__
  return set_proc_authid(PTRACE_AUTHID);
#else
  return 0;
#endif
}

extern "C" void nb_restore_authid(uintptr_t previous) {
#ifdef __PROSPERO__
  if (previous)
    set_proc_authid(previous);
#else
  (void)previous;
#endif
}

extern "C" int nb_map_image(pid_t pid, const void *elf, size_t size,
                            struct nb_image *out) {
  static const char *const no_modules[1] = {nullptr};
  ElfMap map;

  map.modules = no_modules;
  map.module_count = 0;
  map.protect = protect;

  g_protect_pid = pid;
  g_protect_map = &map;

  uintptr_t entry = map_elf(pid, elf, size, map);

  g_protect_map = nullptr;

  memset(out, 0, sizeof *out);
  out->error = static_cast<int>(map.error);

  if (!entry)
    return -1;

  out->base = map.base;
  out->size = map.size;

  return 0;
}

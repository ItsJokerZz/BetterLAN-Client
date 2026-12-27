# Copyright (C) 2026 ItsJokerZz
#
# This program is free software; you can redistribute it and/or modify it
# under the terms of the GNU General Public License as published by the
# Free Software Foundation; either version 3, or (at your option) any
# later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; see the file LICENSE. If not, see
# <http://www.gnu.org/licenses/>.

ELF   := output/betterlan-$(PLATFORM).elf
BUILD := build/$(PLATFORM)

DEPS_REPO  ?= https://github.com/ps-payload-dev
DEPS       := deps
DEP_REPO_lib-ptrace := lib-ptrace
DEP_REPO_elfldr     := elfldr-nxg
DEP_REPO_nines      := NineS
PTRACE_DIR := $(DEPS)/lib-ptrace
ELFLDR_DIR := $(DEPS)/elfldr
NINES_DIR  := $(DEPS)/nines
PTRACE_LIB := $(PTRACE_DIR)/build/$(PLATFORM)/libptrace.a
ELFLDR_LIB := $(ELFLDR_DIR)/build/$(PLATFORM)/lib-elfldr.a
NINES_LIB  := $(NINES_DIR)/build/$(PLATFORM)/libnineS.a
DEP_HEADERS := -I$(NINES_DIR)/headers -I$(PTRACE_DIR)/headers -I$(ELFLDR_DIR)/headers

CFLAGS   := -Wall -Werror -g $(ARCH) -Iinclude -Ivendor/monocypher -I$(PTRACE_DIR)/headers
CXXFLAGS := -std=c++2b -Wall -Werror -g $(ARCH) -fno-exceptions -fno-rtti -Iinclude $(DEP_HEADERS)

NPHOOK_CFLAGS := -O2 -fPIC -ffreestanding -fno-builtin -fno-stack-protector -mstackrealign \
                 -Wall -Werror -Iinclude -Inphook
NPHOOK_LDFLAGS := -shared -Bsymbolic --no-undefined -z max-page-size=0x4000 -z common-page-size=0x4000 \
                  -z norelro --hash-style=sysv -e nph_entry

SRC    := $(wildcard source/*.c)
CXXSRC := $(wildcard source/*.cpp)
CRYPTO := vendor/monocypher/monocypher.c vendor/monocypher/monocypher-ed25519.c
OBJ    := $(SRC:source/%.c=$(BUILD)/%.o) $(CXXSRC:source/%.cpp=$(BUILD)/%.o) \
          $(CRYPTO:vendor/monocypher/%.c=$(BUILD)/%.o) $(BUILD)/nphook_blob.o
HEADERS := $(wildcard include/*.h $(PTRACE_DIR)/headers/*.h)

.PHONY: all deploy clean
all: $(ELF)

$(PTRACE_DIR)/.git $(ELFLDR_DIR)/.git $(NINES_DIR)/.git:
	@mkdir -p $(DEPS)
	git submodule update --init $(patsubst %/.git,%,$@) 2>/dev/null || \
	  git clone --depth 1 $(DEPS_REPO)/$(DEP_REPO_$(notdir $(patsubst %/.git,%,$@))).git $(patsubst %/.git,%,$@)

$(PTRACE_LIB): $(wildcard $(PTRACE_DIR)/source/*.c $(PTRACE_DIR)/headers/*.h) | $(PTRACE_DIR)/.git
	$(MAKE) -C $(PTRACE_DIR) PLATFORM=$(PLATFORM)

$(ELFLDR_LIB): $(PTRACE_LIB) | $(ELFLDR_DIR)/.git
	$(MAKE) -C $(ELFLDR_DIR) PLATFORM=$(PLATFORM) PTRACE_DIR=../lib-ptrace build/$(PLATFORM)/lib-elfldr.a

$(NINES_LIB): $(PTRACE_LIB) $(ELFLDR_LIB) | $(NINES_DIR)/.git
	$(MAKE) -C $(NINES_DIR) PLATFORM=$(PLATFORM) PTRACE_DIR=../lib-ptrace ELFLDR_DIR=../elfldr

$(BUILD)/%.o: source/%.c $(HEADERS) | $(PTRACE_DIR)/.git
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD)/%.o: source/%.cpp $(HEADERS) | $(NINES_DIR)/.git $(ELFLDR_DIR)/.git $(PTRACE_DIR)/.git
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/%.o: vendor/monocypher/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD)/image/nphook.o: nphook/nphook.c nphook/orbis_np.h include/nphook_list.h
	@mkdir -p $(dir $@)
	$(CC) $(NPHOOK_CFLAGS) -c $< -o $@

$(BUILD)/image/nphook.elf: $(BUILD)/image/nphook.o
	$(SDK_BIN)/ld.lld $(NPHOOK_LDFLAGS) -o $@ $<

$(BUILD)/nphook_blob.c: $(BUILD)/image/nphook.elf
	{ echo '__attribute__((aligned(16))) const unsigned char nphook_elf[] = {'; \
	  od -An -v -tx1 $< | sed 's/\([0-9a-f][0-9a-f]\)/0x\1,/g'; \
	  echo '};'; \
	  echo 'const unsigned long nphook_elf_size = sizeof nphook_elf;'; } > $@

$(BUILD)/nphook_blob.o: $(BUILD)/nphook_blob.c
	$(CC) $(CFLAGS) -c $< -o $@

$(ELF): $(OBJ) $(NINES_LIB) $(ELFLDR_LIB) $(PTRACE_LIB)
	@mkdir -p $(dir $@)
	$(CXX) -o $@ $(OBJ) $(NINES_LIB) $(ELFLDR_LIB) $(PTRACE_LIB) $(LIBS)

deploy: $(ELF)
	$(DEPLOY) -h $(DEPLOY_HOST) -p $(DEPLOY_PORT) $(ELF)

clean:
	rm -rf $(BUILD) $(ELF)

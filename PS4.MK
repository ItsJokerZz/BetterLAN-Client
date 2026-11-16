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

.DEFAULT_GOAL := all
ifndef PS4_PAYLOAD_SDK
$(error PS4_PAYLOAD_SDK isn't set, point it at your PS4 payload SDK)
endif

include $(PS4_PAYLOAD_SDK)/toolchain/orbis.mk

PS4_HOST := ps4
PS4_PORT := 9090
ELF := output/betterlan-ps4.elf
CFLAGS := -Wall -Werror -g -Iinclude -Ivendor/monocypher
SRC := $(wildcard source/*.c)
CRYPTO := vendor/monocypher/monocypher.c vendor/monocypher/monocypher-ed25519.c

.PHONY: all deploy clean
all: $(ELF)

$(ELF): $(SRC) $(wildcard include/*.h) $(CRYPTO) PS4.MK
	mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -o $@ $(SRC) $(CRYPTO) -lpthread -lSceUserService -lSceSysmodule -lSceNet -lSceNetCtl -lkernel

deploy: $(ELF)
	$(PS4_DEPLOY) -h $(PS4_HOST) -p $(PS4_PORT) $(ELF)

clean:
	rm -f $(ELF)

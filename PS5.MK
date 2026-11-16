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
ifndef PS5_PAYLOAD_SDK
$(error PS5_PAYLOAD_SDK isn't set, point it at your PS5 payload SDK)
endif

include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk

PS5_HOST := ps5
PS5_PORT := 9021
ELF := output/betterlan-ps5.elf
CFLAGS := -Wall -Werror -g -Iinclude -Ivendor/monocypher
SRC := $(wildcard source/*.c)
CRYPTO := vendor/monocypher/monocypher.c vendor/monocypher/monocypher-ed25519.c

.PHONY: all deploy clean
all: $(ELF)

$(ELF): $(SRC) $(wildcard include/*.h) $(CRYPTO) PS5.MK
	mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -o $@ $(SRC) $(CRYPTO) -lpthread -lSceUserService -lSceSysmodule -lSceNet -lSceNetCtl -lSceNotification -lkernel

deploy: $(ELF)
	$(PS5_DEPLOY) -h $(PS5_HOST) -p $(PS5_PORT) $(ELF)

clean:
	rm -f $(ELF)

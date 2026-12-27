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
.PHONY: all ps4 ps5 lib-ptrace clean distclean

all: ps4 ps5

ps4: lib-ptrace
	$(MAKE) -f PS4.MK

ps5: lib-ptrace
	$(MAKE) -f PS5.MK

# every build uses the newest lib-ptrace; without a connection it keeps the one it has
lib-ptrace:
	@git submodule update --init --remote deps/lib-ptrace || \
	  echo "lib-ptrace couldn't be updated; building with the copy in deps/"

clean:
	rm -rf build output/betterlan-ps4.elf output/betterlan-ps5.elf

# also drops the fetched lib-ptrace, elfldr and nineS checkouts
distclean: clean
	rm -rf deps

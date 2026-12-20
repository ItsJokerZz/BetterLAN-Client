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

PLATFORM    := ps4
ARCH        := -mstackrealign
SDK_BIN     := $(PS4_PAYLOAD_SDK)/bin
DEPLOY      := $(PS4_DEPLOY)
DEPLOY_HOST := ps4
DEPLOY_PORT := 9090
LIBS        := -lpthread -lSceUserService -lSceSysmodule -lSceNet -lSceNetCtl -lkernel_sys -lkernel

include BUILD.MK

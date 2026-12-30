# Makefile for offset_finder (user-mode offline analyzer).
# Required: ZYDIS_DIR (path to Zydis v4 source tree).
# Optional: CC (default gcc), BUILD_DIR (default ./build).

ifeq ($(ZYDIS_DIR),)
$(error Please set ZYDIS_DIR to the Zydis v4 source directory, e.g. make ZYDIS_DIR=<path-to-zydis>)
endif

CC ?= gcc
BUILD_DIR ?= ./build
HERE := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))

ZYDIS_SRC_NAMES := Decoder.c DecoderData.c Formatter.c FormatterATT.c FormatterBase.c \
    FormatterBuffer.c FormatterIntel.c MetaInfo.c Mnemonic.c Register.c \
    Segment.c SharedData.c String.c Utils.c Zydis.c
ZYCORE_SRC_NAMES := Allocator.c Format.c List.c String.c Vector.c Zycore.c

ZYDIS_SRCS := $(addprefix $(ZYDIS_DIR)/src/,$(ZYDIS_SRC_NAMES))
ZYCORE_SRCS := $(addprefix $(ZYDIS_DIR)/dependencies/zycore/src/,$(ZYCORE_SRC_NAMES))
LOCAL_SRCS := $(HERE)main.c $(HERE)of_pe.c $(HERE)of_rules.c $(HERE)of_pdb.c

CFLAGS := -O2 -Wall -Wextra -Werror -DZYCORE_STATIC_BUILD -DZYDIS_STATIC_BUILD \
    -I$(HERE) -I$(ZYDIS_DIR)/include -I$(ZYDIS_DIR)/src -I$(ZYDIS_DIR)/dependencies/zycore/include
LDLIBS := -ldbghelp

TARGET := $(BUILD_DIR)/offset_finder.exe

.PHONY: all clean

all: $(TARGET)

$(TARGET):
	mkdir -p "$(BUILD_DIR)"
	$(CC) $(CFLAGS) $(LOCAL_SRCS) $(ZYDIS_SRCS) $(ZYCORE_SRCS) -o "$(TARGET)" $(LDLIBS)

clean:
	rm -f "$(TARGET)"

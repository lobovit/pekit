# PeKit Native - portable C PE report generator
CC ?= cc
CFLAGS ?= -O2 -std=c11 -Wall -Wextra -Wpedantic
LDFLAGS ?=
LDLIBS ?= -lm

SRC = src/main.c src/pe.c src/report.c src/hash.c
HDR = src/pekit.h src/hash.h
TARGET = pekit

ifeq ($(OS),Windows_NT)
TARGET := pekit.exe
RM_CMD := cmd /C "del /Q /F pekit.exe pekit 2>NUL & exit 0"
else
TARGET := pekit
RM_CMD := rm -f pekit pekit.exe
endif

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(SRC) $(HDR)
	$(CC) $(CFLAGS) -o $@ $(SRC) $(LDFLAGS) $(LDLIBS)

clean:
	-$(RM_CMD)

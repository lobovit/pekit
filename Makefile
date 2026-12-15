# PeKit Native - portable C PE report generator
CC ?= cc
CFLAGS ?= -O2 -std=c11 -Wall -Wextra -Wpedantic -Wshadow -Wformat=2 -Wnull-dereference
LDFLAGS ?=
LDLIBS ?= -lm
CLANG_FORMAT ?= clang-format
CLANG_TIDY ?= clang-tidy
TIDYFLAGS ?= -std=c11 -Isrc -D_CRT_SECURE_NO_WARNINGS

SRC = src/main.c src/pe.c src/report.c src/hash.c
HDR = src/pekit.h src/hash.h
TEST_SRC = tests/test_pekit.c src/pe.c src/hash.c
ANALYZE_SRC = $(SRC) tests/test_pekit.c
FORMAT_SRC = $(SRC) $(HDR) tests/test_pekit.c

ifeq ($(OS),Windows_NT)
EXE := .exe
RM_CMD := cmd /C "del /Q /F pekit.exe pekit tests\\test_pekit.exe 2>NUL & exit 0"
else
EXE :=
RM_CMD := rm -f pekit pekit.exe tests/test_pekit
endif

TARGET := pekit$(EXE)
TEST_TARGET := tests/test_pekit$(EXE)

.PHONY: all clean test check format format-check analyze lint

all: $(TARGET)

$(TARGET): $(SRC) $(HDR)
	$(CC) $(CFLAGS) -o $@ $(SRC) $(LDFLAGS) $(LDLIBS)

$(TEST_TARGET): $(TEST_SRC) $(HDR)
	$(CC) $(CFLAGS) -Isrc -o $@ $(TEST_SRC) $(LDFLAGS) $(LDLIBS)

test: $(TEST_TARGET)
	./$(TEST_TARGET)

check: format-check test analyze

format:
	$(CLANG_FORMAT) -i $(FORMAT_SRC)

format-check:
	$(CLANG_FORMAT) --dry-run --Werror $(FORMAT_SRC)

analyze:
	$(CLANG_TIDY) $(ANALYZE_SRC) -- $(TIDYFLAGS)

lint: format-check analyze

clean:
	-$(RM_CMD)

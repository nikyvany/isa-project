# Makefile for isa-dnsproxy
# Created with AI assistance (Claude, Anthropic).

CC ?= cc
# _DEFAULT_SOURCE: with -std=c17 glibc hides POSIX/BSD functions (getaddrinfo, sigaction, ...)
CFLAGS ?= -O2
CFLAGS += -std=c17 -Wall -Wextra -pedantic -D_DEFAULT_SOURCE
# libcurl (DoH transport): flags from pkg-config when available, plain -lcurl otherwise
CURL_CFLAGS := $(shell pkg-config --cflags libcurl 2>/dev/null)
CURL_LIBS := $(shell pkg-config --libs libcurl 2>/dev/null || echo -lcurl)
CFLAGS += $(CURL_CFLAGS)
LDLIBS += $(CURL_LIBS)

TARGET := isa-dnsproxy
SRC_DIR := src
BUILD_DIR := build
SRCS := $(wildcard $(SRC_DIR)/*.c)
OBJS := $(patsubst $(SRC_DIR)/%.c,$(BUILD_DIR)/%.o,$(SRCS))
DEPS := $(OBJS:.o=.d)

.PHONY: all test clean NixDevShellName

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS) $(LDLIBS)

$(BUILD_DIR)/%.o: $(SRC_DIR)/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -MMD -MP -c -o $@ $<

$(BUILD_DIR):
	mkdir -p $@

NixDevShellName:
	@echo c

test: $(TARGET)
	bash tests/run_tests.sh
	python3 tests/test_forwarding.py
	python3 tests/test_tcp.py
	python3 tests/test_messages.py
	python3 tests/test_log.py
	python3 tests/test_blocklist.py
	python3 tests/test_zones.py

clean:
	rm -rf $(BUILD_DIR) $(TARGET) tests/out

-include $(DEPS)

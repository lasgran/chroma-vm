CC ?= gcc
CFLAGS ?= -std=c99 -Wall -Wextra -Werror -O2
LDLIBS = -lm -lcrypto
OPENSSL_CFLAGS =

# Homebrew OpenSSL is keg-only on macOS; Linux keeps the default compiler search path.
ifeq ($(shell uname -s),Darwin)
OPENSSL_PREFIX ?= $(shell brew --prefix openssl@4 2>/dev/null || brew --prefix openssl@3 2>/dev/null || brew --prefix openssl 2>/dev/null)
ifneq ($(OPENSSL_PREFIX),)
OPENSSL_CFLAGS = -I$(OPENSSL_PREFIX)/include
CFLAGS += $(OPENSSL_CFLAGS)
LDLIBS += -L$(OPENSSL_PREFIX)/lib
endif
endif

SRCS = sha256.c ppmc.c json_canon.c uni_norm.c chrm.c chrm_verify.c replay_store.c policy.c owner_ed25519.c chroma_rt.c chroma_exec.c chroma_vm.c chroma_win.c guard.c
OBJS = $(SRCS:.c=.o)

all: chroma_vm chroma_vm_hooks

chroma_vm: $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS) $(LDLIBS)

# Test-only binary for tests/platform_probe.py: same sources, reserve-pause hook compiled in.
# Production chroma_vm never defines CHROMA_TEST_HOOKS.
HOOK_OBJS = $(SRCS:.c=.hooks.o)

chroma_vm_hooks: $(HOOK_OBJS)
	$(CC) $(CFLAGS) -o $@ $(HOOK_OBJS) $(LDLIBS)

%.hooks.o: %.c
	$(CC) $(CFLAGS) -DCHROMA_TEST_HOOKS -c -o $@ $<

chroma_vm_asan: $(wildcard *.c) $(wildcard *.h)
	$(CC) -std=c99 -Wall -Wextra -Werror -O1 -g -fsanitize=address,undefined $(OPENSSL_CFLAGS) -o $@ $(SRCS) $(LDLIBS)

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -f $(OBJS) $(HOOK_OBJS) chroma_vm chroma_vm_hooks chroma_vm_asan

.PHONY: all clean

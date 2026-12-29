CC     ?= gcc
CFLAGS ?= -O2 -g
CFLAGS += -std=gnu11 -Wall -Wextra -Wshadow -Werror
STACK  := src/util.c src/ether.c src/ip.c src/tcp.c
HDRS   := $(wildcard src/*.h)
ASAN   := -O1 -fsanitize=address,undefined -fno-sanitize-recover=all

all: build/tapstack build/test
build/tapstack: $(STACK) src/tap.c src/http.c src/main.c $(HDRS) | build
	$(CC) $(CFLAGS) $(filter %.c,$^) -o $@
build/tapstack-asan: $(STACK) src/tap.c src/http.c src/main.c $(HDRS) | build
	$(CC) $(CFLAGS) $(ASAN) $(filter %.c,$^) -o $@
build/test: $(STACK) tests/test.c $(HDRS) | build
	$(CC) $(CFLAGS) $(filter %.c,$^) -o $@
build/test-asan: $(STACK) tests/test.c $(HDRS) | build
	$(CC) $(CFLAGS) $(ASAN) $(filter %.c,$^) -o $@
build:
	mkdir -p $@

test: build/test build/test-asan       ## no network needed
	build/test unit
	build/test sim 5000
	build/test-asan sim 500
	build/test-asan fuzz 300000
clean:
	rm -rf build
.PHONY: all test clean

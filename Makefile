CC      ?= cc
CFLAGS  ?= -std=c11 -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes -O2 -g
LDFLAGS ?=

# The protocol core (everything except the TUN glue and the entry point).
# Shared by the binary and the host-side test harness.
CORE := src/net.c src/stack.c src/tcp.c src/tcpopt.c src/reasm.c src/pcap.c \
        src/trace.c src/app.c
SRC  := src/main.c src/tun.c $(CORE)
OBJ  := $(SRC:.c=.o)
BIN  := usertcp

TEST_BIN  := tests/test_stack
SIM_BIN   := tests/test_sim
TEST_BINS := $(TEST_BIN) $(SIM_BIN)

.PHONY: all clean test run-linux run-macos

all: $(BIN)

$(BIN): $(OBJ)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^

src/%.o: src/%.c
	$(CC) $(CFLAGS) -c -o $@ $<

# Host-side protocol tests: no TUN, no root. Built directly from sources.
# test_stack drives the stack with hand-built packets; test_sim runs two
# stacks against each other across a seeded lossy link.
test: $(TEST_BINS)
	./$(TEST_BIN)
	./$(SIM_BIN)

$(TEST_BIN): tests/test_stack.c tests/testing.h $(CORE)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_stack.c $(CORE)

$(SIM_BIN): tests/test_sim.c tests/testing.h $(CORE)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_sim.c $(CORE)

clean:
	rm -f $(OBJ) $(BIN) $(TEST_BINS)

# Linux: run scripts/setup-linux.sh first.
run-linux: $(BIN)
	./$(BIN) tun0

# macOS: kernel picks the utun number. Note the name printed by the
# program, then in another terminal run scripts/setup-macos.sh utunN.
run-macos: $(BIN)
	./$(BIN)

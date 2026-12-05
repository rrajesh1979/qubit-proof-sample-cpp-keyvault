# keyvault: sample C/C++ service for the qubit-proof demo.
# Needs OpenSSL 3. Set OPENSSL to its prefix if it is not the Homebrew openssl@3.5 below.
OPENSSL ?= /opt/homebrew/opt/openssl@3.5

CPPFLAGS += -Iinclude -I$(OPENSSL)/include
CFLAGS += -std=c11 -Wall -Wextra -Werror
CXXFLAGS += -std=c++17 -Wall -Wextra -Werror
LDFLAGS += -L$(OPENSSL)/lib -Wl,-rpath,$(OPENSSL)/lib
LDLIBS += -lssl -lcrypto

SRCS = src/wrap.c qubit_proof/qp_pq.c src/receipts.cpp src/tls.c src/legacy_export.c
OBJS = $(patsubst %.cpp,build/%.o,$(patsubst %.c,build/%.o,$(SRCS)))

.PHONY: all test clean

all: build/keyvault_test

build/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

build/%.o: %.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -c $< -o $@

build/keyvault_test: build/tests/test_keyvault.o $(OBJS)
	$(CXX) $(LDFLAGS) $^ $(LDLIBS) -o $@

test: build/keyvault_test
	./build/keyvault_test

clean:
	rm -rf build

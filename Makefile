# se-pkcs11: PKCS#11 module that exposes Secure Enclave EC keys to OpenSSH.
# macOS only; needs the Xcode Command Line Tools (xcode-select --install).
#
#   make                 build se-pkcs11.dylib (universal: arm64 + x86_64)
#   make test            build and run the tests (they sign with no keychain key and never prompt)
#   sudo make install    install into $(LIBDIR), /usr/local/lib by default
#   sudo make uninstall
#   make clean
#
# Knobs: ARCHS, MACOSX_DEPLOYMENT_TARGET, PREFIX/LIBDIR, CFLAGS, WERROR=1.

LIB  = se-pkcs11.dylib
TEST = se-pkcs11-test

PREFIX   ?= /usr/local
LIBDIR   ?= $(PREFIX)/lib
ARCHS    ?= arm64 x86_64
MACOSX_DEPLOYMENT_TARGET ?= 14.0
CFLAGS   ?= -O2
SANITIZE ?= -fsanitize=address,undefined -fno-sanitize-recover=all

# pkcs11.h is vendored unmodified from openssh-portable, tag V_10_6_P2.
PKCS11_H_SHA256 = 994adf236b13691344eb8db586807f17f5909f3a99b760161af21eab634eff7a

WARNINGS   = -Wall -Wextra -Wpedantic $(if $(WERROR),-Werror)
COMMON     = -std=c2x $(WARNINGS) -mmacosx-version-min=$(MACOSX_DEPLOYMENT_TARGET)
# LocalAuthentication is only looked up at run time (LAContext), so it is
# linked as needed: the linker must keep it even though no symbol refers to it.
FRAMEWORKS = -framework Security -framework CoreFoundation \
             -Wl,-needed_framework,LocalAuthentication -lobjc
SOURCES    = se-pkcs11.c pkcs11.h Makefile

.PHONY: all test test-x86_64 install uninstall clean

all: $(LIB)

$(LIB): $(SOURCES)
	$(CC) $(COMMON) $(CFLAGS) $(addprefix -arch ,$(ARCHS)) -dynamiclib -fvisibility=hidden \
	    -install_name $(LIBDIR)/$(LIB) $(FRAMEWORKS) $(LDFLAGS) -o $@ se-pkcs11.c

# The tests include se-pkcs11.c directly and also load the built dylib.
$(TEST): test.c $(SOURCES)
	$(CC) $(COMMON) -O1 -g $(SANITIZE) $(FRAMEWORKS) -o $@ test.c

test: $(LIB) $(TEST)
	echo "$(PKCS11_H_SHA256)  pkcs11.h" | shasum -a 256 -c -
	./$(TEST) ./$(LIB)
	test "$$(nm -gUj $(LIB) | grep '^_' | sort -u)" = _C_GetFunctionList

# The x86_64 slice, under Rosetta (no sanitizers there).
$(TEST)-x86_64: test.c $(SOURCES)
	$(CC) $(COMMON) -O1 -g -arch x86_64 $(FRAMEWORKS) -o $@ test.c

test-x86_64: $(LIB) $(TEST)-x86_64
	arch -x86_64 ./$(TEST)-x86_64 ./$(LIB)

# install(1) writes a new file and renames it into place, so processes that
# have the old module loaded (ssh-agent's helper) keep running.
install: $(LIB)
	install -d $(DESTDIR)$(LIBDIR)
	install -m 755 $(LIB) $(DESTDIR)$(LIBDIR)/$(LIB)

uninstall:
	rm -f $(DESTDIR)$(LIBDIR)/$(LIB)

clean:
	rm -rf $(LIB) $(TEST) $(TEST)-x86_64 *.dSYM

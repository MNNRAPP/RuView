# Host tests for WASM module-control authorization.
# The binary links the firmware handlers and is expected to fail
# until those handlers require the provisioned bearer token.

CC      := gcc
CFLAGS  := -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Wno-unused-function \
           -Wno-format -Wno-sign-compare \
           -Iinclude -I../../main \
           -include stdlib.h -include stdio.h -include strings.h -include sys/types.h

SRCS := test_wasm_module_auth.c host_shim.c \
        ../../main/wasm_upload.c ../../main/ota_update.c

.PHONY: test clean

test: test_wasm_module_auth
	./test_wasm_module_auth provisioned; p=$$?; \
	./test_wasm_module_auth unprovisioned; u=$$?; \
	exit $$((p || u))

test_wasm_module_auth: $(SRCS)
	$(CC) $(CFLAGS) $(SRCS) -o $@

clean:
	rm -f test_wasm_module_auth

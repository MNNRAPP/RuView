# Host tests for the CSI node OTA authorization spec.
# They are expected to fail until the firmware update server rejects
# uploads when the update key is missing or the bearer does not match.

CC      ?= cc
CFLAGS  ?= -std=c11 -Wall -Wextra -Wno-unused-parameter
INCLUDES = -Iinclude -I../../main

SRCS = test_ota_auth.c src/host_stubs.c ../../main/ota_update.c
BIN  = test_ota_auth

.PHONY: test clean

test: $(BIN)
	./$(BIN)

$(BIN): $(SRCS) include/host_obs.h include/esp_http_server.h include/esp_ota_ops.h include/nvs.h
	$(CC) $(CFLAGS) $(INCLUDES) $(SRCS) -o $(BIN)

clean:
	rm -f $(BIN)

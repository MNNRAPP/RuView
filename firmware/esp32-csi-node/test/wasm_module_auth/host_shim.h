#ifndef HOST_SHIM_H_WASM_AUTH_TEST
#define HOST_SHIM_H_WASM_AUTH_TEST

#include <stddef.h>
#include <stdint.h>
#include "wasm_runtime.h"

void host_nvs_set_ota_psk(const char *value);
void host_reset_modules(void);
void host_set_module(uint8_t id, wasm_module_state_t state, const char *name);
wasm_module_state_t host_module_state(uint8_t id);
uint32_t host_events_after_frame(void);
uint32_t host_event_count(uint8_t id);
uint32_t host_load_count(void);
int host_server_port(void);
int host_dispatch(const char *raw_http);
int host_last_status(void);
const char *host_last_body(void);

#endif

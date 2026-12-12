#ifndef NVS_H_WASM_AUTH_TEST
#define NVS_H_WASM_AUTH_TEST
#include <stddef.h>
#include "esp_err.h"
typedef uint32_t nvs_handle_t;
#define NVS_READONLY 0
esp_err_t nvs_open(const char *namespace_name, int open_mode, nvs_handle_t *out_handle);
void nvs_close(nvs_handle_t handle);
esp_err_t nvs_get_str(nvs_handle_t handle, const char *key, char *out_value, size_t *length);
#endif

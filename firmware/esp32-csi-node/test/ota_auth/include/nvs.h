#ifndef OTA_AUTH_TEST_NVS_H
#define OTA_AUTH_TEST_NVS_H

#include <stddef.h>
#include "esp_err.h"

typedef unsigned int nvs_handle_t;

typedef enum {
    NVS_READONLY,
    NVS_READWRITE
} nvs_open_mode_t;

esp_err_t nvs_open(const char *namespace_name, nvs_open_mode_t open_mode, nvs_handle_t *out_handle);
esp_err_t nvs_get_str(nvs_handle_t handle, const char *key, char *out_value, size_t *length);
void nvs_close(nvs_handle_t handle);

#endif

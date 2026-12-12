#ifndef ESP_OTA_OPS_H_WASM_AUTH_TEST
#define ESP_OTA_OPS_H_WASM_AUTH_TEST
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"
typedef void *esp_ota_handle_t;
typedef struct { const char *label; } esp_partition_t;
#define OTA_WITH_SEQUENTIAL_WRITES ((size_t)0)
const esp_partition_t *esp_ota_get_running_partition(void);
const esp_partition_t *esp_ota_get_next_update_partition(const esp_partition_t *start);
esp_err_t esp_ota_begin(const esp_partition_t *partition, size_t image_size, esp_ota_handle_t *out_handle);
esp_err_t esp_ota_write(esp_ota_handle_t handle, const void *data, size_t size);
esp_err_t esp_ota_end(esp_ota_handle_t handle);
esp_err_t esp_ota_abort(esp_ota_handle_t handle);
esp_err_t esp_ota_set_boot_partition(const esp_partition_t *partition);
void esp_restart(void);
#define pdMS_TO_TICKS(ms) (ms)
void vTaskDelay(uint32_t ticks);
#endif

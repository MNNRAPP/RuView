#ifndef OTA_AUTH_TEST_ESP_OTA_OPS_H
#define OTA_AUTH_TEST_ESP_OTA_OPS_H

#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

/* ESP-IDF v5.4.1 components/app_update/include/esp_ota_ops.h */
#define OTA_WITH_SEQUENTIAL_WRITES 0xfffffffe

typedef uint32_t esp_ota_handle_t;

typedef struct {
    char label[17];
    uint32_t address;
    uint32_t size;
    uint32_t erase_size;
} esp_partition_t;

const esp_partition_t *esp_ota_get_running_partition(void);
const esp_partition_t *esp_ota_get_next_update_partition(const esp_partition_t *start_from);
esp_err_t esp_ota_begin(const esp_partition_t *partition, size_t image_size, esp_ota_handle_t *out_handle);
esp_err_t esp_ota_write(esp_ota_handle_t handle, const void *data, size_t size);
esp_err_t esp_ota_end(esp_ota_handle_t handle);
esp_err_t esp_ota_abort(esp_ota_handle_t handle);
esp_err_t esp_ota_set_boot_partition(const esp_partition_t *partition);

#endif

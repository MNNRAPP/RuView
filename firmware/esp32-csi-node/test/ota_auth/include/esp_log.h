#ifndef OTA_AUTH_TEST_ESP_LOG_H
#define OTA_AUTH_TEST_ESP_LOG_H

/* ESP-IDF esp_log.h includes stdio.h. ota_update.c uses snprintf via that. */
#include <stdio.h>

#define ESP_LOGI(tag, fmt, ...) ((void)(tag))
#define ESP_LOGW(tag, fmt, ...) ((void)(tag))
#define ESP_LOGE(tag, fmt, ...) ((void)(tag))
#define ESP_LOGD(tag, fmt, ...) ((void)(tag))

#endif

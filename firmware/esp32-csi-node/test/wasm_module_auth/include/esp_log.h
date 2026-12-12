#ifndef ESP_LOG_H_WASM_AUTH_TEST
#define ESP_LOG_H_WASM_AUTH_TEST
#define ESP_LOGI(tag, fmt, ...) ((void)(tag))
#define ESP_LOGW(tag, fmt, ...) ((void)(tag))
#define ESP_LOGE(tag, fmt, ...) ((void)(tag))
#define ESP_LOGD(tag, fmt, ...) ((void)(tag))
#define ESP_ERROR_CHECK(x)      do { (void)(x); } while (0)
#endif

#ifndef ESP_APP_DESC_H_WASM_AUTH_TEST
#define ESP_APP_DESC_H_WASM_AUTH_TEST
typedef struct {
    char version[32];
    char date[16];
    char time[16];
} esp_app_desc_t;
const esp_app_desc_t *esp_app_get_description(void);
#endif

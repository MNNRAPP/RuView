#ifndef ESP_HEAP_CAPS_H_WASM_AUTH_TEST
#define ESP_HEAP_CAPS_H_WASM_AUTH_TEST
#include <stddef.h>
#include <stdint.h>
#define MALLOC_CAP_8BIT     (1 << 2)
#define MALLOC_CAP_INTERNAL (1 << 11)
#define MALLOC_CAP_SPIRAM   (1 << 10)
void *heap_caps_malloc(size_t size, uint32_t caps);
#endif

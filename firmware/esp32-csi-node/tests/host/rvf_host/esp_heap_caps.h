#ifndef RVF_HOST_ESP_HEAP_CAPS_H
#define RVF_HOST_ESP_HEAP_CAPS_H

#include <stddef.h>
#include <stdlib.h>

#define MALLOC_CAP_SPIRAM 1u
#define MALLOC_CAP_8BIT   2u

static inline void *heap_caps_malloc(size_t size, unsigned caps)
{
    (void)caps;
    return malloc(size);
}

#endif

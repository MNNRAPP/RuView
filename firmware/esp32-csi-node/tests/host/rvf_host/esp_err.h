/* Host shim for the RVF signature tests. Error names match the firmware. */
#ifndef RVF_HOST_ESP_ERR_H
#define RVF_HOST_ESP_ERR_H

#include <stdint.h>

typedef int esp_err_t;

#define ESP_OK                  0
#define ESP_FAIL                (-1)
#define ESP_ERR_NO_MEM          0x101
#define ESP_ERR_INVALID_ARG     0x102
#define ESP_ERR_INVALID_STATE   0x103
#define ESP_ERR_INVALID_SIZE    0x104
#define ESP_ERR_NOT_FOUND       0x105
#define ESP_ERR_NOT_SUPPORTED   0x106
#define ESP_ERR_INVALID_CRC     0x10B

#endif

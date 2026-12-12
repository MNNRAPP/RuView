#ifndef OTA_AUTH_TEST_HOST_OBS_H
#define OTA_AUTH_TEST_HOST_OBS_H

#include <stddef.h>
#include <stdint.h>
#include "esp_http_server.h"
#include "esp_ota_ops.h"

/* Placeholder update keys. These are test fixtures, not device credentials. */
#define OTA_TEST_PSK        "test-ota-psk-placeholder"
#define OTA_TEST_PSK_OTHER  "other-ota-psk-placeholder"

void host_reset(void);
void host_set_ota_psk(const char *psk);
void host_set_nvs_open_fails(int fails);
/* After the server initializer returns, a later nvs_get_str of the update
 * key returns other_psk. Models a second lookup between the check and the
 * flash write. NULL disables the substitution. */
void host_arm_psk_reread(const char *other_psk);

uint16_t host_server_port(void);
httpd_handle_t host_server(void);
int host_psk_reads(void);
int host_psk_reads_during_request(void);

int host_ota_begin_count(void);
int host_ota_write_count(void);
int host_ota_set_boot_count(void);
int host_restart_count(void);
int host_success_sent(void);
int host_last_err(void);
const esp_partition_t *host_begin_partition(void);
const esp_partition_t *host_boot_partition(void);
const esp_partition_t *host_first_update_partition(void);
const uint8_t *host_written_image(size_t *len);

/* Invoke the handler httpd_uri would invoke after parsing this request.
 * authorization NULL means the Authorization header is absent. */
esp_err_t host_dispatch(int method, const char *uri, const char *authorization,
                        const uint8_t *body, size_t body_len);

#endif

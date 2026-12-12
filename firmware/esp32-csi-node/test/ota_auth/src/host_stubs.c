/*
 * Host stand-ins for the ESP-IDF v5.4.1 calls ota_update.c makes.
 *
 * Header lookup follows httpd_req_get_hdr_value_str
 * (components/esp_http_server/src/httpd_parse.c:1025-1088).
 * Body reads follow httpd_req_recv
 * (components/esp_http_server/src/httpd_txrx.c:564-597).
 * URI dispatch follows httpd_uri_match_simple and httpd_uri
 * (components/esp_http_server/src/httpd_uri.c:18-21 and 331-336).
 * The first flashed byte must be ESP image magic 0xE9, the check in
 * esp_ota_write (components/app_update/esp_ota_ops.c:209-211).
 * esp_ota_set_boot_partition rejects an image that fails that check,
 * matching image_validate before the otadata rewrite
 * (esp_ota_ops.c:437-445). esp_restart records the reboot
 * (components/esp_system/esp_system.c:47).
 */

#include "host_obs.h"
#include "esp_app_desc.h"
#include "nvs.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define MAX_HANDLERS 16
#define IMAGE_CAP (900 * 1024)
#define SCRATCH_CAP 2048
#define ESP_IMAGE_HEADER_MAGIC 0xE9

typedef struct {
    char scratch[SCRATCH_CAP];
    unsigned req_hdrs_count;
    size_t remaining_len;
    const uint8_t *body;
    size_t body_off;
} host_req_aux_t;

typedef struct {
    httpd_uri_t *handlers[MAX_HANDLERS];
    uint16_t max_handlers;
    uint16_t port;
} host_server_t;

static host_server_t g_server;
static int g_server_started;

static const char *g_psk;
static int g_nvs_open_fails;
static const char *g_reread_psk;
static int g_psk_reads;
static int g_in_request;
static int g_psk_reads_at_request;

static esp_partition_t g_running;
static esp_partition_t g_update_a;
static esp_partition_t g_update_b;
static int g_next_calls;
static const esp_partition_t *g_first_next;

static const esp_partition_t *g_active_part;
static esp_ota_handle_t g_handle;
static int g_handle_open;
static size_t g_wrote;
static uint8_t g_image[IMAGE_CAP];
static int g_begin_count;
static int g_write_count;
static int g_set_boot_count;
static int g_restart_count;
static const esp_partition_t *g_begin_part;
static const esp_partition_t *g_boot_part;

static int g_success_sent;
static int g_last_err;

static const esp_app_desc_t g_app = {
    .version = "test",
    .date = "2026-01-01",
    .time = "00:00:00",
};

static size_t host_strlcpy(char *dst, const char *src, size_t dst_size)
{
    size_t n = strlen(src);
    if (dst_size == 0) {
        return n;
    }
    size_t copy = n;
    if (copy >= dst_size) {
        copy = dst_size - 1;
    }
    memcpy(dst, src, copy);
    dst[copy] = '\0';
    return n;
}

void host_reset(void)
{
    memset(&g_server, 0, sizeof(g_server));
    g_server_started = 0;
    g_psk = NULL;
    g_nvs_open_fails = 0;
    g_reread_psk = NULL;
    g_psk_reads = 0;
    g_in_request = 0;
    g_psk_reads_at_request = 0;
    memset(&g_running, 0, sizeof(g_running));
    memset(&g_update_a, 0, sizeof(g_update_a));
    memset(&g_update_b, 0, sizeof(g_update_b));
    memcpy(g_running.label, "ota_0", 6);
    memcpy(g_update_a.label, "ota_1", 6);
    memcpy(g_update_b.label, "ota_other", 10);
    g_running.address = 0x20000;
    g_update_a.address = 0x220000;
    g_update_b.address = 0x420000;
    g_running.size = g_update_a.size = g_update_b.size = 0x200000;
    g_running.erase_size = g_update_a.erase_size = g_update_b.erase_size = 4096;
    g_next_calls = 0;
    g_first_next = NULL;
    g_active_part = NULL;
    g_handle = 0;
    g_handle_open = 0;
    g_wrote = 0;
    memset(g_image, 0, sizeof(g_image));
    g_begin_count = 0;
    g_write_count = 0;
    g_set_boot_count = 0;
    g_restart_count = 0;
    g_begin_part = NULL;
    g_boot_part = NULL;
    g_success_sent = 0;
    g_last_err = -1;
}

void host_set_ota_psk(const char *psk) { g_psk = psk; }
void host_set_nvs_open_fails(int fails) { g_nvs_open_fails = fails; }
void host_arm_psk_reread(const char *other_psk) { g_reread_psk = other_psk; }

uint16_t host_server_port(void) { return g_server_started ? g_server.port : 0; }
httpd_handle_t host_server(void) { return g_server_started ? &g_server : NULL; }
int host_psk_reads(void) { return g_psk_reads; }
int host_psk_reads_during_request(void)
{
    return g_psk_reads - g_psk_reads_at_request;
}
int host_ota_begin_count(void) { return g_begin_count; }
int host_ota_write_count(void) { return g_write_count; }
int host_ota_set_boot_count(void) { return g_set_boot_count; }
int host_restart_count(void) { return g_restart_count; }
int host_success_sent(void) { return g_success_sent; }
int host_last_err(void) { return g_last_err; }
const esp_partition_t *host_begin_partition(void) { return g_begin_part; }
const esp_partition_t *host_boot_partition(void) { return g_boot_part; }
const esp_partition_t *host_first_update_partition(void) { return g_first_next; }
const uint8_t *host_written_image(size_t *len)
{
    if (len) *len = g_wrote;
    return g_image;
}

esp_err_t nvs_open(const char *namespace_name, nvs_open_mode_t open_mode, nvs_handle_t *out_handle)
{
    (void)open_mode;
    if (out_handle == NULL || namespace_name == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    if (g_nvs_open_fails || strcmp(namespace_name, "security") != 0) {
        return ESP_ERR_NOT_FOUND;
    }
    *out_handle = 1;
    return ESP_OK;
}

esp_err_t nvs_get_str(nvs_handle_t handle, const char *key, char *out_value, size_t *length)
{
    (void)handle;
    if (key == NULL || out_value == NULL || length == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    if (strcmp(key, "ota_psk") != 0) {
        return ESP_ERR_NOT_FOUND;
    }
    g_psk_reads++;
    const char *val = g_psk;
    if (g_in_request && g_reread_psk != NULL) {
        val = g_reread_psk;
    }
    if (val == NULL) {
        return ESP_ERR_NOT_FOUND;
    }
    size_t need = strlen(val) + 1;
    if (*length < need) {
        *length = need;
        return ESP_ERR_INVALID_SIZE;
    }
    memcpy(out_value, val, need);
    *length = need;
    return ESP_OK;
}

void nvs_close(nvs_handle_t handle) { (void)handle; }

const esp_app_desc_t *esp_app_get_description(void) { return &g_app; }

const esp_partition_t *esp_ota_get_running_partition(void) { return &g_running; }

const esp_partition_t *esp_ota_get_next_update_partition(const esp_partition_t *start_from)
{
    (void)start_from;
    g_next_calls++;
    const esp_partition_t *part = (g_next_calls == 1) ? &g_update_a : &g_update_b;
    if (g_first_next == NULL) {
        g_first_next = part;
    }
    return part;
}

esp_err_t esp_ota_begin(const esp_partition_t *partition, size_t image_size, esp_ota_handle_t *out_handle)
{
    (void)image_size;
    if (partition == NULL || out_handle == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    g_begin_count++;
    g_begin_part = partition;
    g_active_part = partition;
    g_handle_open = 1;
    g_handle = 1;
    g_wrote = 0;
    *out_handle = g_handle;
    return ESP_OK;
}

esp_err_t esp_ota_write(esp_ota_handle_t handle, const void *data, size_t size)
{
    const uint8_t *bytes = data;
    if (!g_handle_open || handle != g_handle || data == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    if (size == 0) {
        return ESP_OK;
    }
    /* esp_ota_ops.c:209 — first byte of the image must be 0xE9. */
    if (g_wrote == 0 && bytes[0] != ESP_IMAGE_HEADER_MAGIC) {
        return ESP_ERR_OTA_VALIDATE_FAILED;
    }
    if (g_wrote + size > IMAGE_CAP) {
        return ESP_ERR_INVALID_SIZE;
    }
    memcpy(g_image + g_wrote, bytes, size);
    g_wrote += size;
    g_write_count++;
    return ESP_OK;
}

esp_err_t esp_ota_end(esp_ota_handle_t handle)
{
    if (!g_handle_open || handle != g_handle) {
        return ESP_ERR_NOT_FOUND;
    }
    g_handle_open = 0;
    if (g_wrote == 0 || g_image[0] != ESP_IMAGE_HEADER_MAGIC) {
        return ESP_ERR_OTA_VALIDATE_FAILED;
    }
    return ESP_OK;
}

esp_err_t esp_ota_abort(esp_ota_handle_t handle)
{
    (void)handle;
    g_handle_open = 0;
    return ESP_OK;
}

esp_err_t esp_ota_set_boot_partition(const esp_partition_t *partition)
{
    if (partition == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    /* image_validate before rewriting otadata (esp_ota_ops.c:443). */
    if (g_wrote == 0 || g_image[0] != ESP_IMAGE_HEADER_MAGIC || partition != g_active_part) {
        return ESP_ERR_OTA_VALIDATE_FAILED;
    }
    g_set_boot_count++;
    g_boot_part = partition;
    return ESP_OK;
}

void vTaskDelay(uint32_t ticks) { (void)ticks; }

void esp_restart(void) { g_restart_count++; }

esp_err_t httpd_start(httpd_handle_t *handle, const httpd_config_t *config)
{
    if (handle == NULL || config == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    memset(&g_server, 0, sizeof(g_server));
    g_server.max_handlers = config->max_uri_handlers;
    if (g_server.max_handlers > MAX_HANDLERS) {
        g_server.max_handlers = MAX_HANDLERS;
    }
    g_server.port = config->server_port;
    g_server_started = 1;
    *handle = &g_server;
    return ESP_OK;
}

esp_err_t httpd_register_uri_handler(httpd_handle_t handle, const httpd_uri_t *uri_handler)
{
    host_server_t *server = handle;
    if (server == NULL || uri_handler == NULL || uri_handler->uri == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    for (uint16_t i = 0; i < server->max_handlers; i++) {
        if (server->handlers[i] != NULL &&
            server->handlers[i]->method == uri_handler->method &&
            strcmp(server->handlers[i]->uri, uri_handler->uri) == 0) {
            return ESP_FAIL;
        }
    }
    for (uint16_t i = 0; i < server->max_handlers; i++) {
        if (server->handlers[i] == NULL) {
            httpd_uri_t *copy = malloc(sizeof(*copy));
            if (copy == NULL) {
                return ESP_ERR_NO_MEM;
            }
            *copy = *uri_handler;
            size_t uri_len = strlen(uri_handler->uri);
            char *uri_copy = malloc(uri_len + 1);
            if (uri_copy == NULL) {
                free(copy);
                return ESP_ERR_NO_MEM;
            }
            memcpy(uri_copy, uri_handler->uri, uri_len + 1);
            copy->uri = uri_copy;
            server->handlers[i] = copy;
            return ESP_OK;
        }
    }
    return ESP_FAIL;
}

esp_err_t httpd_req_get_hdr_value_str(httpd_req_t *r, const char *field, char *val, size_t val_size)
{
    if (r == NULL || field == NULL || val == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    host_req_aux_t *ra = r->aux;
    if (ra == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    const char *hdr_ptr = ra->scratch;
    unsigned count = ra->req_hdrs_count;
    const size_t buf_len = val_size;

    while (count--) {
        const char *val_ptr = strchr(hdr_ptr, ':');
        if (!val_ptr) {
            break;
        }
        if ((size_t)(val_ptr - hdr_ptr) != strlen(field) ||
            strncasecmp(hdr_ptr, field, strlen(field)) != 0) {
            if (count) {
                hdr_ptr = 1 + strchr(hdr_ptr, '\0');
                while (*hdr_ptr == '\0') {
                    hdr_ptr++;
                }
            }
            continue;
        }
        val_ptr++;
        while (*val_ptr != '\0' && *val_ptr == ' ') {
            val_ptr++;
        }
        host_strlcpy(val, val_ptr, buf_len);
        if (buf_len < strlen(val_ptr) + 1) {
            return ESP_FAIL;
        }
        return ESP_OK;
    }
    return ESP_ERR_NOT_FOUND;
}

int httpd_req_recv(httpd_req_t *r, char *buf, size_t buf_len)
{
    if (r == NULL || buf == NULL) {
        return -1;
    }
    host_req_aux_t *ra = r->aux;
    if (ra == NULL) {
        return -1;
    }
    if (buf_len > ra->remaining_len) {
        buf_len = ra->remaining_len;
    }
    if (buf_len == 0) {
        return 0;
    }
    memcpy(buf, ra->body + ra->body_off, buf_len);
    ra->body_off += buf_len;
    ra->remaining_len -= buf_len;
    return (int)buf_len;
}

void httpd_resp_set_type(httpd_req_t *r, const char *type)
{
    (void)r;
    (void)type;
}

esp_err_t httpd_resp_send(httpd_req_t *r, const char *buf, ssize_t buf_len)
{
    (void)r;
    (void)buf;
    (void)buf_len;
    g_success_sent = 1;
    return ESP_OK;
}

esp_err_t httpd_resp_send_err(httpd_req_t *req, httpd_err_code_t error, const char *msg)
{
    (void)req;
    (void)msg;
    g_last_err = (int)error;
    return ESP_OK;
}

static httpd_uri_t *find_handler(host_server_t *server, const char *uri, int method)
{
    size_t uri_len = strlen(uri);
    for (uint16_t i = 0; i < server->max_handlers; i++) {
        httpd_uri_t *h = server->handlers[i];
        if (h == NULL) {
            break;
        }
        /* httpd_uri_match_simple: length, then bytes. */
        if (strlen(h->uri) == uri_len && strncmp(h->uri, uri, uri_len) == 0 &&
            h->method == method) {
            return h;
        }
    }
    return NULL;
}

esp_err_t host_dispatch(int method, const char *uri, const char *authorization,
                        const uint8_t *body, size_t body_len)
{
    if (!g_server_started) {
        return ESP_FAIL;
    }
    httpd_uri_t *handler = find_handler(&g_server, uri, method);
    if (handler == NULL) {
        return ESP_ERR_NOT_FOUND;
    }

    host_req_aux_t aux;
    memset(&aux, 0, sizeof(aux));
    aux.body = body;
    aux.remaining_len = body_len;
    if (authorization != NULL) {
        int n = snprintf(aux.scratch, sizeof(aux.scratch), "Authorization: %s", authorization);
        if (n < 0 || (size_t)n >= sizeof(aux.scratch)) {
            return ESP_ERR_INVALID_SIZE;
        }
        aux.req_hdrs_count = 1;
    }

    httpd_req_t req;
    memset(&req, 0, sizeof(req));
    req.handle = &g_server;
    req.method = method;
    snprintf(req.uri, sizeof(req.uri), "%s", uri);
    req.content_len = body_len;
    req.aux = &aux;

    g_in_request = 1;
    g_psk_reads_at_request = g_psk_reads;
    /* httpd_uri.c:331 — the registered handler is called with the parsed request. */
    return handler->handler(&req);
}

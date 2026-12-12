/**
 * Host stand-in for the ESP-IDF pieces the sensing node links against.
 *
 * HTTP dispatch follows ESP-IDF v5.4.2:
 *   components/esp_http_server/src/httpd_uri.c  httpd_uri_match_simple
 *   components/esp_http_server/src/httpd_parse.c verify_url / httpd_req_get_hdr_value_str
 *   components/esp_http_server/include/esp_http_server.h HTTPD_DEFAULT_CONFIG uri_match_fn = NULL
 * Module transitions follow firmware/esp32-csi-node/main/wasm_runtime.c
 *   wasm_runtime_start 564-592, stop 595-613, unload 616-644,
 *   on_frame running check 660, get_info 750-772.
 * RVF magic checks follow rvf_parser.c 17-30. NVS key names follow
 * ota_update.c 29-31 (namespace "security", key "ota_psk").
 */

#include "host_shim.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_heap_caps.h"
#include "esp_http_server.h"
#include "esp_app_desc.h"
#include "esp_ota_ops.h"
#include "nvs.h"
#include "nvs_config.h"
#include "rvf_parser.h"

#define MAX_HANDLERS 16
#define MAX_BODY 2048
#define MAX_SCRATCH 2048

typedef struct {
    char *uri;
    httpd_method_t method;
    esp_err_t (*handler)(httpd_req_t *req);
    void *user_ctx;
} host_handler_t;

typedef struct {
    char scratch[MAX_SCRATCH];
    unsigned hdr_count;
    const char *body;
    size_t body_len;
    size_t body_off;
} host_req_aux_t;

static host_handler_t s_handlers[MAX_HANDLERS];
static int s_nhandlers;
static httpd_uri_match_func_t s_match_fn;
static int s_server_port;
static int s_last_status;
static char s_last_body[4096];

static char s_ota_psk[65];
static int s_ota_psk_set;

static wasm_module_info_t s_slots[WASM_MAX_MODULES];
static uint32_t s_load_count;

nvs_config_t g_nvs_config;

static bool match_simple(const char *registered, const char *uri, size_t len)
{
    /* httpd_uri.c httpd_uri_match_simple: equal length, then strncmp. */
    return strlen(registered) == len && strncmp(registered, uri, len) == 0;
}

static int status_from_err(httpd_err_code_t error)
{
    switch (error) {
    case HTTPD_500_INTERNAL_SERVER_ERROR: return 500;
    case HTTPD_501_METHOD_NOT_IMPLEMENTED: return 501;
    case HTTPD_505_VERSION_NOT_SUPPORTED: return 505;
    case HTTPD_400_BAD_REQUEST: return 400;
    case HTTPD_401_UNAUTHORIZED: return 401;
    case HTTPD_403_FORBIDDEN: return 403;
    case HTTPD_404_NOT_FOUND: return 404;
    case HTTPD_405_METHOD_NOT_ALLOWED: return 405;
    default: return 500;
    }
}

void host_nvs_set_ota_psk(const char *value)
{
    if (value == NULL || value[0] == '\0') {
        s_ota_psk_set = 0;
        s_ota_psk[0] = '\0';
        return;
    }
    strncpy(s_ota_psk, value, sizeof(s_ota_psk) - 1);
    s_ota_psk[sizeof(s_ota_psk) - 1] = '\0';
    s_ota_psk_set = 1;
}

void host_reset_modules(void)
{
    memset(s_slots, 0, sizeof(s_slots));
    s_load_count = 0;
}

void host_set_module(uint8_t id, wasm_module_state_t state, const char *name)
{
    if (id >= WASM_MAX_MODULES) return;
    memset(&s_slots[id], 0, sizeof(s_slots[id]));
    s_slots[id].id = id;
    s_slots[id].state = state;
    s_slots[id].binary_size = 128;
    s_slots[id].frame_count = 4;
    s_slots[id].event_count = 2;
    if (name) {
        strncpy(s_slots[id].module_name, name, sizeof(s_slots[id].module_name) - 1);
    }
}

wasm_module_state_t host_module_state(uint8_t id)
{
    if (id >= WASM_MAX_MODULES) return WASM_MODULE_EMPTY;
    return s_slots[id].state;
}

uint32_t host_event_count(uint8_t id)
{
    if (id >= WASM_MAX_MODULES) return 0;
    return s_slots[id].event_count;
}

uint32_t host_events_after_frame(void)
{
    /* wasm_runtime_on_frame skips every slot that is not RUNNING. */
    uint32_t sent = 0;
    for (uint8_t i = 0; i < WASM_MAX_MODULES; i++) {
        if (s_slots[i].state != WASM_MODULE_RUNNING) continue;
        sent++;
        s_slots[i].event_count++;
    }
    return sent;
}

uint32_t host_load_count(void) { return s_load_count; }
int host_server_port(void) { return s_server_port; }
int host_last_status(void) { return s_last_status; }
const char *host_last_body(void) { return s_last_body; }

esp_err_t nvs_open(const char *namespace_name, int open_mode, nvs_handle_t *out_handle)
{
    (void)open_mode;
    if (namespace_name == NULL || strcmp(namespace_name, "security") != 0) {
        return ESP_ERR_NOT_FOUND;
    }
    if (out_handle) *out_handle = 1;
    return ESP_OK;
}

void nvs_close(nvs_handle_t handle) { (void)handle; }

esp_err_t nvs_get_str(nvs_handle_t handle, const char *key, char *out_value, size_t *length)
{
    size_t need;
    (void)handle;
    if (key == NULL || out_value == NULL || length == NULL) return ESP_ERR_INVALID_ARG;
    if (!s_ota_psk_set || strcmp(key, "ota_psk") != 0) return ESP_ERR_NOT_FOUND;
    need = strlen(s_ota_psk) + 1;
    if (*length < need) return ESP_ERR_INVALID_SIZE;
    memcpy(out_value, s_ota_psk, need);
    *length = need;
    return ESP_OK;
}

void *heap_caps_malloc(size_t size, uint32_t caps)
{
    (void)caps;
    return malloc(size);
}

const char *esp_err_to_name(esp_err_t code)
{
    (void)code;
    return "ESP_ERR";
}

static const esp_app_desc_t s_app = { .version = "test", .date = "date", .time = "time" };
const esp_app_desc_t *esp_app_get_description(void) { return &s_app; }

static const esp_partition_t s_part = { .label = "ota_0" };
const esp_partition_t *esp_ota_get_running_partition(void) { return &s_part; }
const esp_partition_t *esp_ota_get_next_update_partition(const esp_partition_t *start)
{
    (void)start;
    return &s_part;
}
esp_err_t esp_ota_begin(const esp_partition_t *p, size_t n, esp_ota_handle_t *h)
{
    (void)p; (void)n; if (h) *h = (esp_ota_handle_t)1; return ESP_OK;
}
esp_err_t esp_ota_write(esp_ota_handle_t h, const void *d, size_t n)
{
    (void)h; (void)d; (void)n; return ESP_OK;
}
esp_err_t esp_ota_end(esp_ota_handle_t h) { (void)h; return ESP_OK; }
esp_err_t esp_ota_abort(esp_ota_handle_t h) { (void)h; return ESP_OK; }
esp_err_t esp_ota_set_boot_partition(const esp_partition_t *p) { (void)p; return ESP_OK; }
void esp_restart(void) {}
void vTaskDelay(uint32_t ticks) { (void)ticks; }

esp_err_t httpd_start(httpd_handle_t *handle, const httpd_config_t *config)
{
    if (handle == NULL || config == NULL) return ESP_ERR_INVALID_ARG;
    for (int i = 0; i < s_nhandlers; i++) free(s_handlers[i].uri);
    memset(s_handlers, 0, sizeof(s_handlers));
    s_nhandlers = 0;
    s_match_fn = config->uri_match_fn;
    s_server_port = config->server_port;
    *handle = (httpd_handle_t)(uintptr_t)1;
    return ESP_OK;
}

esp_err_t httpd_register_uri_handler(httpd_handle_t handle, const httpd_uri_t *uri_handler)
{
    size_t len;
    if (handle == NULL || uri_handler == NULL || uri_handler->uri == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    len = strlen(uri_handler->uri);
    for (int i = 0; i < s_nhandlers; i++) {
        bool match = s_match_fn
            ? s_match_fn(s_handlers[i].uri, uri_handler->uri, len)
            : match_simple(s_handlers[i].uri, uri_handler->uri, len);
        if (match && s_handlers[i].method == uri_handler->method) {
            return ESP_ERR_HTTPD_HANDLER_EXISTS;
        }
    }
    if (s_nhandlers >= MAX_HANDLERS) return ESP_FAIL;
    s_handlers[s_nhandlers].uri = strdup(uri_handler->uri);
    s_handlers[s_nhandlers].method = uri_handler->method;
    s_handlers[s_nhandlers].handler = uri_handler->handler;
    s_handlers[s_nhandlers].user_ctx = uri_handler->user_ctx;
    s_nhandlers++;
    return ESP_OK;
}

esp_err_t httpd_resp_set_type(httpd_req_t *req, const char *type)
{
    (void)req; (void)type;
    return ESP_OK;
}

esp_err_t httpd_resp_send(httpd_req_t *req, const char *buf, ssize_t buf_len)
{
    size_t n;
    (void)req;
    if (buf_len < 0) buf_len = buf ? (ssize_t)strlen(buf) : 0;
    n = (size_t)buf_len;
    if (n >= sizeof(s_last_body)) n = sizeof(s_last_body) - 1;
    if (buf && n) memcpy(s_last_body, buf, n);
    s_last_body[n] = '\0';
    s_last_status = 200;
    return ESP_OK;
}

esp_err_t httpd_resp_send_err(httpd_req_t *req, httpd_err_code_t error, const char *msg)
{
    (void)req;
    s_last_status = status_from_err(error);
    snprintf(s_last_body, sizeof(s_last_body), "%s", msg ? msg : "");
    return ESP_OK;
}

int httpd_req_recv(httpd_req_t *req, char *buf, size_t buf_len)
{
    host_req_aux_t *aux;
    size_t left;
    if (req == NULL || buf == NULL) return -1;
    aux = req->aux;
    if (aux == NULL) return 0;
    if (aux->body_off >= aux->body_len) return 0;
    left = aux->body_len - aux->body_off;
    if (left > buf_len) left = buf_len;
    memcpy(buf, aux->body + aux->body_off, left);
    aux->body_off += left;
    return (int)left;
}

esp_err_t httpd_req_get_hdr_value_str(httpd_req_t *req, const char *field, char *val, size_t val_size)
{
    host_req_aux_t *aux;
    const char *hdr;
    unsigned count;
    if (req == NULL || field == NULL || val == NULL || val_size == 0) return ESP_ERR_INVALID_ARG;
    aux = req->aux;
    if (aux == NULL) return ESP_ERR_NOT_FOUND;
    hdr = aux->scratch;
    count = aux->hdr_count;
    while (count--) {
        const char *colon = strchr(hdr, ':');
        const char *value;
        size_t need;
        if (!colon) break;
        if ((size_t)(colon - hdr) == strlen(field) && strncasecmp(hdr, field, strlen(field)) == 0) {
            value = colon + 1;
            while (*value == ' ') value++;
            need = strlen(value) + 1;
            if (val_size < need) return ESP_ERR_INVALID_SIZE;
            memcpy(val, value, need);
            return ESP_OK;
        }
        if (count) {
            hdr = hdr + strlen(hdr) + 1;
            while (*hdr == '\0') hdr++;
        }
    }
    return ESP_ERR_NOT_FOUND;
}

static int method_from_name(const char *name, size_t len)
{
    if (len == 3 && strncmp(name, "GET", 3) == 0) return HTTP_GET;
    if (len == 4 && strncmp(name, "POST", 4) == 0) return HTTP_POST;
    if (len == 6 && strncmp(name, "DELETE", 6) == 0) return HTTP_DELETE;
    return -1;
}

int host_dispatch(const char *raw_http)
{
    const char *line_end;
    const char *sp1;
    const char *sp2;
    const char *cursor;
    const char *path;
    size_t path_len;
    httpd_req_t req;
    host_req_aux_t aux;
    int method;
    int found = 0;
    int method_mismatch = 0;

    s_last_status = 0;
    s_last_body[0] = '\0';
    if (raw_http == NULL) return 0;

    line_end = strstr(raw_http, "\r\n");
    if (line_end == NULL) return 0;
    sp1 = memchr(raw_http, ' ', (size_t)(line_end - raw_http));
    if (sp1 == NULL) return 0;
    sp2 = memchr(sp1 + 1, ' ', (size_t)(line_end - (sp1 + 1)));
    if (sp2 == NULL) return 0;
    method = method_from_name(raw_http, (size_t)(sp1 - raw_http));

    memset(&req, 0, sizeof(req));
    memset(&aux, 0, sizeof(aux));
    req.method = method;
    req.aux = &aux;
    req.handle = (httpd_handle_t)(uintptr_t)1;

    /* verify_url copies the request-target into req->uri, including '*'. */
    {
        size_t ulen = (size_t)(sp2 - (sp1 + 1));
        if (ulen > HTTPD_MAX_URI_LEN) ulen = HTTPD_MAX_URI_LEN;
        memcpy(req.uri, sp1 + 1, ulen);
        req.uri[ulen] = '\0';
    }

    cursor = line_end + 2;
    while (cursor[0] != '\0' && !(cursor[0] == '\r' && cursor[1] == '\n')) {
        const char *hend = strstr(cursor, "\r\n");
        size_t hlen;
        char *dst;
        if (hend == NULL) break;
        hlen = (size_t)(hend - cursor);
        if (aux.hdr_count > 0) {
            /* headers are packed as independent C strings */
        }
        if (strlen(aux.scratch) + (aux.hdr_count > 0 ? 1 : 0) + hlen + 1 < sizeof(aux.scratch)) {
            dst = aux.scratch + strlen(aux.scratch);
            if (aux.hdr_count > 0) {
                /* strlen stops at the first NUL; append after the last NUL. */
            }
        }
        (void)dst;
        (void)hlen;
        /* Rebuild scratch by walking existing strings. */
        {
            size_t used = 0;
            unsigned n = aux.hdr_count;
            const char *p = aux.scratch;
            while (n--) {
                used += strlen(p) + 1;
                p += strlen(p) + 1;
            }
            if (used + hlen + 1 < sizeof(aux.scratch)) {
                memcpy(aux.scratch + used, cursor, hlen);
                aux.scratch[used + hlen] = '\0';
                aux.hdr_count++;
                if (hlen >= 15 && strncasecmp(cursor, "Content-Length:", 15) == 0) {
                    req.content_len = (size_t)strtoul(cursor + 15, NULL, 10);
                }
            }
        }
        cursor = hend + 2;
    }
    if (cursor[0] == '\r' && cursor[1] == '\n') cursor += 2;
    aux.body = cursor;
    aux.body_len = strlen(cursor);
    if (req.content_len > aux.body_len) req.content_len = aux.body_len;

    path = req.uri;
    path_len = strcspn(req.uri, "?");

    for (int i = 0; i < s_nhandlers; i++) {
        bool match = s_match_fn
            ? s_match_fn(s_handlers[i].uri, path, path_len)
            : match_simple(s_handlers[i].uri, path, path_len);
        if (!match) continue;
        if (s_handlers[i].method != method) {
            method_mismatch = 1;
            continue;
        }
        req.user_ctx = s_handlers[i].user_ctx;
        s_handlers[i].handler(&req);
        found = 1;
        break;
    }
    if (!found) {
        s_last_status = method_mismatch ? 405 : 404;
        snprintf(s_last_body, sizeof(s_last_body), "no handler");
    }
    return s_last_status;
}

bool rvf_is_rvf(const uint8_t *data, uint32_t data_len)
{
    uint32_t magic;
    if (data == NULL || data_len < 4) return false;
    memcpy(&magic, data, sizeof(magic));
    return magic == RVF_MAGIC;
}

bool rvf_is_raw_wasm(const uint8_t *data, uint32_t data_len)
{
    uint32_t magic;
    if (data == NULL || data_len < 4) return false;
    memcpy(&magic, data, sizeof(magic));
    return magic == WASM_BINARY_MAGIC;
}

esp_err_t rvf_parse(const uint8_t *data, uint32_t data_len, rvf_parsed_t *out)
{
    (void)data; (void)data_len; (void)out;
    return ESP_FAIL;
}

esp_err_t rvf_verify_signature(const rvf_parsed_t *parsed, const uint8_t *data, const uint8_t *pubkey)
{
    (void)parsed; (void)data; (void)pubkey;
    return ESP_FAIL;
}

esp_err_t wasm_runtime_init(void) { return ESP_OK; }

esp_err_t wasm_runtime_load(const uint8_t *data, uint32_t len, uint8_t *module_id)
{
    (void)data; (void)len;
    s_load_count++;
    if (module_id) *module_id = 0;
    if (s_slots[0].state == WASM_MODULE_EMPTY) {
        s_slots[0].state = WASM_MODULE_LOADED;
        s_slots[0].id = 0;
    }
    return ESP_OK;
}

esp_err_t wasm_runtime_start(uint8_t module_id)
{
    if (module_id >= WASM_MAX_MODULES) return ESP_ERR_INVALID_ARG;
    if (s_slots[module_id].state != WASM_MODULE_LOADED &&
        s_slots[module_id].state != WASM_MODULE_STOPPED) {
        return ESP_ERR_INVALID_STATE;
    }
    s_slots[module_id].state = WASM_MODULE_RUNNING;
    return ESP_OK;
}

esp_err_t wasm_runtime_stop(uint8_t module_id)
{
    if (module_id >= WASM_MAX_MODULES) return ESP_ERR_INVALID_ARG;
    if (s_slots[module_id].state != WASM_MODULE_RUNNING) return ESP_ERR_INVALID_STATE;
    s_slots[module_id].state = WASM_MODULE_STOPPED;
    return ESP_OK;
}

esp_err_t wasm_runtime_unload(uint8_t module_id)
{
    if (module_id >= WASM_MAX_MODULES) return ESP_ERR_INVALID_ARG;
    if (s_slots[module_id].state == WASM_MODULE_EMPTY) return ESP_ERR_INVALID_STATE;
    memset(&s_slots[module_id], 0, sizeof(s_slots[module_id]));
    s_slots[module_id].state = WASM_MODULE_EMPTY;
    s_slots[module_id].id = module_id;
    return ESP_OK;
}

void wasm_runtime_on_frame(const float *phases, const float *amplitudes,
                           const float *variances, uint16_t n_sc,
                           const edge_vitals_pkt_t *vitals)
{
    (void)phases; (void)amplitudes; (void)variances; (void)n_sc; (void)vitals;
    (void)host_events_after_frame();
}

void wasm_runtime_on_timer(void) {}

void wasm_runtime_get_info(wasm_module_info_t *info, uint8_t *count)
{
    uint8_t n = 0;
    for (uint8_t i = 0; i < WASM_MAX_MODULES; i++) {
        info[i] = s_slots[i];
        info[i].id = i;
        if (s_slots[i].state != WASM_MODULE_EMPTY) n++;
    }
    if (count) *count = n;
}

esp_err_t wasm_runtime_set_manifest(uint8_t id, const char *name, uint32_t caps, uint32_t budget)
{
    if (id >= WASM_MAX_MODULES) return ESP_ERR_INVALID_ARG;
    if (s_slots[id].state == WASM_MODULE_EMPTY) return ESP_ERR_INVALID_STATE;
    if (name) {
        strncpy(s_slots[id].module_name, name, sizeof(s_slots[id].module_name) - 1);
        s_slots[id].module_name[sizeof(s_slots[id].module_name) - 1] = '\0';
    }
    s_slots[id].capabilities = caps;
    s_slots[id].manifest_budget_us = budget;
    return ESP_OK;
}

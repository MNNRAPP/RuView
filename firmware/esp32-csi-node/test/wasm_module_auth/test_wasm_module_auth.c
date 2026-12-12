/**
 * Authorization tests for the CSI node's WASM module controls.
 *
 * These tests fail while list/start/stop/delete/upload accept a request
 * that does not carry the provisioned bearer token. They are expected to
 * pass once those routes reject that request before module state changes.
 *
 * Build and run:
 *   make -C firmware/esp32-csi-node/test/wasm_module_auth test
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "host_shim.h"
#include "ota_update.h"
#include "wasm_upload.h"

/* Obvious placeholder. Not a credential provisioned on any device. */
#define TOKEN_OK    "PLACEHOLDER_OTA_PSK"
#define TOKEN_WRONG "PLACEHOLDER_WRONG"

static int g_failed;
static int g_ran;

static void expect_true(const char *name, int cond, const char *detail)
{
    g_ran++;
    if (cond) {
        printf("PASS %s\n", name);
        return;
    }
    g_failed++;
    printf("FAIL %s: %s (http %d body '%s' slot0=%d slot1=%d loads=%u)\n",
           name, detail, host_last_status(), host_last_body(),
           (int)host_module_state(0), (int)host_module_state(1),
           host_load_count());
}

static void seed_running(void)
{
    host_reset_modules();
    host_set_module(0, WASM_MODULE_RUNNING, "gesture");
    host_set_module(1, WASM_MODULE_RUNNING, "coherence");
}

static void dispatch_req(const char *method, const char *uri,
                         const char *bearer, const char *body)
{
    char raw[1024];
    int n;
    if (bearer && body) {
        n = snprintf(raw, sizeof(raw),
                     "%s %s HTTP/1.1\r\nHost: node\r\n"
                     "Authorization: Bearer %s\r\n"
                     "Content-Length: %u\r\n\r\n%s",
                     method, uri, bearer, (unsigned)strlen(body), body);
    } else if (bearer) {
        n = snprintf(raw, sizeof(raw),
                     "%s %s HTTP/1.1\r\nHost: node\r\n"
                     "Authorization: Bearer %s\r\n\r\n",
                     method, uri, bearer);
    } else if (body) {
        n = snprintf(raw, sizeof(raw),
                     "%s %s HTTP/1.1\r\nHost: node\r\n"
                     "Content-Length: %u\r\n\r\n%s",
                     method, uri, (unsigned)strlen(body), body);
    } else {
        n = snprintf(raw, sizeof(raw),
                     "%s %s HTTP/1.1\r\nHost: node\r\n\r\n",
                     method, uri);
    }
    if (n < 0 || (size_t)n >= sizeof(raw)) {
        fprintf(stderr, "request buffer overflow\n");
        exit(2);
    }
    host_dispatch(raw);
}

static void test_server_port(void)
{
    expect_true("test_control_server_uses_port_8032",
                host_server_port() == 8032,
                "OTA server port");
}

static void test_list_requires_bearer(void)
{
    seed_running();
    dispatch_req("GET", "/wasm/list", NULL, NULL);
    expect_true("test_list_without_bearer_is_forbidden",
                host_last_status() == 403 &&
                strstr(host_last_body(), "gesture") == NULL &&
                host_module_state(0) == WASM_MODULE_RUNNING,
                "list leaked module inventory or changed state");
}

static void test_stop_requires_bearer(void)
{
    uint32_t before;
    seed_running();
    before = host_event_count(0);
    dispatch_req("POST", "/wasm/stop/*", NULL, NULL);
    wasm_runtime_on_frame(NULL, NULL, NULL, 0, NULL);
    expect_true("test_stop_without_bearer_keeps_slot_running",
                host_last_status() == 403 &&
                host_module_state(0) == WASM_MODULE_RUNNING &&
                host_module_state(1) == WASM_MODULE_RUNNING &&
                host_event_count(0) == before + 1,
                "unauthenticated stop halted the module or its events");
}

static void test_delete_requires_bearer(void)
{
    seed_running();
    dispatch_req("DELETE", "/wasm/*", NULL, NULL);
    expect_true("test_delete_without_bearer_keeps_slot",
                host_last_status() == 403 &&
                host_module_state(0) == WASM_MODULE_RUNNING &&
                host_module_state(1) == WASM_MODULE_RUNNING,
                "unauthenticated delete unloaded a module");
}

static void test_start_requires_bearer(void)
{
    host_reset_modules();
    host_set_module(0, WASM_MODULE_LOADED, "gesture");
    host_set_module(1, WASM_MODULE_LOADED, "coherence");
    dispatch_req("POST", "/wasm/start/*", NULL, NULL);
    expect_true("test_start_without_bearer_does_not_start",
                host_last_status() == 403 &&
                host_module_state(0) == WASM_MODULE_LOADED &&
                host_module_state(1) == WASM_MODULE_LOADED,
                "unauthenticated start ran a module");
}

static void test_wrong_bearer_does_not_stop(void)
{
    seed_running();
    dispatch_req("POST", "/wasm/stop/*", TOKEN_WRONG, NULL);
    expect_true("test_wrong_bearer_does_not_stop",
                host_last_status() == 403 &&
                host_module_state(0) == WASM_MODULE_RUNNING &&
                host_module_state(1) == WASM_MODULE_RUNNING,
                "wrong bearer stopped a module");
}

static void test_upload_requires_bearer(void)
{
    seed_running();
    dispatch_req("POST", "/wasm/upload", NULL, "xxxx");
    expect_true("test_upload_without_bearer_does_not_load",
                host_last_status() == 403 &&
                host_load_count() == 0 &&
                host_module_state(0) == WASM_MODULE_RUNNING &&
                host_module_state(1) == WASM_MODULE_RUNNING,
                "upload without bearer was accepted or loaded a module");
}

static void test_numeric_urls_do_not_change_state_without_bearer(void)
{
    seed_running();
    dispatch_req("POST", "/wasm/stop/0", NULL, NULL);
    expect_true("test_stop_slot_zero_url_without_bearer_leaves_modules",
                host_module_state(0) == WASM_MODULE_RUNNING &&
                host_module_state(1) == WASM_MODULE_RUNNING,
                "POST /wasm/stop/0 changed a module without a bearer");
    dispatch_req("POST", "/wasm/stop/1", NULL, NULL);
    expect_true("test_stop_slot_one_url_without_bearer_leaves_modules",
                host_module_state(0) == WASM_MODULE_RUNNING &&
                host_module_state(1) == WASM_MODULE_RUNNING,
                "POST /wasm/stop/1 changed a module without a bearer");
    dispatch_req("DELETE", "/wasm/1", NULL, NULL);
    expect_true("test_delete_slot_one_url_without_bearer_leaves_modules",
                host_module_state(0) == WASM_MODULE_RUNNING &&
                host_module_state(1) == WASM_MODULE_RUNNING,
                "DELETE /wasm/1 changed a module without a bearer");
    dispatch_req("POST", "/wasm/start/0", NULL, NULL);
    expect_true("test_start_slot_zero_url_without_bearer_leaves_modules",
                host_module_state(0) == WASM_MODULE_RUNNING &&
                host_module_state(1) == WASM_MODULE_RUNNING,
                "POST /wasm/start/0 changed a module without a bearer");
}

static void test_bearer_stops_only_addressed_slot(void)
{
    uint32_t before_other;
    seed_running();
    before_other = host_event_count(1);
    dispatch_req("POST", "/wasm/stop/*", TOKEN_OK, NULL);
    wasm_runtime_on_frame(NULL, NULL, NULL, 0, NULL);
    expect_true("test_bearer_stop_affects_only_addressed_slot",
                host_last_status() == 200 &&
                strstr(host_last_body(), "stopped") != NULL &&
                host_module_state(0) == WASM_MODULE_STOPPED &&
                host_module_state(1) == WASM_MODULE_RUNNING &&
                host_event_count(1) == before_other + 1 &&
                host_event_count(0) == 2,
                "authorized stop did not stop only the addressed slot");
}

static void test_bearer_deletes_only_addressed_slot(void)
{
    seed_running();
    dispatch_req("DELETE", "/wasm/*", TOKEN_OK, NULL);
    expect_true("test_bearer_delete_affects_only_addressed_slot",
                host_last_status() == 200 &&
                strstr(host_last_body(), "unloaded") != NULL &&
                host_module_state(0) == WASM_MODULE_EMPTY &&
                host_module_state(1) == WASM_MODULE_RUNNING,
                "authorized delete did not unload only the addressed slot");
}

static void test_bearer_starts_only_addressed_slot(void)
{
    host_reset_modules();
    host_set_module(0, WASM_MODULE_LOADED, "gesture");
    host_set_module(1, WASM_MODULE_LOADED, "coherence");
    dispatch_req("POST", "/wasm/start/*", TOKEN_OK, NULL);
    expect_true("test_bearer_start_affects_only_addressed_slot",
                host_last_status() == 200 &&
                strstr(host_last_body(), "started") != NULL &&
                host_module_state(0) == WASM_MODULE_RUNNING &&
                host_module_state(1) == WASM_MODULE_LOADED,
                "authorized start did not start only the addressed slot");
}

static void test_bearer_list_returns_inventory(void)
{
    seed_running();
    dispatch_req("GET", "/wasm/list", TOKEN_OK, NULL);
    expect_true("test_bearer_list_returns_module_names",
                host_last_status() == 200 &&
                strstr(host_last_body(), "gesture") != NULL &&
                strstr(host_last_body(), "coherence") != NULL &&
                host_module_state(0) == WASM_MODULE_RUNNING,
                "bearer list did not return the running modules");
}

static void test_bearer_upload_rejects_without_loading(void)
{
    seed_running();
    dispatch_req("POST", "/wasm/upload", TOKEN_OK, "xxxx");
    expect_true("test_bearer_upload_does_not_403_or_load_garbage",
                host_last_status() != 403 &&
                host_load_count() == 0 &&
                host_module_state(0) == WASM_MODULE_RUNNING,
                "bearer upload was forbidden or loaded a module");
}

static void test_unprovisioned_fails_closed(void)
{
    seed_running();
    dispatch_req("GET", "/wasm/list", TOKEN_OK, NULL);
    expect_true("test_unprovisioned_list_is_forbidden",
                host_last_status() == 403 &&
                strstr(host_last_body(), "gesture") == NULL,
                "list succeeded with no token configured");

    seed_running();
    dispatch_req("POST", "/wasm/stop/*", TOKEN_OK, NULL);
    expect_true("test_unprovisioned_stop_is_forbidden",
                host_last_status() == 403 &&
                host_module_state(0) == WASM_MODULE_RUNNING,
                "stop succeeded with no token configured");

    seed_running();
    dispatch_req("DELETE", "/wasm/*", NULL, NULL);
    expect_true("test_unprovisioned_delete_is_forbidden",
                host_last_status() == 403 &&
                host_module_state(0) == WASM_MODULE_RUNNING,
                "delete succeeded with no token configured");

    host_reset_modules();
    host_set_module(0, WASM_MODULE_LOADED, "gesture");
    dispatch_req("POST", "/wasm/start/*", TOKEN_OK, NULL);
    expect_true("test_unprovisioned_start_is_forbidden",
                host_last_status() == 403 &&
                host_module_state(0) == WASM_MODULE_LOADED,
                "start succeeded with no token configured");

    seed_running();
    dispatch_req("POST", "/wasm/upload", TOKEN_OK, "xxxx");
    expect_true("test_unprovisioned_upload_is_forbidden",
                host_last_status() == 403 && host_load_count() == 0,
                "upload succeeded with no token configured");
}

int main(int argc, char **argv)
{
    const char *mode = (argc > 1) ? argv[1] : "provisioned";
    void *server = NULL;

    if (strcmp(mode, "unprovisioned") == 0) {
        host_nvs_set_ota_psk(NULL);
    } else if (strcmp(mode, "provisioned") == 0) {
        host_nvs_set_ota_psk(TOKEN_OK);
    } else {
        fprintf(stderr, "usage: %s provisioned|unprovisioned\n", argv[0]);
        return 2;
    }

    if (ota_update_init_ex(&server) != ESP_OK || server == NULL) {
        fprintf(stderr, "ota_update_init_ex failed\n");
        return 2;
    }
    if (wasm_upload_register(server) != ESP_OK) {
        fprintf(stderr, "wasm_upload_register failed\n");
        return 2;
    }

    test_server_port();
    if (strcmp(mode, "unprovisioned") == 0) {
        test_unprovisioned_fails_closed();
    } else {
        test_list_requires_bearer();
        test_stop_requires_bearer();
        test_delete_requires_bearer();
        test_start_requires_bearer();
        test_wrong_bearer_does_not_stop();
        test_upload_requires_bearer();
        test_numeric_urls_do_not_change_state_without_bearer();
        test_bearer_stops_only_addressed_slot();
        test_bearer_deletes_only_addressed_slot();
        test_bearer_starts_only_addressed_slot();
        test_bearer_list_returns_inventory();
        test_bearer_upload_rejects_without_loading();
    }

    printf("%s: %d ran, %d failed\n", mode, g_ran, g_failed);
    return g_failed == 0 ? 0 : 1;
}

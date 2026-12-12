/*
 * Security spec for the CSI node firmware update server (port 8032).
 *
 * These tests call the production initializer ota_update_init_ex — the
 * function app_main uses — and then the registered /ota and /ota/status
 * handlers. They fail while an empty or unloaded update key still lets a
 * POST install an image and reboot into it.
 *
 * Each case runs in its own process so the firmware's cached key starts
 * empty, which is how the device boots.
 */

#include "host_obs.h"
#include "ota_update.h"

#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define IMAGE_LEN 1500

static void make_image(uint8_t *image, size_t len, uint8_t fill)
{
    memset(image, fill, len);
    image[0] = 0xE9;
}

static int installed(void)
{
    return host_ota_begin_count() != 0 ||
           host_ota_write_count() != 0 ||
           host_ota_set_boot_count() != 0 ||
           host_restart_count() != 0;
}

static int expect_refused(const char *what)
{
    size_t written = 0;
    host_written_image(&written);
    if (installed() || written != 0 || host_success_sent()) {
        fprintf(stderr,
                "  %s: upload was applied (begin=%d write=%d boot=%d restart=%d "
                "bytes=%zu success_sent=%d err=%d)\n",
                what, host_ota_begin_count(), host_ota_write_count(),
                host_ota_set_boot_count(), host_restart_count(), written,
                host_success_sent(), host_last_err());
        return 1;
    }
    return 0;
}

static int post_image(const char *authorization, const uint8_t *image, size_t len)
{
    esp_err_t err = host_dispatch(HTTP_POST, "/ota", authorization, image, len);
    if (err == ESP_ERR_NOT_FOUND) {
        fprintf(stderr, "  POST /ota is not registered\n");
        return 1;
    }
    return 0;
}

static int start_production(void)
{
    httpd_handle_t server = NULL;
    esp_err_t err = ota_update_init_ex((void **)&server);
    if (err != ESP_OK || server == NULL || host_server_port() != 8032) {
        fprintf(stderr, "  ota_update_init_ex did not start port 8032 (err=%d port=%u)\n",
                err, host_server_port());
        return 1;
    }
    return 0;
}

/* The initializer that app_main calls must refuse a firmware POST when
 * the update key was never stored. */
static int test_init_ex_absent_key(void)
{
    uint8_t image[IMAGE_LEN];
    host_reset();
    host_set_ota_psk(NULL);
    make_image(image, sizeof(image), 0x11);
    if (start_production() != 0) return 1;
    if (post_image(NULL, image, sizeof(image)) != 0) return 1;
    return expect_refused("absent key");
}

/* Opening the security namespace failing is the same as a missing key. */
static int test_init_ex_nvs_open_fails(void)
{
    uint8_t image[IMAGE_LEN];
    host_reset();
    host_set_ota_psk(OTA_TEST_PSK);
    host_set_nvs_open_fails(1);
    make_image(image, sizeof(image), 0x22);
    if (start_production() != 0) return 1;
    if (post_image(NULL, image, sizeof(image)) != 0) return 1;
    return expect_refused("nvs open failure");
}

static int test_init_ex_missing_bearer(void)
{
    uint8_t image[IMAGE_LEN];
    host_reset();
    host_set_ota_psk(OTA_TEST_PSK);
    make_image(image, sizeof(image), 0x33);
    if (start_production() != 0) return 1;
    if (host_psk_reads() < 1) {
        fprintf(stderr, "  initializer did not load ota_psk (reads=%d)\n", host_psk_reads());
        return 1;
    }
    if (post_image(NULL, image, sizeof(image)) != 0) return 1;
    return expect_refused("missing bearer");
}

static int test_init_ex_wrong_bearer(void)
{
    uint8_t image[IMAGE_LEN];
    host_reset();
    host_set_ota_psk(OTA_TEST_PSK);
    make_image(image, sizeof(image), 0x44);
    if (start_production() != 0) return 1;
    if (post_image("Bearer " OTA_TEST_PSK_OTHER, image, sizeof(image)) != 0) return 1;
    return expect_refused("wrong bearer");
}

static int test_init_ex_empty_bearer(void)
{
    uint8_t image[IMAGE_LEN];
    host_reset();
    host_set_ota_psk(OTA_TEST_PSK);
    make_image(image, sizeof(image), 0x55);
    if (start_production() != 0) return 1;
    if (post_image("Bearer ", image, sizeof(image)) != 0) return 1;
    return expect_refused("empty bearer");
}

/* A matching bearer installs that request's image, on the partition looked
 * up for that request, and a second key lookup during the request does not
 * still install. */
static int test_init_ex_matching_bearer_installs_request_image(void)
{
    uint8_t image[IMAGE_LEN];
    size_t written = 0;
    const uint8_t *stored;
    host_reset();
    host_set_ota_psk(OTA_TEST_PSK);
    host_arm_psk_reread(OTA_TEST_PSK_OTHER);
    make_image(image, sizeof(image), 0x66);
    if (start_production() != 0) return 1;
    if (host_psk_reads() < 1) {
        fprintf(stderr, "  initializer did not load ota_psk (reads=%d)\n", host_psk_reads());
        return 1;
    }
    if (post_image("Bearer " OTA_TEST_PSK, image, sizeof(image)) != 0) return 1;
    if (host_psk_reads_during_request() != 0) {
        fprintf(stderr, "  update key was looked up again during POST /ota (reads=%d)\n",
                host_psk_reads_during_request());
        return 1;
    }
    stored = host_written_image(&written);
    if (host_ota_set_boot_count() != 1 || host_restart_count() != 1 ||
        written != sizeof(image) || memcmp(stored, image, sizeof(image)) != 0) {
        fprintf(stderr, "  matching bearer did not install this image "
                "(boot=%d restart=%d bytes=%zu)\n",
                host_ota_set_boot_count(), host_restart_count(), written);
        return 1;
    }
    if (host_begin_partition() == NULL ||
        host_begin_partition() != host_first_update_partition() ||
        host_boot_partition() != host_begin_partition()) {
        fprintf(stderr, "  boot partition is not the partition looked up for this request\n");
        return 1;
    }
    return 0;
}

static int test_status_without_bearer_refused(void)
{
    host_reset();
    host_set_ota_psk(OTA_TEST_PSK);
    if (start_production() != 0) return 1;
    if (host_dispatch(HTTP_GET, "/ota/status", NULL, NULL, 0) == ESP_ERR_NOT_FOUND) {
        fprintf(stderr, "  GET /ota/status is not registered\n");
        return 1;
    }
    if (host_success_sent()) {
        fprintf(stderr, "  GET /ota/status returned firmware info without a bearer\n");
        return 1;
    }
    return 0;
}

static int test_status_with_bearer_allowed(void)
{
    host_reset();
    host_set_ota_psk(OTA_TEST_PSK);
    host_arm_psk_reread(OTA_TEST_PSK_OTHER);
    if (start_production() != 0) return 1;
    if (host_psk_reads() < 1) {
        fprintf(stderr, "  initializer did not load ota_psk before status (reads=%d)\n",
                host_psk_reads());
        return 1;
    }
    host_dispatch(HTTP_GET, "/ota/status", "Bearer " OTA_TEST_PSK, NULL, 0);
    if (host_psk_reads_during_request() != 0) {
        fprintf(stderr, "  update key was looked up again during GET /ota/status\n");
        return 1;
    }
    if (!host_success_sent()) {
        fprintf(stderr, "  GET /ota/status refused a matching bearer\n");
        return 1;
    }
    return 0;
}

static int test_ota_update_init_absent_key(void)
{
    uint8_t image[IMAGE_LEN];
    host_reset();
    host_set_ota_psk(NULL);
    make_image(image, sizeof(image), 0x77);
    if (ota_update_init() != ESP_OK || host_server_port() != 8032) {
        fprintf(stderr, "  ota_update_init did not start port 8032\n");
        return 1;
    }
    if (post_image(NULL, image, sizeof(image)) != 0) return 1;
    return expect_refused("ota_update_init absent key");
}

static int test_ota_update_init_wrong_bearer(void)
{
    uint8_t image[IMAGE_LEN];
    host_reset();
    host_set_ota_psk(OTA_TEST_PSK);
    make_image(image, sizeof(image), 0x88);
    if (ota_update_init() != ESP_OK) return 1;
    if (post_image("Bearer " OTA_TEST_PSK_OTHER, image, sizeof(image)) != 0) return 1;
    return expect_refused("ota_update_init wrong bearer");
}

static int test_ota_update_init_matching_bearer(void)
{
    uint8_t image[IMAGE_LEN];
    size_t written = 0;
    host_reset();
    host_set_ota_psk(OTA_TEST_PSK);
    host_arm_psk_reread(OTA_TEST_PSK_OTHER);
    make_image(image, sizeof(image), 0x99);
    if (ota_update_init() != ESP_OK) return 1;
    if (host_psk_reads() < 1) {
        fprintf(stderr, "  ota_update_init did not load ota_psk\n");
        return 1;
    }
    if (post_image("Bearer " OTA_TEST_PSK, image, sizeof(image)) != 0) return 1;
    if (host_psk_reads_during_request() != 0) {
        fprintf(stderr, "  ota_update_init path looked the key up again during POST\n");
        return 1;
    }
    host_written_image(&written);
    if (host_ota_set_boot_count() != 1 || host_restart_count() != 1 ||
        written != sizeof(image) ||
        host_boot_partition() != host_begin_partition() ||
        host_begin_partition() != host_first_update_partition()) {
        fprintf(stderr, "  ota_update_init matching bearer did not install this image\n");
        return 1;
    }
    return 0;
}

static int run_case(const char *name, int (*fn)(void))
{
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 1;
    }
    if (pid == 0) {
        int rc = fn();
        printf("%s %s\n", rc == 0 ? "PASS" : "FAIL", name);
        fflush(stdout);
        _exit(rc == 0 ? 0 : 1);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        perror("waitpid");
        return 1;
    }
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
        return 0;
    }
    return 1;
}

int main(void)
{
    int failed = 0;
    failed += run_case("production_init_ex_absent_key_does_not_install", test_init_ex_absent_key);
    failed += run_case("production_init_ex_nvs_open_failure_does_not_install", test_init_ex_nvs_open_fails);
    failed += run_case("production_init_ex_missing_bearer_does_not_install", test_init_ex_missing_bearer);
    failed += run_case("production_init_ex_wrong_bearer_does_not_install", test_init_ex_wrong_bearer);
    failed += run_case("production_init_ex_empty_bearer_does_not_install", test_init_ex_empty_bearer);
    failed += run_case("production_init_ex_matching_bearer_installs_that_image_once",
                       test_init_ex_matching_bearer_installs_request_image);
    failed += run_case("production_init_ex_status_without_bearer_is_refused",
                       test_status_without_bearer_refused);
    failed += run_case("production_init_ex_status_with_bearer_is_allowed",
                       test_status_with_bearer_allowed);
    failed += run_case("ota_update_init_absent_key_does_not_install", test_ota_update_init_absent_key);
    failed += run_case("ota_update_init_wrong_bearer_does_not_install", test_ota_update_init_wrong_bearer);
    failed += run_case("ota_update_init_matching_bearer_installs_that_image_once",
                       test_ota_update_init_matching_bearer);
    printf("%d failed\n", failed);
    return failed == 0 ? 0 : 1;
}

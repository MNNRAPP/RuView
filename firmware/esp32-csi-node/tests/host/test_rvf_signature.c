/**
 * Host tests for RVF upload signature verification.
 *
 * These tests are the spec for the sensing-module upload on port 8032.
 * They fail while rvf_verify_signature() accepts SHA-256(pubkey || module)
 * in the first 32 signature bytes. They pass when that function verifies a
 * real Ed25519 signature over the header, manifest, and WASM bytes and
 * compares all 64 signature bytes, and when /wasm/upload refuses anything
 * else before loading or starting a module.
 *
 * The Ed25519 key pair is generated at runtime with libsodium. No device
 * key is embedded.
 *
 * Build and run:
 *   cd firmware/esp32-csi-node/tests/host && make test_rvf_signature && ./test_rvf_signature
 */

#include "esp_http_server.h"
#include "nvs_config.h"
#include "rvf_parser.h"
#include "wasm_runtime.h"
#include "wasm_upload.h"

#include <mbedtls/sha256.h>
#include <sodium.h>

#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

nvs_config_t g_nvs_config;

/* ---- HTTP / runtime stand-ins. The upload handler under test is the
 * firmware's wasm_upload.c; these record what it does with the body. ---- */

static httpd_handler_t s_upload;
static int s_err_status;
static int s_success_sent;
static char s_success_body[512];

static int s_load_calls;
static int s_start_calls;
static int s_manifest_calls;
static int s_unload_calls;
static uint8_t s_loaded[256];
static uint32_t s_loaded_len;
static uint8_t s_loaded_id;
static uint32_t s_manifest_caps;
static uint8_t s_started_id;
static char s_order[8];
static int s_order_n;

static void reset_io(void)
{
    s_err_status = 0;
    s_success_sent = 0;
    s_success_body[0] = '\0';
    s_load_calls = 0;
    s_start_calls = 0;
    s_manifest_calls = 0;
    s_unload_calls = 0;
    s_loaded_len = 0;
    s_loaded_id = 0xFF;
    s_manifest_caps = 0;
    s_started_id = 0xFF;
    s_order_n = 0;
    memset(s_loaded, 0, sizeof(s_loaded));
    memset(s_order, 0, sizeof(s_order));
}

static void note(char mark)
{
    if (s_order_n < (int)sizeof(s_order) - 1) {
        s_order[s_order_n++] = mark;
    }
}

int httpd_req_recv(httpd_req_t *r, char *buf, size_t buf_len)
{
    const unsigned char *src;
    int len;
    int off;

    r->recv_calls++;
    if (r->recv_calls == 1) {
        src = r->body;
        len = r->body_len;
        off = r->body_off;
    } else {
        src = r->reread_body ? r->reread_body : r->body;
        len = r->reread_body ? r->reread_len : r->body_len;
        off = 0;
    }
    if (src == NULL || off >= len || buf_len == 0) {
        return 0;
    }
    if ((size_t)(len - off) < buf_len) {
        buf_len = (size_t)(len - off);
    }
    memcpy(buf, src + off, buf_len);
    if (r->recv_calls == 1) {
        r->body_off += (int)buf_len;
    }
    return (int)buf_len;
}

esp_err_t httpd_resp_send_err(httpd_req_t *req, httpd_err_code_t error, const char *msg)
{
    (void)req;
    (void)msg;
    s_err_status = (int)error;
    return ESP_OK;
}

esp_err_t httpd_resp_set_type(httpd_req_t *r, const char *type)
{
    (void)r;
    (void)type;
    return ESP_OK;
}

esp_err_t httpd_resp_send(httpd_req_t *r, const char *buf, size_t buf_len)
{
    (void)r;
    s_success_sent = 1;
    if (buf_len >= sizeof(s_success_body)) {
        buf_len = sizeof(s_success_body) - 1;
    }
    memcpy(s_success_body, buf, buf_len);
    s_success_body[buf_len] = '\0';
    return ESP_OK;
}

esp_err_t httpd_register_uri_handler(httpd_handle_t server, const httpd_uri_t *uri)
{
    (void)server;
    if (uri != NULL && uri->uri != NULL && strcmp(uri->uri, "/wasm/upload") == 0) {
        s_upload = uri->handler;
    }
    return ESP_OK;
}

const char *esp_err_to_name(esp_err_t code)
{
    (void)code;
    return "esp_err";
}

esp_err_t wasm_runtime_load(const uint8_t *wasm_data, uint32_t wasm_len, uint8_t *module_id)
{
    note('L');
    s_load_calls++;
    s_loaded_len = wasm_len < sizeof(s_loaded) ? wasm_len : (uint32_t)sizeof(s_loaded);
    if (wasm_data != NULL && s_loaded_len > 0) {
        memcpy(s_loaded, wasm_data, s_loaded_len);
    }
    /* Distinct from slot 0 so a start of the wrong module fails the test. */
    s_loaded_id = 2;
    if (module_id) {
        *module_id = s_loaded_id;
    }
    return ESP_OK;
}

esp_err_t wasm_runtime_start(uint8_t module_id)
{
    note('S');
    s_start_calls++;
    s_started_id = module_id;
    return ESP_OK;
}

esp_err_t wasm_runtime_set_manifest(uint8_t module_id, const char *module_name,
                                    uint32_t capabilities, uint32_t max_frame_us)
{
    (void)module_id;
    (void)module_name;
    (void)max_frame_us;
    note('M');
    s_manifest_calls++;
    s_manifest_caps = capabilities;
    return ESP_OK;
}

esp_err_t wasm_runtime_stop(uint8_t module_id)
{
    (void)module_id;
    return ESP_OK;
}

esp_err_t wasm_runtime_unload(uint8_t module_id)
{
    (void)module_id;
    s_unload_calls++;
    return ESP_OK;
}

void wasm_runtime_get_info(wasm_module_info_t *info, uint8_t *count)
{
    memset(info, 0, sizeof(wasm_module_info_t) * WASM_MAX_MODULES);
    if (count) {
        *count = 0;
    }
}

/* ---- Container builder. Layout is the packed header and manifest the
 * parser casts the body onto. ---- */

static const uint8_t WASM_OK[8] = {
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00
};

static int sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
    return mbedtls_sha256_ret(data, len, out, 0);
}

static int pubkey_hash(const uint8_t pubkey[32], const uint8_t *region, size_t region_len,
                       uint8_t out[32])
{
    mbedtls_sha256_context ctx;
    int ret;

    mbedtls_sha256_init(&ctx);
    ret = mbedtls_sha256_starts_ret(&ctx, 0);
    if (ret != 0) {
        mbedtls_sha256_free(&ctx);
        return ret;
    }
    ret = mbedtls_sha256_update_ret(&ctx, pubkey, 32);
    if (ret != 0) {
        mbedtls_sha256_free(&ctx);
        return ret;
    }
    ret = mbedtls_sha256_update_ret(&ctx, region, region_len);
    if (ret != 0) {
        mbedtls_sha256_free(&ctx);
        return ret;
    }
    ret = mbedtls_sha256_finish_ret(&ctx, out);
    mbedtls_sha256_free(&ctx);
    return ret;
}

static uint32_t build_rvf(uint8_t *out, uint32_t cap, const uint8_t *wasm, uint32_t wasm_len,
                          uint32_t caps, const uint8_t sig[64])
{
    rvf_header_t hdr;
    rvf_manifest_t man;
    uint32_t total;
    uint8_t hash[32];

    total = RVF_HEADER_SIZE + RVF_MANIFEST_SIZE + wasm_len + RVF_SIGNATURE_LEN;
    if (cap < total) {
        return 0;
    }
    if (sha256(wasm, wasm_len, hash) != 0) {
        return 0;
    }

    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = RVF_MAGIC;
    hdr.format_version = RVF_FORMAT_VERSION;
    hdr.flags = RVF_FLAG_HAS_SIGNATURE;
    hdr.manifest_len = RVF_MANIFEST_SIZE;
    hdr.wasm_len = wasm_len;
    hdr.signature_len = RVF_SIGNATURE_LEN;
    hdr.test_vectors_len = 0;
    hdr.total_len = total;

    memset(&man, 0, sizeof(man));
    memcpy(man.module_name, "vitals-mod", 10);
    man.required_host_api = RVF_HOST_API_V1;
    man.capabilities = caps;
    man.max_frame_us = 5000;
    man.event_schema_version = 1;
    memcpy(man.build_hash, hash, 32);
    memcpy(man.author, "fixture", 7);

    memcpy(out, &hdr, sizeof(hdr));
    memcpy(out + RVF_HEADER_SIZE, &man, sizeof(man));
    memcpy(out + RVF_HEADER_SIZE + RVF_MANIFEST_SIZE, wasm, wasm_len);
    memcpy(out + RVF_HEADER_SIZE + RVF_MANIFEST_SIZE + wasm_len, sig, 64);
    return total;
}

static uint32_t signed_len_of(uint32_t wasm_len)
{
    return RVF_HEADER_SIZE + RVF_MANIFEST_SIZE + wasm_len;
}

static void provision_pubkey(const uint8_t pk[32])
{
    memset(&g_nvs_config, 0, sizeof(g_nvs_config));
    memcpy(g_nvs_config.wasm_pubkey, pk, 32);
    g_nvs_config.wasm_pubkey_valid = 1;
    g_nvs_config.wasm_verify = 1;
}

static int g_failed;

static void expect_true(const char *name, int cond)
{
    if (cond) {
        printf("PASS %s\n", name);
    } else {
        printf("FAIL %s\n", name);
        g_failed++;
    }
}

static esp_err_t verify_buf(const uint8_t *buf, uint32_t len, const uint8_t pk[32])
{
    rvf_parsed_t parsed;
    esp_err_t err = rvf_parse(buf, len, &parsed);
    if (err != ESP_OK) {
        return err;
    }
    return rvf_verify_signature(&parsed, buf, pk);
}

static esp_err_t post_upload(const uint8_t *body, uint32_t len, const uint8_t *reread,
                             uint32_t reread_len)
{
    httpd_req_t req;
    int dummy_server = 1;

    reset_io();
    wasm_upload_register((httpd_handle_t)&dummy_server);
    memset(&req, 0, sizeof(req));
    req.content_len = (int)len;
    req.uri = "/wasm/upload";
    req.body = body;
    req.body_len = (int)len;
    req.reread_body = reread;
    req.reread_len = (int)reread_len;
    if (s_upload == NULL) {
        return ESP_FAIL;
    }
    return s_upload(&req);
}

int main(void)
{
    uint8_t pk[crypto_sign_PUBLICKEYBYTES];
    uint8_t sk[crypto_sign_SECRETKEYBYTES];
    uint8_t other_pk[crypto_sign_PUBLICKEYBYTES];
    uint8_t other_sk[crypto_sign_SECRETKEYBYTES];
    uint8_t sig[64];
    unsigned long long siglen = 0;
    uint8_t rvf[256];
    uint8_t poison[256];
    uint32_t len;
    uint32_t poison_len;
    uint32_t region;
    uint8_t digest[32];
    const uint32_t caps = RVF_CAP_READ_VITALS | RVF_CAP_EMIT_EVENTS;
    esp_err_t err;

    if (sodium_init() < 0) {
        fprintf(stderr, "sodium_init failed\n");
        return 2;
    }
    /* Ephemeral fixture keys. crypto_sign_keypair draws them at runtime. */
    if (crypto_sign_keypair(pk, sk) != 0 || crypto_sign_keypair(other_pk, other_sk) != 0) {
        fprintf(stderr, "keypair failed\n");
        return 2;
    }

    region = signed_len_of(sizeof(WASM_OK));

    /* --- Hash forgeries (the bug): SHA-256(pubkey || header||manifest||wasm). --- */
    memset(sig, 0, sizeof(sig));
    len = build_rvf(rvf, sizeof(rvf), WASM_OK, sizeof(WASM_OK), caps, sig);
    expect_true("container builds", len == region + RVF_SIGNATURE_LEN);
    expect_true("pubkey hash computes", pubkey_hash(pk, rvf, region, digest) == 0);
    memcpy(sig, digest, 32);
    /* Non-zero tail: a compare of only the first 32 bytes still matches. */
    memset(sig + 32, 0xA5, 32);
    len = build_rvf(rvf, sizeof(rvf), WASM_OK, sizeof(WASM_OK), caps, sig);
    err = verify_buf(rvf, len, pk);
    printf("  hash-forgery nonzero-tail verify -> %d\n", err);
    expect_true("pubkey-hash signature with nonzero tail is rejected", err != ESP_OK);

    memset(sig + 32, 0, 32);
    len = build_rvf(rvf, sizeof(rvf), WASM_OK, sizeof(WASM_OK), caps, sig);
    err = verify_buf(rvf, len, pk);
    printf("  hash-forgery zero-tail verify -> %d\n", err);
    expect_true("pubkey-hash signature with zero tail is rejected", err != ESP_OK);

    /* --- Real Ed25519 over the same region. --- */
    memset(sig, 0, sizeof(sig));
    len = build_rvf(rvf, sizeof(rvf), WASM_OK, sizeof(WASM_OK), caps, sig);
    if (crypto_sign_detached(sig, &siglen, rvf, region, sk) != 0 || siglen != 64) {
        fprintf(stderr, "sign failed\n");
        return 2;
    }
    expect_true("libsodium accepts the fixture signature",
                crypto_sign_verify_detached(sig, rvf, region, pk) == 0);
    len = build_rvf(rvf, sizeof(rvf), WASM_OK, sizeof(WASM_OK), caps, sig);
    err = verify_buf(rvf, len, pk);
    printf("  ed25519 verify -> %d\n", err);
    expect_true("ed25519 signature over header manifest and wasm is accepted", err == ESP_OK);

    /* Flip one capability bit after signing. The signature must not survive. */
    {
        uint8_t flipped[256];
        uint8_t prefix[256];
        size_t cap_off = RVF_HEADER_SIZE + offsetof(rvf_manifest_t, capabilities);
        memcpy(prefix, rvf, region);
        memcpy(flipped, rvf, len);
        flipped[cap_off] ^= 0x01;
        err = verify_buf(flipped, len, pk);
        expect_true("ed25519 signature does not cover a mutated manifest", err != ESP_OK);
        if (memcmp(prefix, rvf, region) != 0) {
            fprintf(stderr, "signed prefix was not stable\n");
            return 2;
        }
    }

    /* Signature from a different key is rejected. */
    if (crypto_sign_detached(sig, &siglen, rvf, region, other_sk) != 0) {
        fprintf(stderr, "other sign failed\n");
        return 2;
    }
    /* Re-sign the original unsigned region. rvf currently holds a valid
     * signature; the signed bytes are still the prefix. */
    len = build_rvf(rvf, sizeof(rvf), WASM_OK, sizeof(WASM_OK), caps, sig);
    err = verify_buf(rvf, len, pk);
    expect_true("ed25519 signature from a different key is rejected", err != ESP_OK);

    /* --- Upload path: no Authorization header is supplied. --- */
    provision_pubkey(pk);

    memset(sig, 0, sizeof(sig));
    len = build_rvf(rvf, sizeof(rvf), WASM_OK, sizeof(WASM_OK), caps, sig);
    pubkey_hash(pk, rvf, region, digest);
    memcpy(sig, digest, 32);
    memset(sig + 32, 0x5A, 32);
    len = build_rvf(rvf, sizeof(rvf), WASM_OK, sizeof(WASM_OK), caps, sig);
    err = post_upload(rvf, len, NULL, 0);
    printf("  forged upload -> %d load=%d start=%d err_status=%d success=%d order=%s\n",
           err, s_load_calls, s_start_calls, s_err_status, s_success_sent, s_order);
    expect_true("forged upload is refused", err != ESP_OK && s_success_sent == 0);
    expect_true("forged upload does not load or start a module",
                s_load_calls == 0 && s_start_calls == 0 && s_manifest_calls == 0);

    /* Zero-tail forgery, same refusal, including the auto-start. */
    memset(sig + 32, 0, 32);
    len = build_rvf(rvf, sizeof(rvf), WASM_OK, sizeof(WASM_OK), caps, sig);
    err = post_upload(rvf, len, NULL, 0);
    expect_true("zero-tail forged upload does not auto-start",
                err != ESP_OK && s_load_calls == 0 && s_start_calls == 0);

    /* Valid signature: load the wasm from this body, apply its caps, start that id. */
    memset(sig, 0, sizeof(sig));
    len = build_rvf(rvf, sizeof(rvf), WASM_OK, sizeof(WASM_OK), caps, sig);
    if (crypto_sign_detached(sig, &siglen, rvf, region, sk) != 0 || siglen != 64) {
        fprintf(stderr, "upload sign failed\n");
        return 2;
    }
    {
        uint8_t prefix[256];
        memcpy(prefix, rvf, region);
        len = build_rvf(rvf, sizeof(rvf), WASM_OK, sizeof(WASM_OK), caps, sig);
        if (memcmp(prefix, rvf, region) != 0) {
            fprintf(stderr, "rebuilt container changed the signed bytes\n");
            return 2;
        }
    }

    /* A second read of the socket yields a different module. */
    memset(sig, 0x11, sizeof(sig));
    poison_len = build_rvf(poison, sizeof(poison), (const uint8_t *)"\0asmXXXX", 8, caps, sig);

    err = post_upload(rvf, len, poison, poison_len);
    printf("  ed25519 upload -> %d load=%d start=%d id=%u caps=0x%lx order=%s\n",
           err, s_load_calls, s_start_calls, s_started_id,
           (unsigned long)s_manifest_caps, s_order);
    expect_true("ed25519 upload is accepted", err == ESP_OK && s_success_sent == 1);
    expect_true("ed25519 upload loads the verified wasm bytes",
                s_load_calls == 1 && s_loaded_len == sizeof(WASM_OK) &&
                memcmp(s_loaded, WASM_OK, sizeof(WASM_OK)) == 0);
    expect_true("ed25519 upload applies the signed capability bits then starts that module",
                s_manifest_calls == 1 && s_manifest_caps == caps &&
                s_start_calls == 1 && s_started_id == s_loaded_id &&
                strcmp(s_order, "LMS") == 0);

    /* No pubkey provisioned: refuse before any load. */
    g_nvs_config.wasm_pubkey_valid = 0;
    err = post_upload(rvf, len, NULL, 0);
    expect_true("upload without a provisioned pubkey does not load",
                err != ESP_OK && s_load_calls == 0 && s_start_calls == 0);
    provision_pubkey(pk);

    /* Signature field absent. */
    {
        uint8_t raw[192];
        rvf_header_t hdr;
        rvf_manifest_t man;
        uint8_t hash[32];
        uint32_t total = RVF_HEADER_SIZE + RVF_MANIFEST_SIZE + sizeof(WASM_OK);
        sha256(WASM_OK, sizeof(WASM_OK), hash);
        memset(&hdr, 0, sizeof(hdr));
        hdr.magic = RVF_MAGIC;
        hdr.format_version = RVF_FORMAT_VERSION;
        hdr.manifest_len = RVF_MANIFEST_SIZE;
        hdr.wasm_len = sizeof(WASM_OK);
        hdr.signature_len = 0;
        hdr.total_len = total;
        memset(&man, 0, sizeof(man));
        memcpy(man.module_name, "unsigned", 8);
        man.required_host_api = RVF_HOST_API_V1;
        man.capabilities = caps;
        memcpy(man.build_hash, hash, 32);
        memcpy(raw, &hdr, sizeof(hdr));
        memcpy(raw + sizeof(hdr), &man, sizeof(man));
        memcpy(raw + sizeof(hdr) + sizeof(man), WASM_OK, sizeof(WASM_OK));
        err = post_upload(raw, total, NULL, 0);
        expect_true("unsigned rvf upload does not load",
                    err != ESP_OK && s_load_calls == 0 && s_start_calls == 0);
    }

    /* Raw wasm is not a substitute for a signature. */
    err = post_upload(WASM_OK, sizeof(WASM_OK), NULL, 0);
    expect_true("raw wasm upload does not load",
                err != ESP_OK && s_load_calls == 0 && s_start_calls == 0);

    sodium_memzero(sk, sizeof(sk));
    sodium_memzero(other_sk, sizeof(other_sk));

    if (g_failed != 0) {
        printf("%d test(s) failed\n", g_failed);
        return 1;
    }
    printf("all rvf signature tests passed\n");
    return 0;
}

#ifndef RVF_HOST_ESP_HTTP_SERVER_H
#define RVF_HOST_ESP_HTTP_SERVER_H

#include <stddef.h>
#include "esp_err.h"

typedef void *httpd_handle_t;

typedef enum {
    HTTP_GET = 1,
    HTTP_POST = 3,
    HTTP_DELETE = 5,
} httpd_method_t;

typedef enum {
    HTTPD_500_INTERNAL_SERVER_ERROR = 500,
    HTTPD_400_BAD_REQUEST = 400,
    HTTPD_403_FORBIDDEN = 403,
} httpd_err_code_t;

#define HTTPD_SOCK_ERR_TIMEOUT (-2)

typedef struct httpd_req {
    int content_len;
    char *uri;
    const unsigned char *body;
    int body_len;
    int body_off;
    int recv_calls;
    /* Second and later reads return this buffer, so a check that re-reads
     * the request is not looking at the bytes it already verified. */
    const unsigned char *reread_body;
    int reread_len;
} httpd_req_t;

typedef esp_err_t (*httpd_handler_t)(httpd_req_t *req);

typedef struct {
    const char *uri;
    httpd_method_t method;
    httpd_handler_t handler;
    void *user_ctx;
} httpd_uri_t;

int httpd_req_recv(httpd_req_t *r, char *buf, size_t buf_len);
esp_err_t httpd_resp_send_err(httpd_req_t *req, httpd_err_code_t error, const char *msg);
esp_err_t httpd_resp_set_type(httpd_req_t *r, const char *type);
esp_err_t httpd_resp_send(httpd_req_t *r, const char *buf, size_t buf_len);
esp_err_t httpd_register_uri_handler(httpd_handle_t server, const httpd_uri_t *uri);
const char *esp_err_to_name(esp_err_t code);

#endif

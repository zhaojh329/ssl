/* SPDX-License-Identifier: MIT */
/*
 * Run from the ssl repository root with Mbed TLS 2.x or 3.x:
 * cc -Wall -Werror -I. tests/mbedtls-ca.c mbedtls.c \
 *    -Wl,--wrap=mbedtls_ssl_conf_authmode -lmbedtls -lmbedx509 -lmbedcrypto \
 *    -o /tmp/mbedtls-ca && /tmp/mbedtls-ca
 */

#include <assert.h>
#include <mbedtls/ssl.h>
#include "ssl.h"

static int mode;

void __real_mbedtls_ssl_conf_authmode(mbedtls_ssl_config *conf, int authmode);

void __wrap_mbedtls_ssl_conf_authmode(mbedtls_ssl_config *conf, int authmode)
{
    mode = authmode;
    __real_mbedtls_ssl_conf_authmode(conf, authmode);
}

static void check_context(bool server)
{
    struct ssl_context *ctx = ssl_context_new(server);

    assert(ctx);
    assert(ssl_load_ca_cert_file(ctx, "example.crt") == 0);
    assert(mode == (server ? MBEDTLS_SSL_VERIFY_NONE : MBEDTLS_SSL_VERIFY_OPTIONAL));

    assert(ssl_set_require_validation(ctx, false) == 0);
    assert(ssl_load_ca_cert_file(ctx, "example.crt") == 0);
    assert(mode == MBEDTLS_SSL_VERIFY_NONE);

    assert(ssl_set_require_validation(ctx, true) == 0);
    assert(ssl_load_ca_cert_file(ctx, "example.crt") == 0);
    assert(mode == MBEDTLS_SSL_VERIFY_OPTIONAL);

    ssl_context_free(ctx);
}

int main(void)
{
    check_context(false);
    check_context(true);
    return 0;
}

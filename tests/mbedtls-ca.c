/* SPDX-License-Identifier: MIT */
/*
 * Run from the ssl repository root with Mbed TLS 2.x or 3.x:
 * cc -Wall -Werror -I. tests/mbedtls-ca.c mbedtls.c \
 *    -Wl,--wrap=mbedtls_ssl_conf_authmode -lmbedtls -lmbedx509 -lmbedcrypto \
 *    -o /tmp/mbedtls-ca && /tmp/mbedtls-ca
 */

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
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

/* Mbed TLS cannot parse Ed25519 certificates */
static const char ed25519_cert[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBOjCB7aADAgECAhQdRG8WudM7C/6muMq/Jl7RCBLAwDAFBgMrZXAwEjEQMA4G\n"
    "A1UEAwwHRWQyNTUxOTAgFw0yNjEyMTcwODUwMjFaGA8yMTI2MTEyMzA4NTAyMVow\n"
    "EjEQMA4GA1UEAwwHRWQyNTUxOTAqMAUGAytlcAMhAFC4mXcEgafikgozHGD6Ffsr\n"
    "4vgH6ugYcJigujW8q1yMo1MwUTAdBgNVHQ4EFgQU6U0SmpuQ78nx9YAlXQnoJqxU\n"
    "qF0wHwYDVR0jBBgwFoAU6U0SmpuQ78nx9YAlXQnoJqxUqF0wDwYDVR0TAQH/BAUw\n"
    "AwEB/zAFBgMrZXADQQB2rDlgIGHUMsxNhp/mG7omqLhW0WprXs/qlehSlL9o62yb\n"
    "3NPnWvtOi/CcwCuvXIJeTP74E+7wtA30vwEoRfUJ\n"
    "-----END CERTIFICATE-----\n";

/* A bundle with a certificate that cannot be parsed still loads the others */
static void check_bundle(void)
{
    char path[] = "/tmp/mbedtls-ca-XXXXXX";
    struct ssl_context *ctx;
    FILE *in, *out;
    int fd, c;

    fd = mkstemp(path);
    assert(fd >= 0);
    out = fdopen(fd, "w");
    in = fopen("example.crt", "r");
    assert(out && in);
    fputs(ed25519_cert, out);
    while ((c = fgetc(in)) != EOF)
        fputc(c, out);
    fclose(in);
    fclose(out);

    ctx = ssl_context_new(false);
    assert(ctx);
    assert(ssl_load_ca_cert_file(ctx, path) == 0);
    assert(ssl_load_ca_cert_file(ctx, "nonexistent.crt") == -1);
    ssl_context_free(ctx);

    unlink(path);
}

int main(void)
{
    check_context(false);
    check_context(true);
    check_bundle();
    return 0;
}

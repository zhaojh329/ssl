/* SPDX-License-Identifier: MIT */
/*
 * Author: Jianhui Zhao <zhaojh329@gmail.com>
 */

#include <string.h>
#include <unistd.h>
#include <stdlib.h>
#include <fcntl.h>
#include <errno.h>

#include "ssl.h"

#include <mbedtls/ssl.h>
#include <mbedtls/x509.h>
#include <mbedtls/error.h>
#include <mbedtls/version.h>

#if MBEDTLS_VERSION_MAJOR < 4
#include <mbedtls/entropy.h>
#endif

#if MBEDTLS_VERSION_NUMBER < 0x02040000L
#include <mbedtls/net.h>
#else
#include <mbedtls/net_sockets.h>
#endif

#if defined(MBEDTLS_SSL_CACHE_C)
#include <mbedtls/ssl_cache.h>
#endif

struct ssl_context {
    mbedtls_ssl_config conf;
    mbedtls_pk_context key;
    mbedtls_x509_crt ca_cert;
    mbedtls_x509_crt cert;
#if defined(MBEDTLS_SSL_CACHE_C)
    mbedtls_ssl_cache_context cache;
#endif
    bool server;
    int *ciphersuites;
#if MBEDTLS_VERSION_NUMBER >= 0x03020000L
    mbedtls_ssl_protocol_version max_tls_version;
#else
    int max_major_ver;
    int max_minor_ver;
#endif
};

#ifndef MBEDTLS_PRIVATE
#define MBEDTLS_PRIVATE(member) member
#endif

struct mbedtls_ssl {
    int err;
    mbedtls_ssl_context ssl;
    mbedtls_net_context net;
};

static inline mbedtls_ssl_context *ssl_to_mbedtls_ssl(struct ssl *ssl)
{
    return &((struct mbedtls_ssl *)ssl)->ssl;
}

#if MBEDTLS_VERSION_MAJOR < 4
static int urandom(void *ctx, unsigned char *out, size_t len)
{
    int ret = 0;
    int fd;

    fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0)
        return MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;

    /* read() may return less than requested, for example after a signal */
    while (len > 0) {
        ssize_t n = read(fd, out, len);

        if (n < 0 && errno == EINTR)
            continue;

        if (n <= 0) {
            ret = MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
            break;
        }

        out += n;
        len -= n;
    }

    close(fd);

    return ret;
}
#endif

#define AES_GCM_CIPHERS(v)				\
    MBEDTLS_TLS_##v##_WITH_AES_128_GCM_SHA256,	\
    MBEDTLS_TLS_##v##_WITH_AES_256_GCM_SHA384

#define AES_CBC_CIPHERS(v)				\
    MBEDTLS_TLS_##v##_WITH_AES_128_CBC_SHA,		\
    MBEDTLS_TLS_##v##_WITH_AES_256_CBC_SHA

#define AES_CIPHERS(v)					\
    AES_GCM_CIPHERS(v),				\
    AES_CBC_CIPHERS(v)

#ifdef MBEDTLS_SSL_PROTO_TLS1_3
#define TLS13_CIPHERS					\
    MBEDTLS_TLS1_3_CHACHA20_POLY1305_SHA256,		\
    MBEDTLS_TLS1_3_AES_256_GCM_SHA384,			\
    MBEDTLS_TLS1_3_AES_128_GCM_SHA256,			\
    MBEDTLS_TLS1_3_AES_128_CCM_SHA256,			\
    MBEDTLS_TLS1_3_AES_128_CCM_8_SHA256

static const int tls13_ciphersuites[] = { TLS13_CIPHERS };
#endif

static const int default_ciphersuites_server[] =
{
#ifdef MBEDTLS_SSL_PROTO_TLS1_3
    TLS13_CIPHERS,
#endif

    MBEDTLS_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    AES_GCM_CIPHERS(ECDHE_ECDSA),
    MBEDTLS_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    AES_GCM_CIPHERS(ECDHE_RSA),
    AES_CBC_CIPHERS(ECDHE_RSA),
#if MBEDTLS_VERSION_MAJOR < 4
    AES_CIPHERS(RSA),
#endif
    0
};

static const int default_ciphersuites_client[] =
{
#ifdef MBEDTLS_SSL_PROTO_TLS1_3
    TLS13_CIPHERS,
#endif

    MBEDTLS_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    AES_GCM_CIPHERS(ECDHE_ECDSA),
    MBEDTLS_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    AES_GCM_CIPHERS(ECDHE_RSA),
#if MBEDTLS_VERSION_MAJOR < 4
    MBEDTLS_TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    AES_GCM_CIPHERS(DHE_RSA),
#endif
    AES_CBC_CIPHERS(ECDHE_ECDSA),
    AES_CBC_CIPHERS(ECDHE_RSA),
#if MBEDTLS_VERSION_MAJOR < 4
    AES_CBC_CIPHERS(DHE_RSA),
#endif
#ifdef MBEDTLS_TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA
    MBEDTLS_TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA,
#endif
#if MBEDTLS_VERSION_MAJOR < 4
    AES_CIPHERS(RSA),
#endif
#ifdef MBEDTLS_TLS_RSA_WITH_3DES_EDE_CBC_SHA
    MBEDTLS_TLS_RSA_WITH_3DES_EDE_CBC_SHA,
#endif
    0
};

const char *ssl_last_error_string(struct ssl *ssl, char *buf, int len)
{
    mbedtls_strerror(ssl->err, buf, len);
    return buf;
}

struct ssl_context *ssl_context_new(bool server)
{
    struct ssl_context *ctx;
    mbedtls_ssl_config *conf;
    int ep;

    ctx = calloc(1, sizeof(*ctx));
    if (!ctx)
        return NULL;

#if MBEDTLS_VERSION_MAJOR >= 4 || defined(MBEDTLS_PSA_CRYPTO_CLIENT)
    if (psa_crypto_init() != PSA_SUCCESS) {
        free(ctx);
        return NULL;
    }
#endif

    ctx->server = server;
    mbedtls_pk_init(&ctx->key);
    mbedtls_x509_crt_init(&ctx->cert);
    mbedtls_x509_crt_init(&ctx->ca_cert);

#if defined(MBEDTLS_SSL_CACHE_C)
    mbedtls_ssl_cache_init(&ctx->cache);
    mbedtls_ssl_cache_set_timeout(&ctx->cache, 30 * 60);
    mbedtls_ssl_cache_set_max_entries(&ctx->cache, 5);
#endif

    conf = &ctx->conf;
    mbedtls_ssl_config_init(conf);

    ep = server ? MBEDTLS_SSL_IS_SERVER : MBEDTLS_SSL_IS_CLIENT;

    if (mbedtls_ssl_config_defaults(conf, ep, MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT)) {
        ssl_context_free(ctx);
        return NULL;
    }

#if MBEDTLS_VERSION_MAJOR < 4
    mbedtls_ssl_conf_rng(conf, urandom, NULL);
#endif

    if (server) {
        mbedtls_ssl_conf_authmode(conf, MBEDTLS_SSL_VERIFY_NONE);
        mbedtls_ssl_conf_ciphersuites(conf, default_ciphersuites_server);
#if MBEDTLS_VERSION_NUMBER >= 0x03020000L
        mbedtls_ssl_conf_min_tls_version(conf, MBEDTLS_SSL_VERSION_TLS1_2);
#else
        mbedtls_ssl_conf_min_version(conf, MBEDTLS_SSL_MAJOR_VERSION_3, MBEDTLS_SSL_MINOR_VERSION_3);
#endif
    } else {
        mbedtls_ssl_conf_authmode(conf, MBEDTLS_SSL_VERIFY_OPTIONAL);
        mbedtls_ssl_conf_ciphersuites(conf, default_ciphersuites_client);
    }

    /* Remember the default maximum version so that it can be restored */
#if MBEDTLS_VERSION_NUMBER >= 0x03020000L
    ctx->max_tls_version = conf->MBEDTLS_PRIVATE(max_tls_version);
#else
    ctx->max_major_ver = conf->MBEDTLS_PRIVATE(max_major_ver);
    ctx->max_minor_ver = conf->MBEDTLS_PRIVATE(max_minor_ver);
#endif

#if defined(MBEDTLS_SSL_CACHE_C)
    mbedtls_ssl_conf_session_cache(conf, &ctx->cache,
                       mbedtls_ssl_cache_get,
                       mbedtls_ssl_cache_set);
#endif
    return ctx;
}

void ssl_context_free(struct ssl_context *ctx)
{
    if (!ctx)
        return;

#if defined(MBEDTLS_SSL_CACHE_C)
    mbedtls_ssl_cache_free(&ctx->cache);
#endif
    mbedtls_pk_free(&ctx->key);
    mbedtls_x509_crt_free(&ctx->ca_cert);
    mbedtls_x509_crt_free(&ctx->cert);
    mbedtls_ssl_config_free(&ctx->conf);
    free(ctx->ciphersuites);
    free(ctx);
}

static void ssl_update_own_cert(struct ssl_context *ctx)
{
    if (!ctx->cert.version)
        return;

    if (mbedtls_pk_get_bitlen(&ctx->key) == 0)
        return;

    mbedtls_ssl_conf_own_cert(&ctx->conf, &ctx->cert, &ctx->key);
}

int ssl_load_ca_cert_file(struct ssl_context *ctx, const char *file)
{
    int ret;

    /*
     * A positive value is the number of certificates that Mbed TLS could
     * not parse, for example ones using an algorithm it does not support.
     * Use the others, as OpenSSL does.
     */
    ret = mbedtls_x509_crt_parse_file(&ctx->ca_cert, file);
    if (ret < 0)
        return -1;

    mbedtls_ssl_conf_ca_chain(&ctx->conf, &ctx->ca_cert, NULL);

    return 0;
}

int ssl_load_cert_file(struct ssl_context *ctx, const char *file)
{
    int ret;

    ret = mbedtls_x509_crt_parse_file(&ctx->cert, file);
    if (ret)
        return -1;

    ssl_update_own_cert(ctx);

    return 0;
}

int ssl_load_key_file(struct ssl_context *ctx, const char *file)
{
    int ret;

#if MBEDTLS_VERSION_MAJOR >= 4
    ret = mbedtls_pk_parse_keyfile(&ctx->key, file, NULL);
#elif (MBEDTLS_VERSION_NUMBER >= 0x03000000)
    ret = mbedtls_pk_parse_keyfile(&ctx->key, file, NULL, urandom, NULL);
#else
    ret = mbedtls_pk_parse_keyfile(&ctx->key, file, NULL);
#endif
    if (ret)
        return -1;

    ssl_update_own_cert(ctx);

    return 0;
}

#ifdef MBEDTLS_SSL_PROTO_TLS1_3
static bool is_tls13_ciphersuite(int id)
{
    size_t i;

    for (i = 0; i < sizeof(tls13_ciphersuites) / sizeof(tls13_ciphersuites[0]); i++) {
        if (tls13_ciphersuites[i] == id)
            return true;
    }

    return false;
}

/*
 * Mbed TLS uses one list for all TLS versions. Keep the default TLS 1.3
 * ciphersuites when the list has none, as OpenSSL configures them
 * separately: without them, TLS 1.3 handshakes fail.
 */
static int *add_tls13_ciphersuites(int *ciphersuites, size_t len)
{
    size_t n = sizeof(tls13_ciphersuites) / sizeof(tls13_ciphersuites[0]);
    size_t i;
    int *tmp;

    for (i = 0; i < len; i++) {
        if (is_tls13_ciphersuite(ciphersuites[i]))
            return ciphersuites;
    }

    tmp = realloc(ciphersuites, (len + n + 1) * sizeof(int));
    if (tmp == NULL) {
        free(ciphersuites);
        return NULL;
    }

    memmove(tmp + n, tmp, (len + 1) * sizeof(int));
    memcpy(tmp, tls13_ciphersuites, sizeof(tls13_ciphersuites));

    return tmp;
}
#endif

int ssl_set_ciphers(struct ssl_context *ctx, const char *ciphers)
{
    int *ciphersuites = NULL, *tmp, id;
    char *cipherstr, *p, *last, c;
    size_t len = 0;

    if (ciphers == NULL)
        return -1;

    cipherstr = strdup(ciphers);

    if (cipherstr == NULL)
        return -1;

    for (p = cipherstr, last = p;; p++) {
        if (*p == ':' || *p == 0) {
            c = *p;
            *p = 0;

            id = mbedtls_ssl_get_ciphersuite_id(last);

            if (id != 0) {
                tmp = realloc(ciphersuites, (len + 2) * sizeof(int));

                if (tmp == NULL) {
                    free(ciphersuites);
                    free(cipherstr);

                    return -1;
                }

                ciphersuites = tmp;
                ciphersuites[len++] = id;
                ciphersuites[len] = 0;
            }

            if (c == 0)
                break;

            last = p + 1;
        }

        /*
         * mbedTLS expects cipher names with dashes while many sources elsewhere
         * like the Firefox wiki or Wireshark specify ciphers with underscores,
         * so simply convert all underscores to dashes to accept both notations.
         */
        else if (*p == '_') {
            *p = '-';
        }
    }

    free(cipherstr);

    if (len == 0)
        return -1;

#ifdef MBEDTLS_SSL_PROTO_TLS1_3
    ciphersuites = add_tls13_ciphersuites(ciphersuites, len);
    if (ciphersuites == NULL)
        return -1;
#endif

    mbedtls_ssl_conf_ciphersuites(&ctx->conf, ciphersuites);
    free(ctx->ciphersuites);

    ctx->ciphersuites = ciphersuites;

    return 0;
}

int ssl_set_require_validation(struct ssl_context *ctx, bool require)
{
    int mode = MBEDTLS_SSL_VERIFY_OPTIONAL;

    if (!require)
        mode = MBEDTLS_SSL_VERIFY_NONE;

    /*
     * Force TLS 1.2 when not requiring validation for now, and restore the
     * default maximum version when validation is required again.
     */
    if (!ctx->server) {
#if MBEDTLS_VERSION_NUMBER >= 0x03020000L
        mbedtls_ssl_conf_max_tls_version(&ctx->conf,
                require ? ctx->max_tls_version : MBEDTLS_SSL_VERSION_TLS1_2);
#else
        if (require)
            mbedtls_ssl_conf_max_version(&ctx->conf, ctx->max_major_ver,
                                        ctx->max_minor_ver);
        else
            mbedtls_ssl_conf_max_version(&ctx->conf, MBEDTLS_SSL_MAJOR_VERSION_3,
                                        MBEDTLS_SSL_MINOR_VERSION_3);
#endif
    }

    mbedtls_ssl_conf_authmode(&ctx->conf, mode);

    return 0;
}

struct ssl *ssl_session_new(struct ssl_context *ctx, int sock)
{
    struct mbedtls_ssl *ssl;

    ssl = calloc(1, sizeof(struct mbedtls_ssl));
    if (!ssl)
        return NULL;

    mbedtls_ssl_init(&ssl->ssl);

    if (mbedtls_ssl_setup(&ssl->ssl, &ctx->conf)) {
        free(ssl);
        return NULL;
    }

    ssl->net.fd = sock;

    mbedtls_ssl_set_bio(&ssl->ssl, &ssl->net, mbedtls_net_send, mbedtls_net_recv, NULL);

    return (struct ssl *)ssl;
}

void ssl_session_free(struct ssl *ssl)
{
    if (!ssl)
        return;

    mbedtls_ssl_free(ssl_to_mbedtls_ssl(ssl));
    free(ssl);
}

void ssl_set_server_name(struct ssl *ssl, const char *name)
{
    mbedtls_ssl_set_hostname(ssl_to_mbedtls_ssl(ssl), name);
}

#define ssl_need_retry(ret)                         \
    do {                                            \
        if (ret == MBEDTLS_ERR_SSL_WANT_READ)       \
            return SSL_WANT_READ;                   \
        else if (ret == MBEDTLS_ERR_SSL_WANT_WRITE) \
            return SSL_WANT_WRITE;                  \
    } while (0)

/*
 * Mbed TLS 4.x always reports TLS 1.3 NewSessionTicket messages, which
 * is not an error: the operation just has to be called again.
 */
#ifdef MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET
#define ssl_new_session_ticket(ret) (ret == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET)
#else
#define ssl_new_session_ticket(ret) 0
#endif

static void ssl_verify_cert(mbedtls_ssl_context *ssl, void (*on_verify_error)(int error, const char *str, void *arg), void *arg)
{
    const char *msg = NULL;
    int r;

    /* Mbed TLS 4.x reports a skipped verification (VERIFY_NONE) as a flag */
    r = mbedtls_ssl_get_verify_result(ssl) & ~MBEDTLS_X509_BADCERT_SKIP_VERIFY;

    if (r & MBEDTLS_X509_BADCERT_EXPIRED)
        msg = "certificate has expired";
    else if (r & MBEDTLS_X509_BADCERT_REVOKED)
        msg = "certificate has been revoked";
    else if (r & MBEDTLS_X509_BADCERT_CN_MISMATCH)
        msg = "certificate common name does not match host name";
    else if (r & MBEDTLS_X509_BADCERT_NOT_TRUSTED)
        msg = "certificate is self-signed or not signed by a trusted CA";
    else
        msg = "unknown error";

    if (r && on_verify_error)
        on_verify_error(r, msg, arg);
}

static int ssl_handshake(struct ssl *ssl, bool server,
        void (*on_verify_error)(int error, const char *str, void *arg), void *arg)
{
    int r;

    ssl->err = 0;

    do {
        r = mbedtls_ssl_handshake(ssl_to_mbedtls_ssl(ssl));
    } while (ssl_new_session_ticket(r));

    if (r == 0) {
        ssl_verify_cert(ssl_to_mbedtls_ssl(ssl), on_verify_error, arg);
        return SSL_OK;
    }

    ssl_need_retry(r);

    ssl->err = r;

    return SSL_ERROR;
}

int ssl_accept(struct ssl *ssl, void (*on_verify_error)(int error, const char *str, void *arg), void *arg)
{
    return ssl_handshake(ssl, true, on_verify_error, arg);
}

int ssl_connect(struct ssl *ssl, void (*on_verify_error)(int error, const char *str, void *arg), void *arg)
{
    return ssl_handshake(ssl, false, on_verify_error, arg);
}

int ssl_write(struct ssl *ssl, const void *buf, int len)
{
    int done = 0;
    int ret = 0;

    ssl->err = 0;

    while (done != len) {
        ret = mbedtls_ssl_write(ssl_to_mbedtls_ssl(ssl), (const unsigned char *)buf + done, len - done);

        if (ssl_new_session_ticket(ret))
            continue;

        if (ret < 0) {
            /*
             * Report the data already written: the caller must retry with
             * the rest, or Mbed TLS would count its pending record twice.
             */
            if (done > 0 && (ret == MBEDTLS_ERR_SSL_WANT_READ ||
                             ret == MBEDTLS_ERR_SSL_WANT_WRITE))
                return done;

            ssl_need_retry(ret);
            ssl->err = ret;
            return -1;
        }

        done += ret;
    }

    return done;
}

int ssl_read(struct ssl *ssl, void *buf, int len)
{
    int ret;

    do {
        ret = mbedtls_ssl_read(ssl_to_mbedtls_ssl(ssl), (unsigned char *)buf, len);
    } while (ssl_new_session_ticket(ret));

    ssl->err = 0;

    if (ret < 0) {
        ssl_need_retry(ret);

        if (ret == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY)
            return 0;

        ssl->err = ret;
        return SSL_ERROR;
    }

    return ret;
}

/* SPDX-License-Identifier: MIT */
/*
 * Author: Jianhui Zhao <zhaojh329@gmail.com>
 */

#include <arpa/inet.h>
#include <string.h>

#include "ssl.h"

#if defined(HAVE_WOLFSSL)
#include <wolfssl/options.h>
#include <wolfssl/openssl/ssl.h>
#else
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#endif

/* Ciphersuite preference:
 * - for server, no weak ciphers are used if you use an ECDSA key.
 * - forward-secret (pfs), authenticated (AEAD) ciphers are at the top:
 *   	chacha20-poly1305, the fastest in software, 256-bits
 * 	aes128-gcm, 128-bits
 * 	aes256-gcm, 256-bits
 * - key exchange: prefer ECDHE, then DHE (client only)
 * - forward-secret ECDSA CBC ciphers (client-only)
 * - forward-secret RSA CBC ciphers
 * - non-pfs ciphers
 *	aes128, aes256, 3DES(client only)
 */

#ifdef WOLFSSL_SSL_H
# define top_ciphers							\
                "TLS13-CHACHA20-POLY1305-SHA256:"	\
                "TLS13-AES128-GCM-SHA256:"		\
                "TLS13-AES256-GCM-SHA384:"		\
                ecdhe_aead_ciphers
#else
# define top_ciphers							\
                ecdhe_aead_ciphers
#endif

# define tls13_ciphersuites	"TLS_CHACHA20_POLY1305_SHA256:"		\
                "TLS_AES_128_GCM_SHA256:"		\
                "TLS_AES_256_GCM_SHA384"

#define ecdhe_aead_ciphers						\
                "ECDHE-ECDSA-CHACHA20-POLY1305:"	\
                "ECDHE-ECDSA-AES128-GCM-SHA256:"	\
                "ECDHE-ECDSA-AES256-GCM-SHA384:"	\
                "ECDHE-RSA-CHACHA20-POLY1305:"		\
                "ECDHE-RSA-AES128-GCM-SHA256:"		\
                "ECDHE-RSA-AES256-GCM-SHA384"

#define dhe_aead_ciphers						\
                "DHE-RSA-CHACHA20-POLY1305:"		\
                "DHE-RSA-AES128-GCM-SHA256:"		\
                "DHE-RSA-AES256-GCM-SHA384"

#define ecdhe_ecdsa_cbc_ciphers						\
                "ECDHE-ECDSA-AES128-SHA:"		\
                "ECDHE-ECDSA-AES256-SHA"

#define ecdhe_rsa_cbc_ciphers						\
                "ECDHE-RSA-AES128-SHA:"			\
                "ECDHE-RSA-AES256-SHA"

#define dhe_cbc_ciphers							\
                "DHE-RSA-AES128-SHA:"			\
                "DHE-RSA-AES256-SHA:"			\
                "DHE-DES-CBC3-SHA"

#define non_pfs_aes							\
                "AES128-GCM-SHA256:"			\
                "AES256-GCM-SHA384:"			\
                "AES128-SHA:"				\
                "AES256-SHA"

#define server_cipher_list						\
                top_ciphers ":"				\
                ecdhe_rsa_cbc_ciphers ":"		\
                non_pfs_aes

#define client_cipher_list						\
                top_ciphers ":"				\
                dhe_aead_ciphers ":"			\
                ecdhe_ecdsa_cbc_ciphers ":"		\
                ecdhe_rsa_cbc_ciphers ":"		\
                dhe_cbc_ciphers ":"			\
                non_pfs_aes ":"				\
                "DES-CBC3-SHA"

struct ssl_context {
};

struct openssl_ssl {
    int err;
    SSL *ssl;
};

static inline SSL *ssl_to_openssl(struct ssl *ssl)
{
    return ((struct openssl_ssl *)ssl)->ssl;
}

const char *ssl_last_error_string(struct ssl *ssl, char *buf, int len)
{
    const char *file = "", *data = "";
    int line = 0, flags = 0;

    if (ssl->err == SSL_ERROR_SSL) {
        unsigned long e;
        int used;

#ifndef WOLFSSL_SSL_H
        if (ERR_GET_REASON(ERR_peek_error()) == SSL_R_CERTIFICATE_VERIFY_FAILED) {
            long verify_error = SSL_get_verify_result(ssl_to_openssl(ssl));

            snprintf(buf, len, "certificate verify failed (%ld): %s",
                     verify_error, X509_verify_cert_error_string(verify_error));
            return buf;
        }
#endif

        /* Keep ssl->err, so that the next call gives the same result */
#if OPENSSL_VERSION_MAJOR < 3
        e = ERR_peek_error_line_data(&file, &line, &data, &flags);
#else
        e = ERR_peek_error_all(&file, &line, NULL, &data, &flags);
#endif
        ERR_error_string_n(e, buf, len);

        used = strlen(buf);

        snprintf(buf + used, len - used, ":%s:%d:%s", file, line, (flags & ERR_TXT_STRING) ? data : "");
    } else if (ssl->err == SSL_ERROR_SYSCALL) {
        snprintf(buf, len, "%s", strerror(errno));
    } else {
        ERR_error_string_n(ssl->err, buf, len);
    }

    return buf;
}

struct ssl_context *ssl_context_new(bool server)
{
    const SSL_METHOD *m;
    SSL_CTX *c;

#if OPENSSL_VERSION_NUMBER < 0x10100000L
    static bool _init = false;

    if (!_init) {
        SSL_load_error_strings();
        SSL_library_init();
        _init = true;
    }
# ifndef TLS_server_method
#  define TLS_server_method SSLv23_server_method
# endif
# ifndef TLS_client_method
#  define TLS_client_method SSLv23_client_method
# endif
#endif

    if (server) {
        m = TLS_server_method();
    } else
        m = TLS_client_method();

    c = SSL_CTX_new(m);
    if (!c)
        return NULL;

    SSL_CTX_set_verify(c, SSL_VERIFY_NONE, NULL);
#if defined(SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER)
    SSL_CTX_set_mode(c, SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
#endif

    SSL_CTX_set_options(c, SSL_OP_NO_COMPRESSION | SSL_OP_SINGLE_ECDH_USE | SSL_OP_CIPHER_SERVER_PREFERENCE);
#if defined(SSL_CTX_set_ecdh_auto) && OPENSSL_VERSION_NUMBER < 0x10100000L
    SSL_CTX_set_ecdh_auto(c, 1);
#elif OPENSSL_VERSION_NUMBER >= 0x10101000L
    SSL_CTX_set_ciphersuites(c, tls13_ciphersuites);
#endif
    if (server) {
#if OPENSSL_VERSION_NUMBER >= 0x10100000L
        SSL_CTX_set_min_proto_version(c, TLS1_2_VERSION);
#else
        SSL_CTX_set_options(c, SSL_OP_NO_SSLv3 | SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1);
#endif
        SSL_CTX_set_cipher_list(c, server_cipher_list);
    } else {
        SSL_CTX_set_cipher_list(c, client_cipher_list);
    }
    SSL_CTX_set_quiet_shutdown(c, 1);

    return (void *)c;
}

void ssl_context_free(struct ssl_context *ctx)
{
    if (!ctx)
        return;

    SSL_CTX_free((void *)ctx);
}

int ssl_load_ca_cert_file(struct ssl_context *ctx, const char *file)
{
    int ret;

    ret = SSL_CTX_load_verify_locations((void *)ctx, file, NULL);
    if (ret < 1) {
        /* Keep PEM bundle support, then try a single DER certificate. */
        ERR_clear_error();
#ifdef WOLFSSL_SSL_H
#ifdef WOLFSSL_DER_LOAD
        ret = wolfSSL_CTX_der_load_verify_locations((void *)ctx, file, SSL_FILETYPE_ASN1);
#endif
#else
        X509_LOOKUP *lookup = X509_STORE_add_lookup(SSL_CTX_get_cert_store((void *)ctx),
                                                   X509_LOOKUP_file());
        if (!lookup)
            return -1;

        ret = X509_LOOKUP_load_file(lookup, file, SSL_FILETYPE_ASN1);
#endif
    }
    if (ret < 1)
        return -1;

    return 0;
}

int ssl_load_cert_file(struct ssl_context *ctx, const char *file)
{
    int ret;

    ret = SSL_CTX_use_certificate_chain_file((void *)ctx, file);
    if (ret < 1)
        ret = SSL_CTX_use_certificate_file((void *)ctx, file, SSL_FILETYPE_ASN1);

    if (ret < 1)
        return -1;

    return 0;
}

int ssl_load_key_file(struct ssl_context *ctx, const char *file)
{
    int ret;

    ret = SSL_CTX_use_PrivateKey_file((void *)ctx, file, SSL_FILETYPE_PEM);
    if (ret < 1)
        ret = SSL_CTX_use_PrivateKey_file((void *)ctx, file, SSL_FILETYPE_ASN1);

    if (ret < 1)
        return -1;

    return 0;
}

int ssl_set_ciphers(struct ssl_context *ctx, const char *ciphers)
{
    int ret = SSL_CTX_set_cipher_list((void *) ctx, ciphers);

    if (ret == 0)
        return -1;

    return 0;
}

int ssl_set_require_validation(struct ssl_context *ctx, bool require)
{
    int mode = SSL_VERIFY_PEER;

    if (!require)
        mode = SSL_VERIFY_NONE;

    SSL_CTX_set_verify((void *)ctx, mode, NULL);

    return 0;
}

struct ssl *ssl_session_new(struct ssl_context *ctx, int sock)
{
    struct openssl_ssl *ssl = calloc(1, sizeof(struct openssl_ssl));
    if (!ssl)
        return NULL;

    /* SSL_new() copies the context's verification mode into the session. */
    ssl->ssl = SSL_new((void *)ctx);
    if (!ssl->ssl)
        goto err;

    SSL_set_fd(ssl->ssl, sock);

    SSL_set_mode(ssl->ssl, SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER | SSL_MODE_ENABLE_PARTIAL_WRITE);

    return (struct ssl *)ssl;

err:
    free(ssl);
    return NULL;
}

void ssl_session_free(struct ssl *ssl)
{
    if (!ssl)
        return;

    SSL_shutdown(ssl_to_openssl(ssl));
    SSL_free(ssl_to_openssl(ssl));
    free(ssl);
}

void ssl_set_server_name(struct ssl *ssl, const char *name)
{
    SSL *ossl = ssl_to_openssl(ssl);
    unsigned char addr[16];
    bool is_ip = inet_pton(AF_INET, name, addr) == 1 ||
                 inet_pton(AF_INET6, name, addr) == 1;

    if (!is_ip)
        SSL_set_tlsext_host_name(ossl, name);

#ifdef WOLFSSL_SSL_H
#if LIBWOLFSSL_VERSION_HEX >= 0x05009001
    /* Use the inherited mode: wolfSSL 5.9.1 can enforce IP checks even with SSL_VERIFY_NONE. */
    if (is_ip && SSL_get_verify_mode(ossl) != SSL_VERIFY_NONE)
        wolfSSL_check_ip_address(ossl, name);
    else
#endif
        wolfSSL_check_domain_name(ossl, name);
#elif OPENSSL_VERSION_NUMBER >= 0x40000000L
    /* OpenSSL 4.0 deprecated SSL_set1_host() in favour of separate calls for names and addresses */
    SSL_set_hostflags(ossl, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);

    if (is_ip)
        SSL_set1_ipaddr(ossl, name);
    else
        SSL_set1_dnsname(ossl, name);
#elif OPENSSL_VERSION_NUMBER >= 0x30000000L
    SSL_set_hostflags(ossl, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    SSL_set1_host(ossl, name);
#elif OPENSSL_VERSION_NUMBER >= 0x10100000L
    SSL_set_hostflags(ossl, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);

    if (is_ip)
        X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ossl), name);
    else
        SSL_set1_host(ossl, name);
#else
    X509_VERIFY_PARAM_set_hostflags(SSL_get0_param(ossl),
                                   X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);

    if (is_ip)
        X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ossl), name);
    else
        X509_VERIFY_PARAM_set1_host(SSL_get0_param(ossl), name, 0);
#endif
}

static void ssl_verify_cert(SSL *ssl, void (*on_verify_error)(int error, const char *str, void *arg), void *arg)
{
    int res;

    res = SSL_get_verify_result(ssl);
    if (res != X509_V_OK && on_verify_error)
        on_verify_error(res, X509_verify_cert_error_string(res), arg);
}

#ifdef WOLFSSL_SSL_H
static void report_wolfssl_asn_error(SSL *ssl, int r,
                void (*on_verify_error)(int error, const char *str, void *arg), void *arg)
{
    switch (r) {
    case ASN_PARSE_E:
    case ASN_VERSION_E:
    case ASN_GETINT_E:
    case ASN_RSA_KEY_E:
    case ASN_OBJECT_ID_E:
    case ASN_TAG_NULL_E:
    case ASN_EXPECT_0_E:
    case ASN_BITSTR_E:
    case ASN_UNKNOWN_OID_E:
    case ASN_DATE_SZ_E:
    case ASN_BEFORE_DATE_E:
    case ASN_AFTER_DATE_E:
    case ASN_SIG_OID_E:
    case ASN_TIME_E:
    case ASN_INPUT_E:
    case ASN_SIG_CONFIRM_E:
    case ASN_SIG_HASH_E:
    case ASN_SIG_KEY_E:
    case ASN_DH_KEY_E:
#if LIBWOLFSSL_VERSION_HEX < 0x05000000
    case ASN_NTRU_KEY_E:
#endif
    case ASN_CRIT_EXT_E:
    case ASN_ALT_NAME_E:
    case ASN_NO_PEM_HEADER:
    case ASN_ECC_KEY_E:
    case ASN_NO_SIGNER_E:
    case ASN_CRL_CONFIRM_E:
    case ASN_CRL_NO_SIGNER_E:
    case ASN_OCSP_CONFIRM_E:
    case ASN_NAME_INVALID_E:
    case ASN_NO_SKID:
    case ASN_NO_AKID:
    case ASN_NO_KEYUSAGE:
    case ASN_COUNTRY_SIZE_E:
    case ASN_PATHLEN_SIZE_E:
    case ASN_PATHLEN_INV_E:
#if LIBWOLFSSL_VERSION_HEX >= 0x04004000
    case ASN_SELF_SIGNED_E:
#endif
        if (on_verify_error)
            on_verify_error(r, wc_GetErrorString(r), arg);
    }
}
#endif

#define ssl_need_retry(ret)                     \
    do {                                        \
        if (ret == SSL_ERROR_WANT_READ)         \
            return SSL_WANT_READ;               \
        else if (ret == SSL_ERROR_WANT_WRITE)   \
            return SSL_WANT_WRITE;              \
    } while (0)

static int ssl_handshake(struct ssl *ssl, bool server,
    void (*on_verify_error)(int error, const char *str, void *arg), void *arg)
{
    SSL *ossl = ssl_to_openssl(ssl);
    int r;

    ERR_clear_error();

    ssl->err = 0;

    if (server)
        r = SSL_accept(ossl);
    else
        r = SSL_connect(ossl);

    if (r == 1) {
        ssl_verify_cert(ossl, on_verify_error, arg);
        return SSL_OK;
    }

    r = SSL_get_error(ossl, r);

    ssl_need_retry(r);

#ifdef WOLFSSL_SSL_H
    /* Report certificate errors, but the handshake has failed all the same */
    report_wolfssl_asn_error(ossl, r, on_verify_error, arg);
#endif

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
    SSL *ossl = ssl_to_openssl(ssl);
    int ret;

    ERR_clear_error();

    ssl->err = 0;

    ret = SSL_write(ossl, buf, len);

    if (ret <= 0) {
        ret = SSL_get_error(ossl, ret);
        ssl_need_retry(ret);
        ssl->err = ret;
        return SSL_ERROR;
    }

    return ret;
}

int ssl_read(struct ssl *ssl, void *buf, int len)
{
    SSL *ossl = ssl_to_openssl(ssl);
    int ret;

    ERR_clear_error();

    ssl->err = 0;

    ret = SSL_read(ossl, buf, len);
    if (ret <= 0) {
        ret = SSL_get_error(ossl, ret);
        ssl_need_retry(ret);

        if (ret == SSL_ERROR_ZERO_RETURN)
            return 0;

        ssl->err = ret;
        return SSL_ERROR;
    }

    return ret;
}

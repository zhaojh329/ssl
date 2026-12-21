/* SPDX-License-Identifier: MIT */
/*
 * Loopback tests: a client and a server of the same backend talk to each
 * other in one process over a non-blocking socketpair().
 *
 * Run from the repository root, as the tests use example.crt, example.key
 * and tests/other-ca.crt.
 */

#include <sys/socket.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdio.h>

#include "ssl.h"

#if defined(HAVE_MBEDTLS)
#include <mbedtls/ssl.h>
#include <mbedtls/version.h>
#elif defined(HAVE_WOLFSSL)
#include <wolfssl/options.h>
#include <wolfssl/openssl/ssl.h>
#else
#include <openssl/ssl.h>
#endif

#define BIG_SIZE (1 << 20)

static int failures;

#define CHECK(cond, ...)                                    \
    do {                                                    \
        if (!(cond)) {                                      \
            printf("  FAIL %s:%d: ", __FILE__, __LINE__);   \
            printf(__VA_ARGS__);                            \
            printf("\n");                                   \
            failures++;                                     \
        }                                                   \
    } while (0)

/* The negotiated TLS version, from the backend's own session */
static const char *tls_version(struct ssl *ssl)
{
#if defined(HAVE_MBEDTLS)
    struct { int err; mbedtls_ssl_context ssl; } *s = (void *)ssl;

    return mbedtls_ssl_get_version(&s->ssl);
#else
    struct { int err; SSL *ssl; } *s = (void *)ssl;

    return SSL_get_version(s->ssl);
#endif
}

struct pair {
    int sock[2];                    /* server, client */
    struct ssl_context *sctx;
    struct ssl_context *cctx;
    struct ssl *server;
    struct ssl *client;
    int verify_errors;
};

static void on_verify_error(int error, const char *str, void *arg)
{
    struct pair *p = arg;

    p->verify_errors++;
}

/* Contexts with the example certificate on the server side */
static void pair_init(struct pair *p)
{
    int size = 4096;
    int i;

    memset(p, 0, sizeof(*p));

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, p->sock)) {
        perror("socketpair");
        exit(2);
    }

    for (i = 0; i < 2; i++) {
        fcntl(p->sock[i], F_SETFL, O_NONBLOCK);
        setsockopt(p->sock[i], SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
        setsockopt(p->sock[i], SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
    }

    p->sctx = ssl_context_new(true);
    p->cctx = ssl_context_new(false);

    if (!p->sctx || !p->cctx ||
        ssl_load_cert_file(p->sctx, "example.crt") ||
        ssl_load_key_file(p->sctx, "example.key")) {
        fprintf(stderr, "cannot set up the contexts (run from the repository root)\n");
        exit(2);
    }
}

static void pair_free(struct pair *p)
{
    ssl_session_free(p->server);
    ssl_session_free(p->client);
    ssl_context_free(p->sctx);
    ssl_context_free(p->cctx);
    close(p->sock[0]);
    close(p->sock[1]);
}

/*
 * Create the sessions and run both handshakes. Returns SSL_OK or SSL_ERROR,
 * with the number of verification errors the client reported in
 * p->verify_errors.
 */
static int pair_handshake(struct pair *p, const char *server_name)
{
    bool server_done = false, client_done = false;
    int i, r;

    p->server = ssl_session_new(p->sctx, p->sock[0]);
    p->client = ssl_session_new(p->cctx, p->sock[1]);
    if (!p->server || !p->client) {
        fprintf(stderr, "ssl_session_new failed\n");
        exit(2);
    }

    if (server_name)
        ssl_set_server_name(p->client, server_name);

    for (i = 0; i < 1000 && !(server_done && client_done); i++) {
        if (!client_done) {
            r = ssl_connect(p->client, on_verify_error, p);
            if (r == SSL_ERROR)
                return SSL_ERROR;
            client_done = r == SSL_OK;
        }

        if (!server_done) {
            r = ssl_accept(p->server, NULL, NULL);
            if (r == SSL_ERROR)
                return SSL_ERROR;
            server_done = r == SSL_OK;
        }
    }

    return server_done && client_done ? SSL_OK : SSL_ERROR;
}

/* Rejected: the handshake failed, or the client reported a verification error */
static bool pair_rejected(struct pair *p, const char *server_name)
{
    return pair_handshake(p, server_name) != SSL_OK || p->verify_errors > 0;
}

/* Send len bytes from one session and receive them with the other */
static bool transfer(struct ssl *from, struct ssl *to, const unsigned char *data,
                     unsigned char *buf, int len)
{
    int sent = 0, received = 0, i, r;

    for (i = 0; i < 1000000 && received < len; i++) {
        if (sent < len) {
            r = ssl_write(from, data + sent, len - sent);
            if (r == SSL_ERROR)
                return false;
            if (r > 0)
                sent += r;
        }

        r = ssl_read(to, buf + received, len - received);
        if (r == SSL_ERROR || r == 0)
            return false;
        if (r > 0)
            received += r;
    }

    return received == len && !memcmp(data, buf, len);
}

static const char *default_version;

static void test_handshake(void)
{
    struct pair p;

    pair_init(&p);
    CHECK(pair_handshake(&p, NULL) == SSL_OK, "handshake failed");
    default_version = strdup(tls_version(p.client));
    printf("  negotiated %s\n", default_version);
    pair_free(&p);
}

static void test_data(void)
{
    unsigned char buf[64];
    struct pair p;

    pair_init(&p);
    CHECK(pair_handshake(&p, NULL) == SSL_OK, "handshake failed");

    CHECK(ssl_read(p.server, buf, sizeof(buf)) == SSL_WANT_READ,
          "ssl_read() without data must return SSL_WANT_READ");
    CHECK(transfer(p.client, p.server, (unsigned char *)"hello", buf, 5),
          "client to server failed");
    CHECK(transfer(p.server, p.client, (unsigned char *)"world!", buf, 6),
          "server to client failed");

    pair_free(&p);
}

/* Larger than one record and the socket buffers, so writes are partial */
static void test_big_write(void)
{
    unsigned char *data = malloc(BIG_SIZE), *buf = malloc(BIG_SIZE);
    struct pair p;
    int i;

    for (i = 0; i < BIG_SIZE; i++)
        data[i] = i * 7 + i / 251;

    pair_init(&p);
    CHECK(pair_handshake(&p, NULL) == SSL_OK, "handshake failed");
    CHECK(transfer(p.client, p.server, data, buf, BIG_SIZE),
          "1 MiB from client to server arrived incomplete or changed");
    pair_free(&p);

    free(data);
    free(buf);
}

static void test_verify(const char *ca, const char *name, bool expect_rejected)
{
    struct pair p;
    bool rejected;

    pair_init(&p);
    ssl_set_require_validation(p.cctx, true);
    CHECK(ssl_load_ca_cert_file(p.cctx, ca) == 0, "cannot load %s", ca);

    rejected = pair_rejected(&p, name);
    CHECK(rejected == expect_rejected, "CA %s, name %s: %s", ca, name,
          rejected ? "rejected" : "accepted");

    pair_free(&p);
}

static void test_verification(void)
{
    test_verify("example.crt", "localhost", false);
#if !defined(HAVE_MBEDTLS) || MBEDTLS_VERSION_NUMBER >= 0x03050000
    /* Mbed TLS checks IP address subject alternative names since 3.5.0 */
    test_verify("example.crt", "127.0.0.1", false);
#endif
    test_verify("example.crt", "127.0.0.2", true);
#ifndef HAVE_WOLFSSL
    test_verify("example.crt", "otherhost", true);
#endif
    test_verify("tests/other-ca.crt", "localhost", true);
}

/* Without validation, an untrusted certificate is accepted */
static void test_no_validation(void)
{
    struct pair p;

    pair_init(&p);
    ssl_set_require_validation(p.cctx, false);
    CHECK(ssl_load_ca_cert_file(p.cctx, "tests/other-ca.crt") == 0, "cannot load CA");
    CHECK(pair_handshake(&p, "localhost") == SSL_OK, "handshake failed");
    pair_free(&p);
}

/* Turning validation off and on again restores the default TLS version */
static void test_validation_toggle(void)
{
    struct pair p;

    pair_init(&p);
    ssl_set_require_validation(p.cctx, false);
    ssl_set_require_validation(p.cctx, true);
    CHECK(ssl_load_ca_cert_file(p.cctx, "example.crt") == 0, "cannot load CA");
    CHECK(pair_handshake(&p, "localhost") == SSL_OK, "handshake failed");
    CHECK(default_version && !strcmp(tls_version(p.client), default_version),
          "negotiated %s instead of %s", tls_version(p.client), default_version);
    pair_free(&p);
}

/* After a protocol error, the error and its string stay the same when read twice */
static void test_error_string(void)
{
    const char reply[] = "HTTP/1.0 400 Bad Request\r\n\r\n";
    char first[256], second[256];
    struct pair p;
    int i, r, err;

    pair_init(&p);
    p.client = ssl_session_new(p.cctx, p.sock[1]);

    /* The peer answers with plain text instead of a TLS handshake */
    CHECK(write(p.sock[0], reply, sizeof(reply) - 1) == sizeof(reply) - 1, "write failed");

    for (i = 0, r = SSL_WANT_READ; i < 100 && r != SSL_ERROR && r != SSL_OK; i++)
        r = ssl_connect(p.client, NULL, NULL);
    CHECK(r == SSL_ERROR, "handshake with a non-TLS peer did not fail");

    if (r == SSL_ERROR) {
        err = p.client->err;
        ssl_last_error_string(p.client, first, sizeof(first));
        ssl_last_error_string(p.client, second, sizeof(second));
        CHECK(!strcmp(first, second), "\"%s\" then \"%s\"", first, second);
        CHECK(p.client->err == err, "error changed from %d to %d", err, p.client->err);
    }

    pair_free(&p);
}

/* TLS 1.2 ciphersuite names for ssl_set_ciphers() */
#if defined(HAVE_MBEDTLS)
#define TLS12_CIPHERS "TLS-ECDHE-RSA-WITH-AES-128-GCM-SHA256"
#else
#define TLS12_CIPHERS "ECDHE-RSA-AES128-GCM-SHA256"
#endif

/* The client's list must not change the TLS version that is negotiated */
static void check_ciphers(const char *ciphers)
{
    struct pair p;

    pair_init(&p);
    CHECK(ssl_set_ciphers(p.cctx, ciphers) == 0, "cannot set %s", ciphers);
    CHECK(pair_handshake(&p, NULL) == SSL_OK, "handshake with %s failed", ciphers);
    CHECK(default_version && !strcmp(tls_version(p.client), default_version),
          "%s: negotiated %s instead of %s", ciphers, tls_version(p.client), default_version);
    pair_free(&p);
}

static void test_ciphers(void)
{
    struct pair p;

    pair_init(&p);
    CHECK(ssl_set_ciphers(p.cctx, "NO-SUCH-CIPHER") != 0, "invalid list accepted");
    pair_free(&p);

#if defined(HAVE_MBEDTLS)
    check_ciphers("TLS1-3-AES-128-GCM-SHA256:" TLS12_CIPHERS);
#endif

    /* With TLS 1.2 names only, TLS 1.3 keeps its ciphersuites */
    check_ciphers(TLS12_CIPHERS);
}

static const struct {
    const char *name;
    void (*run)(void);
} tests[] = {
    { "handshake", test_handshake },
    { "data", test_data },
    { "big write", test_big_write },
    { "verification", test_verification },
    { "no validation", test_no_validation },
    { "validation toggle", test_validation_toggle },
    { "error string", test_error_string },
    { "ciphers", test_ciphers },
};

int main(void)
{
    size_t i;

    setvbuf(stdout, NULL, _IONBF, 0);

    for (i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        int before = failures;

        printf("%s\n", tests[i].name);
        tests[i].run();
        printf("  %s\n", failures == before ? "ok" : "FAILED");
    }

    free((void *)default_version);

    printf("%d failure(s)\n", failures);

    return failures ? 1 : 0;
}

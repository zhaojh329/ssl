/* SPDX-License-Identifier: MIT */
/*
 * Author: Jianhui Zhao <zhaojh329@gmail.com>
 *
 * openssl: gcc example-client.c openssl.c -lssl -lcrypto -o client
 * wolfssl: gcc example-client.c openssl.c -lwolfssl -DHAVE_WOLFSSL -o client
 * mbedtls: gcc example-client.c mbedtls.c -lmbedtls -lmbedcrypto -lmbedx509 -o client
 */

#include <sys/select.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <stdbool.h>
#include <unistd.h>
#include <stdlib.h>
#include <signal.h>
#include <string.h>
#include <netdb.h>
#include <stdio.h>
#include <errno.h>

#include "example.h"

/* Frees the session and closes the socket when the chat ends */
static void chat(struct ssl *ssl, int sock)
{
    bool stdin_open = true;
    char buf[4096];
    fd_set rfds;
    int ret;

    while (true) {
        FD_ZERO(&rfds);
        if (stdin_open)
            FD_SET(STDIN_FILENO, &rfds);
        FD_SET(sock, &rfds);

        ret = select(sock + 1, &rfds, NULL, NULL, NULL);
        if (ret < 0) {
            perror("select");
            break;
        }

        if (FD_ISSET(STDIN_FILENO, &rfds)) {
            int n = read(STDIN_FILENO, buf, sizeof(buf));

            if (n < 0) {
                perror("read");
                break;
            }

            /* At the end of the input, keep receiving until the peer closes */
            if (n == 0) {
                stdin_open = false;
                continue;
            }

            ret = ssl_write_nonblock(ssl, sock, buf, n);
            if (ret < 0)
                break;
            printf("Send: %.*s\n", ret, buf);

        } else if (FD_ISSET(sock, &rfds)) {
            bool closed;
            ret = ssl_read_nonblock(ssl, sock, buf, sizeof(buf), &closed);
            if (ret < 0)
                break;

            if (closed) {
                fprintf(stderr, "Connection closed by peer\n");
                break;
            }

            if (ret > 0)
                printf("Recv: %.*s\n", ret, buf);
        }
    }

    ssl_session_free(ssl);
    close(sock);
}

static struct ssl *connect_ssl(struct ssl_context *ctx, int sock, const char *host)
{
    char err_buf[128];
    struct ssl *ssl;
    int ret;

    printf("Starting SSL negotiation\n");

    ssl = ssl_session_new(ctx, sock);
    if (!ssl) {
        fprintf(stderr, "ssl_session_new fail\n");
        return NULL;
    }

    ssl_set_server_name(ssl, host);

    while (true) {
        ret = ssl_connect(ssl, on_verify_error, NULL);
        if (ret == SSL_OK)
            break;

        if (ret == SSL_ERROR) {
            fprintf(stderr, "ssl_connect: %s\n", ssl_last_error_string(ssl, err_buf, sizeof(err_buf)));
            ssl_session_free(ssl);
            return NULL;
        }

        if (ssl_select(sock, ret)) {
            ssl_session_free(ssl);
            return NULL;
        }
    }

    printf("SSL negotiation OK\n");

    return ssl;
}

static bool wait_connect(int sock)
{
    struct timeval tv = {
        .tv_sec = 5
    };
    fd_set wfds = {};
    int ret, err;
    socklen_t len = sizeof(err);

    FD_SET(sock, &wfds);

    ret = select(sock + 1, NULL, &wfds, NULL, &tv);
    if (ret < 0) {
        perror("select");
        return false;
    }

    if (!FD_ISSET(sock, &wfds))
        return false;

    ret = getsockopt(sock, SOL_SOCKET, SO_ERROR, &err, &len);
    if (ret < 0) {
        perror("getsockopt");
        return false;
    }

    if (err) {
        fprintf(stderr, "connect: %s\n", strerror(err));
        return false;
    }

    return true;
}

int main(int argc, char **argv)
{
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
    };
    struct ssl_context *ctx;
    struct ssl *ssl;
    int sock;

    if (argc < 3) {
        fprintf(stderr, "Usage: %s host port\n", argv[0]);
        return -1;
    }

    if (!inet_aton(argv[1], &addr.sin_addr)) {
        fprintf(stderr, "invalid addr: %s\n", argv[1]);
        return -1;
    }

    addr.sin_port = htons(atoi(argv[2]));

    signal(SIGPIPE, SIG_IGN);

    sock = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (sock < 0) {
        perror("socket");
        return -1;
    }

    if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        if (errno != EINPROGRESS) {
            perror("connect");
            return -1;
        }

        if (!wait_connect(sock))
            return -1;
    }

    printf("Connection established\n");

    ctx = ssl_context_new(false);
    if (!ctx) {
        fprintf(stderr, "ssl_context_new fail\n");
        close(sock);
        return -1;
    }

    ssl = connect_ssl(ctx, sock, argv[1]);
    if (!ssl) {
        ssl_context_free(ctx);
        close(sock);
        return -1;
    }

    chat(ssl, sock);
    ssl_context_free(ctx);

    return 0;
}

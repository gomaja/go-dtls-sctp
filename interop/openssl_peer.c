// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include <arpa/inet.h>
#include <netinet/sctp.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef OPENSSL_NO_SCTP
#error "Build OpenSSL 3.5.10 with enable-sctp"
#endif

static void fail(const char *op) {
    fprintf(stderr, "%s failed\n", op);
    ERR_print_errors_fp(stderr);
    exit(EXIT_FAILURE);
}
static void check(int rc, const char *op) {
    if (rc < 0) {
        perror(op);
        exit(EXIT_FAILURE);
    }
}

static int association(int server, const char *host, unsigned port) {
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(port)};
    if (inet_pton(AF_INET, host, &addr.sin_addr) != 1)
        fail("IPv4 address");
    int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_SCTP);
    check(fd, "socket");
    int size = 256 * 1024;
    check(setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size)), "SO_RCVBUF");
    check(setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)), "SO_SNDBUF");

    // RFC 6458 §8.1.17, RFC 4895 §3.2. Prefer SHA-256, retain SHA-1.
    const struct {
        uint32_t count;
        uint16_t ids[2];
    } hmac = {2, {SCTP_AUTH_HMAC_ID_SHA256, SCTP_AUTH_HMAC_ID_SHA1}};
    check(setsockopt(fd, IPPROTO_SCTP, SCTP_HMAC_IDENT, &hmac, sizeof(hmac)),
          "SCTP_HMAC_IDENT");

    // RFC 6083 §4.5. Both chunk requirements must be present in INIT.
    const unsigned char types[] = {0, 0xc0};
    for (size_t i = 0; i < sizeof(types); i++) {
        struct sctp_authchunk chunk = {.sauth_chunk = types[i]};
        check(setsockopt(fd, IPPROTO_SCTP, SCTP_AUTH_CHUNK, &chunk, sizeof(chunk)),
              "SCTP_AUTH_CHUNK (check net.sctp.auth_enable)");
    }
    if (!server) {
        check(connect(fd, (struct sockaddr *)&addr, sizeof(addr)), "connect");
        return fd;
    }
    check(bind(fd, (struct sockaddr *)&addr, sizeof(addr)), "bind");
    check(listen(fd, 1), "listen");
    puts("listening");
    fflush(stdout);
    int peer = accept(fd, NULL, NULL);
    check(peer, "accept");
    close(fd);
    return peer;
}

// The SCTP BIO can ask for a retry while it waits for sender-dry.
// alarm() also bounds waits inside blocking kernel calls.
static int retry(SSL *ssl, int rc) {
    int err = SSL_get_error(ssl, rc);
    if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE)
        return 0;
    usleep(1000);
    return 1;
}

static void send_message(SSL *ssl, const unsigned char *p, size_t n, unsigned stream) {
    struct bio_dgram_sctp_sndinfo snd = {
        .snd_sid = stream, .snd_ppid = htonl(47),
        .snd_flags = stream == 2 ? SCTP_UNORDERED : 0
    };
    if (BIO_ctrl(SSL_get_wbio(ssl), BIO_CTRL_DGRAM_SCTP_SET_SNDINFO,
                 sizeof(snd), &snd) <= 0)
        fail("SET_SNDINFO");
    size_t written;
    int rc;
    do {
        ERR_clear_error();
        rc = SSL_write_ex(ssl, p, n, &written);
    } while (rc != 1 && retry(ssl, rc));
    if (rc != 1 || written != n)
        fail("SSL_write_ex");
}
static void messages(SSL *ssl, int server) {
    // SSL_write_ex with num=0 sends no application data. The kernel
    // Go-to-Go test covers an authenticated empty application record.
    const size_t sizes[] = {1, 257, 16384};
    unsigned char want[16384], got[16384];
    for (unsigned i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        size_t n = sizes[i], count;
        memset(want, 'A' + i, n);
        if (!server)
            send_message(ssl, want, n, i + 1);
        int rc;
        do {
            ERR_clear_error();
            rc = SSL_read_ex(ssl, got, sizeof(got), &count);
        } while (rc != 1 && retry(ssl, rc));
        if (rc != 1)
            fail("SSL_read_ex");
        struct bio_dgram_sctp_rcvinfo rcv = {0};
        if (BIO_ctrl(SSL_get_rbio(ssl), BIO_CTRL_DGRAM_SCTP_GET_RCVINFO,
                     sizeof(rcv), &rcv) != (long)sizeof(rcv))
            fail("GET_RCVINFO");
        if (count != n || memcmp(got, want, n) || rcv.rcv_sid != i + 1 ||
            ntohl(rcv.rcv_ppid) != 47 || !!(rcv.rcv_flags & SCTP_UNORDERED) != (i == 1))
            fail("payload or SCTP metadata");
        if (server)
            send_message(ssl, got, count, i + 1);
        printf("stream=%u ppid=47 unordered=%d bytes=%zu\n", i + 1, i == 1, n);
    }
}

int main(int argc, char **argv) {
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR)
        fail("signal");
    const char *suite = "ECDHE-ECDSA-AES128-GCM-SHA256";
    const char *role = "", *host = "127.0.0.1", *name = "localhost";
    const char *cert = "cert.pem", *key = "key.pem", *ca = "ca.pem";
    unsigned port = 4444;
    if (argc % 2 == 0)
        fail("missing argument");
    for (int i = 1; i < argc; i += 2) {
        const char *v = argv[i+1];
        if (!strcmp(argv[i], "--role")) role = v;
        else if (!strcmp(argv[i], "--suite")) suite = v;
        else if (!strcmp(argv[i], "--host")) host = v;
        else if (!strcmp(argv[i], "--name")) name = v;
        else if (!strcmp(argv[i], "--ca")) ca = v;
        else if (!strcmp(argv[i], "--key")) key = v;
        else if (!strcmp(argv[i], "--cert")) cert = v;
        else if (!strcmp(argv[i], "--port")) {
            char *end;
            unsigned long value = strtoul(v, &end, 10);
            if (*end || value == 0 || value > 65535) fail("port");
            port = (unsigned)value;
        } else fail("unknown option");
    }
    int server = !strcmp(role, "server");
    if (!server && strcmp(role, "client"))
        fail("--role client or server");
    alarm(45);
    SSL_CTX *ctx = SSL_CTX_new(DTLS_method());
    if (!ctx || !SSL_CTX_set_min_proto_version(ctx, DTLS1_2_VERSION) ||
        !SSL_CTX_set_max_proto_version(ctx, DTLS1_2_VERSION) ||
        !SSL_CTX_set_cipher_list(ctx, suite) ||
        !SSL_CTX_set1_groups_list(ctx, "X25519:P-256:P-384") ||
        !SSL_CTX_load_verify_locations(ctx, ca, NULL) ||
        !SSL_CTX_use_certificate_chain_file(ctx, cert) ||
        !SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) ||
        !SSL_CTX_check_private_key(ctx))
        fail("SSL_CTX setup");
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET | SSL_OP_NO_RENEGOTIATION);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    int fd = association(server, host, port);
    int enabled = 1;
    check(setsockopt(fd, IPPROTO_SCTP, SCTP_RECVRCVINFO, &enabled, sizeof(enabled)),
          "SCTP_RECVRCVINFO");
    SSL *ssl = SSL_new(ctx);
    BIO *bio = BIO_new_dgram_sctp(fd, BIO_CLOSE);
    if (!ssl || !bio)
        fail("BIO_new_dgram_sctp");
    SSL_set_bio(ssl, bio, bio);
    if (!server) {
        struct in_addr ip;
        if (inet_pton(AF_INET, name, &ip) == 1) {
            if (!X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), name))
                fail("IP verification");
        } else if (!SSL_set1_host(ssl, name) || !SSL_set_tlsext_host_name(ssl, name))
            fail("server name");
    }
    int rc;
    do {
        ERR_clear_error();
        rc = server ? SSL_accept(ssl) : SSL_connect(ssl);
    } while (rc != 1 && retry(ssl, rc));
    if (rc != 1 ||
        SSL_get_verify_result(ssl) != X509_V_OK || !SSL_get0_peer_certificate(ssl) ||
        SSL_get_extms_support(ssl) != 1)
        fail("mutual DTLS handshake");
    if (strcmp(SSL_get_cipher_name(ssl), suite))
        fail("negotiated cipher suite");
    if (strstr(suite, "-RSA-")) {
        int type;
        if (!SSL_get_peer_signature_type_nid(ssl, &type) || type != EVP_PKEY_RSA_PSS)
            fail("peer RSA-PSS signature");
    }
    messages(ssl, server);
    do {
        ERR_clear_error();
        rc = SSL_shutdown(ssl);
    } while (rc == 0 || (rc < 0 && retry(ssl, rc)));
    if (rc != 1) fail("SSL_shutdown");
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return 0;
}

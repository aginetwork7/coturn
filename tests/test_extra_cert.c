/*
 * Unit tests for extra_cert.c (--extra-cert / --extra-pkey / --extra-cert-alpn).
 *
 * Keys and certificates are generated in-process and written to a temporary
 * directory. What a context serves, and with which signature algorithms, is
 * checked by in-memory handshakes.
 */

#include "extra_cert.h"

#include <unity.h>

#if OPENSSL_VERSION_NUMBER >= 0x30000000L

#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* The server's fixed list has no SHA-224, OpenSSL's default list does (TLS 1.2, security level 0). */
#define DROPPED_SIGALG "RSA+SHA224"
#define CLASSICAL_SIGALGS "rsa_pss_rsae_sha256:rsa_pkcs1_sha256"
#define ML_DSA_SIGALGS "mldsa87:mldsa65:mldsa44"

#define PASSWORD "correct horse"

typedef struct {
  EVP_PKEY *key;
  X509 *cert;
} identity;

typedef enum { SERVED_NONE, SERVED_PRIMARY, SERVED_EXTRA, SERVED_OTHER } served;

static bool have_ml_dsa = false;
static char dir[] = "/tmp/test_extra_cert.XXXXXX";

static identity primary;   /* RSA */
static identity other_rsa; /* RSA, for an --extra-cert file of the primary's type */
static identity ca;        /* ML-DSA-65 */
static identity extra;     /* ML-DSA-65, issued by ca */
static identity extra2;    /* ML-DSA-65, not related to extra */
static identity extra44;   /* ML-DSA-44 */

static char path_extra_chain[128];
static char path_extra_key[128];
static char path_extra_key_encrypted[128];
static char path_extra2_key[128];
static char path_extra44_cert[128];
static char path_extra44_key[128];
static char path_rsa_chain[128];
static char path_rsa_key[128];
static char path_broken_chain[128];
static char path_garbage[128];
static char path_missing[128];

static SSL_CTX *ctx;

/////////////// fixtures ///////////////

static X509 *make_cert(EVP_PKEY *key, const char *cn, const identity *issuer) {
  X509 *x = X509_new();
  TEST_ASSERT_NOT_NULL(x);
  X509_set_version(x, X509_VERSION_3);
  ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
  X509_gmtime_adj(X509_getm_notBefore(x), -3600);
  X509_gmtime_adj(X509_getm_notAfter(x), 3600);
  X509_set_pubkey(x, key);
  X509_NAME *name = X509_NAME_new();
  X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0);
  X509_set_subject_name(x, name);
  X509_set_issuer_name(x, issuer ? X509_get_subject_name(issuer->cert) : name);
  X509_NAME_free(name);
  EVP_PKEY *signer = issuer ? issuer->key : key;
  TEST_ASSERT_GREATER_THAN(0, X509_sign(x, signer, EVP_PKEY_is_a(signer, "RSA") ? EVP_sha256() : NULL));
  return x;
}

static identity make_identity(const char *type, const char *cn, const identity *issuer) {
  identity id = {NULL, NULL};
  id.key = strcmp(type, "RSA") == 0 ? EVP_PKEY_Q_keygen(NULL, NULL, type, (size_t)2048)
                                    : EVP_PKEY_Q_keygen(NULL, NULL, type);
  TEST_ASSERT_NOT_NULL(id.key);
  id.cert = make_cert(id.key, cn, issuer);
  return id;
}

static void free_identity(identity *id) {
  X509_free(id->cert);
  EVP_PKEY_free(id->key);
}

static FILE *create_file(char *path, size_t size, const char *name) {
  snprintf(path, size, "%s/%s", dir, name);
  FILE *f = fopen(path, "w");
  TEST_ASSERT_NOT_NULL(f);
  return f;
}

static void write_certs(char *path, size_t size, const char *name, X509 *leaf, X509 *issuer, const char *trailer) {
  FILE *f = create_file(path, size, name);
  TEST_ASSERT_EQUAL_INT(1, PEM_write_X509(f, leaf));
  if (issuer) {
    TEST_ASSERT_EQUAL_INT(1, PEM_write_X509(f, issuer));
  }
  fputs(trailer, f);
  fclose(f);
}

static void write_key(char *path, size_t size, const char *name, EVP_PKEY *key, const char *password) {
  FILE *f = create_file(path, size, name);
  TEST_ASSERT_EQUAL_INT(1, PEM_write_PKCS8PrivateKey(f, key, password ? EVP_aes_256_cbc() : NULL, password,
                                                     password ? (int)strlen(password) : 0, NULL, NULL));
  fclose(f);
}

static void create_fixtures(void) {
  TEST_ASSERT_NOT_NULL(mkdtemp(dir));
  primary = make_identity("RSA", "primary", NULL);
  other_rsa = make_identity("RSA", "other", NULL);

  write_certs(path_rsa_chain, sizeof(path_rsa_chain), "rsa.pem", other_rsa.cert, primary.cert, "");
  write_key(path_rsa_key, sizeof(path_rsa_key), "rsa.key", other_rsa.key, NULL);
  FILE *garbage = create_file(path_garbage, sizeof(path_garbage), "garbage.pem");
  fputs("this is not PEM\n", garbage);
  fclose(garbage);
  snprintf(path_missing, sizeof(path_missing), "%s/missing.pem", dir);

  if (!have_ml_dsa) {
    return;
  }
  ca = make_identity("ML-DSA-65", "extra CA", NULL);
  extra = make_identity("ML-DSA-65", "extra", &ca);
  extra2 = make_identity("ML-DSA-65", "extra2", NULL);
  extra44 = make_identity("ML-DSA-44", "extra44", NULL);
  write_certs(path_extra_chain, sizeof(path_extra_chain), "extra.pem", extra.cert, ca.cert, "");
  write_certs(path_broken_chain, sizeof(path_broken_chain), "broken.pem", extra.cert, NULL,
              "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
  write_certs(path_extra44_cert, sizeof(path_extra44_cert), "extra44.pem", extra44.cert, NULL, "");
  write_key(path_extra_key, sizeof(path_extra_key), "extra.key", extra.key, NULL);
  write_key(path_extra_key_encrypted, sizeof(path_extra_key_encrypted), "extra_enc.key", extra.key, PASSWORD);
  write_key(path_extra2_key, sizeof(path_extra2_key), "extra2.key", extra2.key, NULL);
  write_key(path_extra44_key, sizeof(path_extra44_key), "extra44.key", extra44.key, NULL);
}

static void remove_fixtures(void) {
  const char *const paths[] = {path_extra_chain,  path_extra_key,   path_extra_key_encrypted, path_extra2_key,
                               path_extra44_cert, path_extra44_key, path_rsa_chain,           path_rsa_key,
                               path_broken_chain, path_garbage};
  for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
    if (paths[i][0]) {
      unlink(paths[i]);
    }
  }
  rmdir(dir);
  free_identity(&primary);
  free_identity(&other_rsa);
  free_identity(&ca);
  free_identity(&extra);
  free_identity(&extra2);
  free_identity(&extra44);
}

/* A context set up like set_ctx() does, as far as it matters here. */
static SSL_CTX *make_server_ctx(const SSL_METHOD *method, const identity *id) {
  SSL_CTX *server = SSL_CTX_new(method);
  TEST_ASSERT_NOT_NULL(server);
  SSL_CTX_set_security_level(server, 0);
  SSL_CTX_set_options(server, SSL_OP_CIPHER_SERVER_PREFERENCE);
  TEST_ASSERT_EQUAL_INT(1, SSL_CTX_use_certificate(server, id->cert));
  TEST_ASSERT_EQUAL_INT(1, SSL_CTX_use_PrivateKey(server, id->key));
  return server;
}

void setUp(void) { ctx = make_server_ctx(TLS_server_method(), &primary); }

void tearDown(void) {
  SSL_CTX_free(ctx);
  ctx = NULL;
}

/////////////// probes ///////////////

/* Handshake with a client that offers only sigalgs and, unless alpn is NULL, that ALPN list (wire format).
 * *chain_len gets the number of certificates received. */
static served handshake_alpn(const char *sigalgs, int max_version, const char *alpn, int *chain_len) {
  SSL_CTX *client_ctx = SSL_CTX_new(TLS_client_method());
  TEST_ASSERT_NOT_NULL(client_ctx);
  SSL_CTX_set_security_level(client_ctx, 0);
  SSL_CTX_set_verify(client_ctx, SSL_VERIFY_NONE, NULL);
  SSL_CTX_set_max_proto_version(client_ctx, max_version);
  TEST_ASSERT_EQUAL_INT(1, SSL_CTX_set1_sigalgs_list(client_ctx, sigalgs));
  if (alpn) {
    TEST_ASSERT_EQUAL_INT(0, SSL_CTX_set_alpn_protos(client_ctx, (const unsigned char *)alpn, (unsigned)strlen(alpn)));
  }

  SSL *client = SSL_new(client_ctx);
  SSL *server = SSL_new(ctx);
  BIO *client_bio = NULL;
  BIO *server_bio = NULL;
  TEST_ASSERT_EQUAL_INT(1, BIO_new_bio_pair(&client_bio, 1 << 17, &server_bio, 1 << 17));
  SSL_set_bio(client, client_bio, client_bio);
  SSL_set_bio(server, server_bio, server_bio);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
  for (int i = 0; i < 10 && !(SSL_is_init_finished(client) && SSL_is_init_finished(server)); i++) {
    SSL_do_handshake(client);
    SSL_do_handshake(server);
  }

  served result = SERVED_NONE;
  if (SSL_is_init_finished(client) && SSL_is_init_finished(server)) {
    const X509 *peer = SSL_get0_peer_certificate(client);
    if (X509_cmp(peer, primary.cert) == 0) {
      result = SERVED_PRIMARY;
    } else if (extra.cert && X509_cmp(peer, extra.cert) == 0) {
      result = SERVED_EXTRA;
    } else {
      result = SERVED_OTHER;
    }
    if (chain_len) {
      *chain_len = sk_X509_num(SSL_get_peer_cert_chain(client));
    }
  }
  SSL_free(client);
  SSL_free(server);
  SSL_CTX_free(client_ctx);
  ERR_clear_error();
  return result;
}

static served handshake(const char *sigalgs, int max_version, int *chain_len) {
  return handshake_alpn(sigalgs, max_version, NULL, chain_len);
}

static int count_certs(void) {
  int n = 0;
  for (long op = SSL_CERT_SET_FIRST; SSL_CTX_set_current_cert(ctx, op) == 1; op = SSL_CERT_SET_NEXT) {
    n++;
  }
  return n;
}

/* ctx serves the primary certificate, and only it, with OpenSSL's own signature algorithm list. */
static void assert_ctx_unchanged(void) {
  int chain_len = 0;
  TEST_ASSERT_EQUAL_PTR(primary.cert, SSL_CTX_get0_certificate(ctx));
  TEST_ASSERT_EQUAL_PTR(primary.key, SSL_CTX_get0_privatekey(ctx));
  TEST_ASSERT_EQUAL_INT(1, SSL_CTX_check_private_key(ctx));
  TEST_ASSERT_EQUAL_INT(1, count_certs());
  TEST_ASSERT_EQUAL_INT(SERVED_PRIMARY, handshake(CLASSICAL_SIGALGS, TLS1_3_VERSION, &chain_len));
  TEST_ASSERT_EQUAL_INT(1, chain_len);
  TEST_ASSERT_EQUAL_INT(SERVED_PRIMARY, handshake(DROPPED_SIGALG, TLS1_2_VERSION, NULL));
  if (have_ml_dsa) {
    TEST_ASSERT_EQUAL_INT(SERVED_NONE, handshake(ML_DSA_SIGALGS, TLS1_3_VERSION, NULL));
  }
}

static void assert_rejected(const char *cert_file, const char *key_file, const char *password) {
  ERR_raise(ERR_LIB_USER, ERR_R_INTERNAL_ERROR); /* a stale error must not matter or survive */
  TEST_ASSERT_FALSE(load_extra_certificate(ctx, "TEST", cert_file, key_file, password));
  TEST_ASSERT_EQUAL_UINT(0, ERR_peek_error());
  assert_ctx_unchanged();
}

static void assert_installed(const char *key_file, const char *password) {
  int chain_len = 0;
  TEST_ASSERT_TRUE(load_extra_certificate(ctx, "TEST", path_extra_chain, key_file, password));
  TEST_ASSERT_EQUAL_UINT(0, ERR_peek_error());
  TEST_ASSERT_EQUAL_INT(2, count_certs());
  TEST_ASSERT_EQUAL_INT(SERVED_PRIMARY, handshake(CLASSICAL_SIGALGS, TLS1_3_VERSION, NULL));
  TEST_ASSERT_EQUAL_INT(SERVED_PRIMARY, handshake(CLASSICAL_SIGALGS, TLS1_2_VERSION, NULL));
  TEST_ASSERT_EQUAL_INT(SERVED_PRIMARY, handshake(ML_DSA_SIGALGS ":" CLASSICAL_SIGALGS, TLS1_3_VERSION, NULL));
  TEST_ASSERT_EQUAL_INT(SERVED_EXTRA, handshake(ML_DSA_SIGALGS, TLS1_3_VERSION, &chain_len));
  TEST_ASSERT_EQUAL_INT(2, chain_len);
  /* Shows that assert_ctx_unchanged() would notice the fixed list. */
  TEST_ASSERT_EQUAL_INT(SERVED_NONE, handshake(DROPPED_SIGALG, TLS1_2_VERSION, NULL));
}

#define REQUIRE_ML_DSA()                                                                                               \
  do {                                                                                                                 \
    if (!have_ml_dsa) {                                                                                                \
      TEST_IGNORE_MESSAGE("this OpenSSL has no ML-DSA");                                                               \
    }                                                                                                                  \
  } while (0)

/////////////// tests ///////////////

static void test_not_configured(void) {
  TEST_ASSERT_FALSE(load_extra_certificate(ctx, "TEST", "", "", ""));
  assert_ctx_unchanged();
}

static void test_only_one_option(void) {
  assert_ctx_unchanged(); /* the probes themselves work on a fresh context */
  TEST_ASSERT_FALSE(load_extra_certificate(ctx, "TEST", path_rsa_chain, "", ""));
  assert_ctx_unchanged();
  TEST_ASSERT_FALSE(load_extra_certificate(ctx, "TEST", "", path_rsa_key, ""));
  assert_ctx_unchanged();
}

static void test_classical_key_rejected(void) { assert_rejected(path_rsa_chain, path_rsa_key, ""); }

static void test_unreadable_key(void) {
  assert_rejected(path_rsa_chain, path_missing, "");
  assert_rejected(path_rsa_chain, path_garbage, "");
}

static void test_success(void) {
  REQUIRE_ML_DSA();
  assert_installed(path_extra_key, "");
}

static void test_password(void) {
  REQUIRE_ML_DSA();
  assert_rejected(path_extra_chain, path_extra_key_encrypted, "wrong");
  assert_rejected(path_extra_chain, path_extra_key_encrypted, "");
  assert_rejected(path_extra_chain, path_extra_key_encrypted, NULL);
  assert_installed(path_extra_key_encrypted, PASSWORD);
}

/* The certificate file has the primary's key type: it must not take over the primary's slot. */
static void test_rsa_cert_with_ml_dsa_key(void) {
  REQUIRE_ML_DSA();
  assert_rejected(path_rsa_chain, path_extra_key, "");
}

static void test_mismatched_pair(void) {
  REQUIRE_ML_DSA();
  assert_rejected(path_extra_chain, path_extra2_key, "");
  assert_rejected(path_extra_chain, path_extra44_key, "");
}

static void test_unreadable_cert(void) {
  REQUIRE_ML_DSA();
  assert_rejected(path_missing, path_extra_key, "");
  assert_rejected(path_garbage, path_extra_key, "");
  assert_rejected(path_broken_chain, path_extra_key, "");
}

/* Valid files that OpenSSL refuses to install: only the trial context can tell. */
static void test_refused_by_security_level(void) {
  REQUIRE_ML_DSA();
  SSL_CTX_set_security_level(ctx, 5); /* 256 bits; ML-DSA-44 has 128 */
  TEST_ASSERT_FALSE(load_extra_certificate(ctx, "TEST", path_extra44_cert, path_extra44_key, ""));
  TEST_ASSERT_EQUAL_UINT(0, ERR_peek_error());
  SSL_CTX_set_security_level(ctx, 0);
  assert_ctx_unchanged();
}

static void assert_rejected_next_to(const identity *ml_dsa_primary) {
  SSL_CTX_free(ctx);
  ctx = make_server_ctx(TLS_server_method(), ml_dsa_primary);
  TEST_ASSERT_FALSE(load_extra_certificate(ctx, "TEST", path_extra_chain, path_extra_key, ""));
  TEST_ASSERT_EQUAL_UINT(0, ERR_peek_error());
  TEST_ASSERT_EQUAL_PTR(ml_dsa_primary->cert, SSL_CTX_get0_certificate(ctx));
  TEST_ASSERT_EQUAL_PTR(ml_dsa_primary->key, SSL_CTX_get0_privatekey(ctx));
  TEST_ASSERT_EQUAL_INT(1, count_certs());
  TEST_ASSERT_EQUAL_INT(SERVED_OTHER, handshake(ML_DSA_SIGALGS, TLS1_3_VERSION, NULL));
}

static void test_ml_dsa_primary(void) {
  REQUIRE_ML_DSA();
  assert_rejected_next_to(&extra2);  /* the same parameter set as the extra key */
  assert_rejected_next_to(&extra44); /* another one */
}

static void test_dtls_ctx(void) {
  REQUIRE_ML_DSA();
  SSL_CTX_free(ctx);
  ctx = make_server_ctx(DTLS_server_method(), &primary);
  TEST_ASSERT_FALSE(load_extra_certificate(ctx, "TEST", path_rsa_chain, path_extra_key, ""));
  TEST_ASSERT_EQUAL_PTR(primary.cert, SSL_CTX_get0_certificate(ctx));
  TEST_ASSERT_EQUAL_PTR(primary.key, SSL_CTX_get0_privatekey(ctx));
  TEST_ASSERT_TRUE(load_extra_certificate(ctx, "TEST", path_extra_chain, path_extra_key, ""));
  TEST_ASSERT_EQUAL_INT(2, count_certs());
}

#define ALL_SIGALGS ML_DSA_SIGALGS ":" CLASSICAL_SIGALGS

static void test_alpn_marker(void) {
  REQUIRE_ML_DSA();
  assert_installed(path_extra_key, "");
  TEST_ASSERT_TRUE(serve_extra_certificate_by_alpn(ctx, "TEST", "test-pq"));

  /* marked: the extra certificate wherever the marker is in the list, and never the primary one */
  TEST_ASSERT_EQUAL_INT(SERVED_EXTRA, handshake_alpn(ALL_SIGALGS, TLS1_3_VERSION, "\x07test-pq\x09stun.turn", NULL));
  TEST_ASSERT_EQUAL_INT(SERVED_EXTRA, handshake_alpn(ALL_SIGALGS, TLS1_3_VERSION, "\x09stun.turn\x07test-pq", NULL));
  TEST_ASSERT_EQUAL_INT(SERVED_EXTRA, handshake_alpn(ALL_SIGALGS, TLS1_3_VERSION, "\x07test-pq", NULL));
  TEST_ASSERT_EQUAL_INT(SERVED_NONE, handshake_alpn(CLASSICAL_SIGALGS, TLS1_3_VERSION, "\x07test-pq", NULL));
  TEST_ASSERT_EQUAL_INT(SERVED_NONE, handshake_alpn(ALL_SIGALGS, TLS1_2_VERSION, "\x07test-pq", NULL));

  /* not marked: as without the option, also after marked connections */
  TEST_ASSERT_EQUAL_INT(SERVED_PRIMARY, handshake(ALL_SIGALGS, TLS1_3_VERSION, NULL));
  TEST_ASSERT_EQUAL_INT(SERVED_PRIMARY, handshake(CLASSICAL_SIGALGS, TLS1_2_VERSION, NULL));
  TEST_ASSERT_EQUAL_INT(SERVED_EXTRA, handshake(ML_DSA_SIGALGS, TLS1_3_VERSION, NULL));
  const char *const others[] = {"\x09stun.turn", "\x06test-p", "\x08test-pq2", "\x07TEST-PQ", "\x08xtest-pq"};
  for (size_t i = 0; i < sizeof(others) / sizeof(others[0]); i++) {
    TEST_ASSERT_EQUAL_INT_MESSAGE(SERVED_PRIMARY, handshake_alpn(ALL_SIGALGS, TLS1_3_VERSION, others[i], NULL),
                                  others[i]);
  }
}

static void test_alpn_name_length(void) {
  REQUIRE_ML_DSA();
  char name[257];
  char wire[257];
  memset(name, 'a', 256);
  name[256] = 0;
  assert_installed(path_extra_key, "");
  TEST_ASSERT_FALSE(serve_extra_certificate_by_alpn(ctx, "TEST", ""));
  TEST_ASSERT_FALSE(serve_extra_certificate_by_alpn(ctx, "TEST", name));

  name[255] = 0;
  snprintf(wire, sizeof(wire), "\xff%s", name);
  TEST_ASSERT_EQUAL_INT(SERVED_PRIMARY, handshake_alpn(ALL_SIGALGS, TLS1_3_VERSION, wire, NULL));
  TEST_ASSERT_TRUE(serve_extra_certificate_by_alpn(ctx, "TEST", name));
  TEST_ASSERT_EQUAL_INT(SERVED_EXTRA, handshake_alpn(ALL_SIGALGS, TLS1_3_VERSION, wire, NULL));
}

int main(void) {
  EVP_PKEY_CTX *probe = EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-65", NULL);
  have_ml_dsa = probe != NULL;
  EVP_PKEY_CTX_free(probe);
  ERR_clear_error();

  create_fixtures();
  UNITY_BEGIN();
  RUN_TEST(test_not_configured);
  RUN_TEST(test_only_one_option);
  RUN_TEST(test_classical_key_rejected);
  RUN_TEST(test_unreadable_key);
  RUN_TEST(test_success);
  RUN_TEST(test_password);
  RUN_TEST(test_rsa_cert_with_ml_dsa_key);
  RUN_TEST(test_mismatched_pair);
  RUN_TEST(test_unreadable_cert);
  RUN_TEST(test_refused_by_security_level);
  RUN_TEST(test_ml_dsa_primary);
  RUN_TEST(test_dtls_ctx);
  RUN_TEST(test_alpn_marker);
  RUN_TEST(test_alpn_name_length);
  remove_fixtures();
  return UNITY_END();
}

#else /* OPENSSL_VERSION_NUMBER < 0x30000000L: the option is compiled out */

void setUp(void) {}
void tearDown(void) {}

static void test_unsupported(void) {
  TEST_ASSERT_FALSE(load_extra_certificate(NULL, "TEST", "", "", ""));
  TEST_ASSERT_FALSE(load_extra_certificate(NULL, "TEST", "cert.pem", "key.pem", ""));
  TEST_ASSERT_FALSE(serve_extra_certificate_by_alpn(NULL, "TEST", "test-pq"));
}

int main(void) {
  UNITY_BEGIN();
  RUN_TEST(test_unsupported);
  return UNITY_END();
}

#endif /* OPENSSL_VERSION_NUMBER >= 0x30000000L */

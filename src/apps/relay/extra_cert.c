/*
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * https://opensource.org/license/bsd-3-clause
 *
 * Optional second (ML-DSA) certificate served next to the primary one.
 */

#include "extra_cert.h"

#include "ns_turn_utils.h"

#include <openssl/pem.h>
#include <openssl/x509.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* patches/openssl-1.1.1 still allows building against OpenSSL 1.1.1, which lacks the functions used here. */
#if OPENSSL_VERSION_NUMBER >= 0x30000000L

/*
 * OpenSSL keeps one certificate per key type in an SSL_CTX and picks one per
 * handshake from the shared signature algorithms. coturn sets
 * SSL_OP_CIPHER_SERVER_PREFERENCE, so the server's order decides. Browsers and
 * mobile WebRTC stacks (BoringSSL) may offer ML-DSA first without trusting a
 * private CA, so classical algorithms come first here: only clients that cannot
 * use the primary certificate and offer ML-DSA get the extra one.
 */
#define EXTRA_CERT_SERVER_SIGALGS                                                                                      \
  "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:ed25519:ed448:"                                \
  "rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:rsa_pss_pss_sha256:rsa_pss_pss_sha384:"                 \
  "rsa_pss_pss_sha512:rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512:mldsa87:mldsa65:mldsa44"

#define EXTRA_CERT_ONLY_SIGALGS "mldsa87:mldsa65:mldsa44"

/* Longest ALPN protocol name (RFC 7301: the length is one byte). */
#define MAX_ALPN_NAME_LENGTH 255

/* Log why the extra certificate is not used, with OpenSSL's reason, and leave the error queue empty. */
static void log_ignored(const char *protocol, const char *problem, const char *file) {
  char reason[256] = "no OpenSSL error reported";
  /* The oldest entry is the root cause; later ones are added by the callers of the function that failed. */
  const unsigned long err = ERR_get_error();
  if (err) {
    ERR_error_string_n(err, reason, sizeof(reason));
  }
  ERR_clear_error();
  TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: %s: %s (%s); extra certificate ignored\n", protocol, problem, file, reason);
}

/* The ML-DSA parameter set of pkey, or NULL if it is any other kind of key or no key. */
static const char *ml_dsa_type(const EVP_PKEY *pkey) {
  if (!pkey) {
    return NULL;
  }
  static const char *const types[] = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"};
  for (size_t i = 0; i < sizeof(types) / sizeof(types[0]); i++) {
    if (EVP_PKEY_is_a(pkey, types[i])) {
      return types[i];
    }
  }
  return NULL;
}

/* Read the certificates that follow the leaf. *chain stays NULL if there are none. */
static bool read_chain(BIO *bio, char *password, STACK_OF(X509) * *chain) {
  X509 *ca = NULL;
  while ((ca = PEM_read_bio_X509(bio, NULL, NULL, password)) != NULL) {
    if (!*chain) {
      *chain = sk_X509_new_null();
    }
    if (!*chain || !sk_X509_push(*chain, ca)) {
      X509_free(ca);
      return false;
    }
  }
  const unsigned long err = ERR_peek_last_error();
  if (ERR_GET_LIB(err) != ERR_LIB_PEM || ERR_GET_REASON(err) != PEM_R_NO_START_LINE) {
    return false;
  }
  ERR_clear_error(); /* just the end of the file */
  return true;
}

/* The signature algorithms go first: with OpenSSL's default order ML-DSA would win for clients that offer both. */
static bool install(SSL_CTX *ctx, X509 *leaf, EVP_PKEY *pkey, STACK_OF(X509) * chain) {
  return SSL_CTX_set1_sigalgs_list(ctx, EXTRA_CERT_SERVER_SIGALGS) == 1 &&
         SSL_CTX_use_cert_and_key(ctx, leaf, pkey, chain, 0 /* never replace an installed certificate */) == 1;
}

bool load_extra_certificate(SSL_CTX *ctx, const char *protocol, const char *cert_file, const char *pkey_file,
                            const char *password) {
  if (!cert_file[0] && !pkey_file[0]) {
    return false;
  }
  if (!cert_file[0] || !pkey_file[0]) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR,
                  "%s: extra-cert and extra-pkey must be set together; extra certificate ignored\n", protocol);
    return false;
  }

  /* Without a callback the PEM functions use this argument as the password. It must not be NULL, or they would prompt
   * for one on the terminal. */
  char *pem_password = (char *)(uintptr_t)(password ? password : "");
  bool installed = false;
  BIO *bio = NULL;
  EVP_PKEY *pkey = NULL;
  X509 *leaf = NULL;
  STACK_OF(X509) *chain = NULL;
  SSL_CTX *trial = NULL;
  const char *type = NULL;
  const X509 *primary = NULL;
  char subject[256] = "";

  ERR_clear_error(); /* so that the logged reasons are our own */

  bio = BIO_new_file(pkey_file, "r");
  if (!bio) {
    log_ignored(protocol, "cannot open extra private key file", pkey_file);
    goto cleanup;
  }
  pkey = PEM_read_bio_PrivateKey(bio, NULL, NULL, pem_password);
  if (!pkey) {
    log_ignored(protocol, "cannot read extra private key (if it is encrypted, pkey-pwd must be its password)",
                pkey_file);
    goto cleanup;
  }
  type = ml_dsa_type(pkey);
  if (!type) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR,
                  "%s: extra private key is not an ML-DSA-44, ML-DSA-65 or ML-DSA-87 key: %s; "
                  "extra certificate ignored\n",
                  protocol, pkey_file);
    goto cleanup;
  }

  BIO_free(bio);
  bio = BIO_new_file(cert_file, "r");
  if (!bio) {
    log_ignored(protocol, "cannot open extra certificate file", cert_file);
    goto cleanup;
  }
  leaf = PEM_read_bio_X509_AUX(bio, NULL, NULL, pem_password);
  if (!leaf) {
    log_ignored(protocol, "cannot read extra certificate", cert_file);
    goto cleanup;
  }
  if (!read_chain(bio, pem_password, &chain)) {
    log_ignored(protocol, "cannot read the chain of the extra certificate", cert_file);
    goto cleanup;
  }
  if (X509_check_private_key(leaf, pkey) != 1) {
    log_ignored(protocol, "extra certificate does not match the extra private key", cert_file);
    goto cleanup;
  }

  /* Next to an ML-DSA primary certificate, the signature algorithm list could not keep the primary one preferred. */
  primary = SSL_CTX_get0_certificate(ctx);
  if (ml_dsa_type(primary ? X509_get0_pubkey(primary) : NULL) || ml_dsa_type(SSL_CTX_get0_privatekey(ctx))) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR,
                  "%s: the primary certificate already has an ML-DSA key, it must be a classical one: %s; "
                  "extra certificate ignored\n",
                  protocol, cert_file);
    goto cleanup;
  }

  /* SSL_CTX changes cannot be undone, so prove on a throwaway context that all of them succeed. The security level
   * matters because it can reject keys and signatures, and the cipher list may have changed it. */
  trial = SSL_CTX_new(SSL_CTX_get_ssl_method(ctx));
  if (!trial) {
    log_ignored(protocol, "cannot create a context to check the extra certificate", cert_file);
    goto cleanup;
  }
  SSL_CTX_set_security_level(trial, SSL_CTX_get_security_level(ctx));
  if (!install(trial, leaf, pkey, chain)) {
    log_ignored(protocol, "cannot install extra certificate", cert_file);
    goto cleanup;
  }
  if (!install(ctx, leaf, pkey, chain)) {
    /* The same calls just succeeded on the trial context, so this takes something like an allocation failure. */
    log_ignored(protocol, "cannot install extra certificate, signature algorithms may be restricted", cert_file);
    goto cleanup;
  }
  installed = true;

  X509_NAME_oneline(X509_get_subject_name(leaf), subject, sizeof(subject));
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "%s: extra certificate loaded: %s, key type %s, file %s\n", protocol, subject,
                type, cert_file);
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO,
                "%s: classical-first signature algorithm list in effect for all certificates: %s\n", protocol,
                EXTRA_CERT_SERVER_SIGALGS);

cleanup:
  SSL_CTX_free(trial);
  sk_X509_pop_free(chain, X509_free);
  X509_free(leaf);
  EVP_PKEY_free(pkey);
  BIO_free(bio);
  ERR_clear_error();
  return installed;
}

/* Whether the body of a ClientHello ALPN extension lists name. OpenSSL has not validated the extension yet. */
static bool alpn_offered(const unsigned char *ext, size_t ext_len, const char *name) {
  const size_t name_len = strlen(name);
  size_t pos = 2; /* skip the length of the list */
  while (pos < ext_len) {
    const size_t len = ext[pos++];
    if (len > ext_len - pos) {
      return false;
    }
    if (len == name_len && memcmp(ext + pos, name, len) == 0) {
      return true;
    }
    pos += len;
  }
  return false;
}

/* Runs before the certificate is chosen, which the ALPN selection callback does not guarantee. */
static int client_hello_cb(SSL *ssl, int *alert, void *arg) {
  const unsigned char *ext = NULL;
  size_t ext_len = 0;
  if (SSL_client_hello_get0_ext(ssl, TLSEXT_TYPE_application_layer_protocol_negotiation, &ext, &ext_len) == 1 &&
      alpn_offered(ext, ext_len, (const char *)arg) && SSL_set1_sigalgs_list(ssl, EXTRA_CERT_ONLY_SIGALGS) != 1) {
    *alert = SSL_AD_INTERNAL_ERROR;
    return SSL_CLIENT_HELLO_ERROR;
  }
  return SSL_CLIENT_HELLO_SUCCESS;
}

bool serve_extra_certificate_by_alpn(SSL_CTX *ctx, const char *protocol, const char *alpn) {
  const size_t len = strlen(alpn);
  if (len == 0 || len > MAX_ALPN_NAME_LENGTH) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "%s: extra-cert-alpn must have 1 to %d characters; option ignored\n", protocol,
                  MAX_ALPN_NAME_LENGTH);
    return false;
  }
  SSL_CTX_set_client_hello_cb(ctx, client_hello_cb, (void *)(uintptr_t)alpn);
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "%s: clients that offer ALPN protocol \"%s\" get only the extra certificate\n",
                protocol, alpn);
  return true;
}

#else /* OPENSSL_VERSION_NUMBER < 0x30000000L */

bool load_extra_certificate(SSL_CTX *ctx, const char *protocol, const char *cert_file, const char *pkey_file,
                            const char *password) {
  (void)ctx;
  (void)password;
  if (cert_file[0] || pkey_file[0]) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR,
                  "%s: extra-cert and extra-pkey need OpenSSL 3.5 or newer; extra certificate ignored\n", protocol);
  }
  return false;
}

bool serve_extra_certificate_by_alpn(SSL_CTX *ctx, const char *protocol, const char *alpn) {
  (void)ctx;
  (void)protocol;
  (void)alpn;
  return false;
}

#endif /* OPENSSL_VERSION_NUMBER >= 0x30000000L */

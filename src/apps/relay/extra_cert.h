/*
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * https://opensource.org/license/bsd-3-clause
 *
 * Optional second (ML-DSA) certificate served next to the primary one.
 */

#ifndef TURN_EXTRA_CERT_H_
#define TURN_EXTRA_CERT_H_

#include "ns_turn_openssl.h"

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Add the ML-DSA certificate chain in cert_file and its private key in pkey_file
 * (both PEM) to ctx, which must already hold the primary certificate (with a classical
 * key; an ML-DSA one is refused) and have its security level set. password decrypts an encrypted key and may be NULL.
 *
 * On success the signature algorithm list of ctx is replaced by a fixed one that
 * prefers classical algorithms. With SSL_OP_CIPHER_SERVER_PREFERENCE set on ctx,
 * every client that offers a classical algorithm the primary certificate can use
 * gets the primary certificate, and only the others get the extra one.
 *
 * Everything is validated before ctx is touched: if the files are unusable, the
 * reason is logged and ctx keeps its certificates and its signature algorithms.
 *
 * With both file names empty nothing is done; setting only one is an error.
 * protocol is a log prefix. Returns true if the extra certificate was installed.
 */
bool load_extra_certificate(SSL_CTX *ctx, const char *protocol, const char *cert_file, const char *pkey_file,
                            const char *password);

/*
 * Serve only the extra certificate to clients whose ALPN list contains the protocol name alpn. ctx must hold an extra
 * certificate, and alpn must stay valid and unchanged as long as ctx is in use.
 *
 * Such a client gets no fallback: without ML-DSA or TLS 1.3 its handshake fails. The name is only a marker, it is not
 * negotiated here. Other clients are not affected.
 *
 * Returns false, after logging the reason, if alpn is not a valid protocol name (1 to 255 bytes).
 */
bool serve_extra_certificate_by_alpn(SSL_CTX *ctx, const char *protocol, const char *alpn);

#ifdef __cplusplus
}
#endif

#endif /* TURN_EXTRA_CERT_H_ */

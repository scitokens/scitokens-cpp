/**
 * Internal support for ML-DSA (FIPS 204) JWS signatures as defined in
 * RFC 9964 ("ML-DSA for JOSE and COSE").
 *
 * ML-DSA requires OpenSSL 3.5 or later.  Support is detected both at compile
 * time (SCITOKENS_HAVE_MLDSA) and at run time (mldsa_supported()), since a
 * binary built against OpenSSL 3.5 headers may be run against an older 3.x
 * libcrypto that shares the same soname.
 *
 * This header is internal to the library; none of these symbols are exported.
 */

#pragma once

#include <openssl/opensslv.h>

#include <cstddef>
#include <memory>
#include <string>
#include <system_error>

#if !defined(LIBRESSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER >= 0x30500000L
#define SCITOKENS_HAVE_MLDSA 1
#endif

#ifdef SCITOKENS_HAVE_MLDSA
#include <openssl/evp.h>
#endif

namespace scitokens {
namespace mldsa {

/**
 * Parameters of one ML-DSA parameter set.  The name is used both as the JWS
 * "alg" value (RFC 9964) and as the OpenSSL key type / signature name.
 */
struct ParamSet {
    const char *name;
    size_t public_key_len;
    size_t signature_len;
    // Last byte of the NIST OID 2.16.840.1.101.3.4.3.{17,18,19} (RFC 9881).
    unsigned char oid_last_byte;
};

/// Returns the parameter set for an ML-DSA algorithm name, or nullptr.
const ParamSet *find_param_set(const std::string &alg);

/// True if alg is one of "ML-DSA-44", "ML-DSA-65" or "ML-DSA-87".
inline bool is_mldsa_alg(const std::string &alg) {
    return find_param_set(alg) != nullptr;
}

/**
 * True if this build and the libcrypto it is running against both support
 * the given ML-DSA algorithm, in the calling thread's current OpenSSL
 * library context.  Always false when compiled without SCITOKENS_HAVE_MLDSA.
 * Not cached; thread-safe.
 */
bool mldsa_supported(const std::string &alg);

/// Error message used when an ML-DSA algorithm is not available.
std::string unsupported_message(const std::string &alg);

/**
 * Builds a PEM SubjectPublicKeyInfo from the raw ML-DSA public key bytes.
 * The caller must already have checked that the algorithm is supported and
 * that raw_pub has the right length.  Throws UnsupportedKeyException on any
 * OpenSSL failure.
 */
std::string pem_from_public_bytes(const std::string &alg,
                                  const std::string &raw_pub);

/**
 * Checks that the PEM-encoded private key (and the public key, if non-empty)
 * parse and are keys of type alg, and that they belong together.  Returns
 * true on success; on failure returns false and sets err to a message that
 * contains no key material.
 */
bool check_signing_key(const std::string &alg, const std::string &public_pem,
                       const std::string &private_pem, std::string &err);

#ifdef SCITOKENS_HAVE_MLDSA

/**
 * A pure ML-DSA (RFC 9964) JWS algorithm with the same interface as the
 * jwt-cpp algorithm classes: an empty context string and one-shot
 * signing/verification over the JWS signing input.
 *
 * If private_pem is non-empty it is used (for signing and verifying);
 * otherwise public_pem is used and only verification is possible.  The key
 * must be of type `name`.  Throws UnsupportedKeyException if the key cannot
 * be loaded.
 */
class algorithm {
  public:
    algorithm(const std::string &public_pem, const std::string &private_pem,
              const std::string &name);

    std::string sign(const std::string &data, std::error_code &ec) const;
    void verify(const std::string &data, const std::string &signature,
                std::error_code &ec) const;
    std::string name() const { return m_name; }

  private:
    std::shared_ptr<EVP_PKEY> m_pkey;
    std::string m_name;
    const ParamSet *m_params;
};

#endif // SCITOKENS_HAVE_MLDSA

} // namespace mldsa
} // namespace scitokens

#include "scitokens_mldsa.h"

#include <atomic>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#ifdef SCITOKENS_HAVE_MLDSA
#include <openssl/core_names.h>
#include <openssl/param_build.h>
#endif

#include "scitokens_internal.h"

namespace scitokens {
namespace mldsa {

namespace {

// RFC 9964 / FIPS 204 sizes; OIDs from RFC 9881.
const ParamSet g_param_sets[] = {
    {"ML-DSA-44", 1312, 2420, 0x11},
    {"ML-DSA-65", 1952, 3309, 0x12},
    {"ML-DSA-87", 2592, 4627, 0x13},
};
const size_t g_num_param_sets = sizeof(g_param_sets) / sizeof(g_param_sets[0]);

#ifdef SCITOKENS_HAVE_MLDSA

// Per-algorithm cache of the runtime support check:
// 0 = not checked yet, 1 = supported, 2 = not supported.
std::atomic<int> g_supported_cache[g_num_param_sets];

// Errors raised by OpenSSL inside this module are reported through our own
// exceptions and error codes.  Remove them from the thread's OpenSSL error
// queue so they cannot confuse the host application's own OpenSSL calls
// (e.g. SSL_get_error in XRootD).
struct ErrorQueueMark {
    ErrorQueueMark() { ERR_set_mark(); }
    ~ErrorQueueMark() { ERR_pop_to_mark(); }
    ErrorQueueMark(const ErrorQueueMark &) = delete;
    ErrorQueueMark &operator=(const ErrorQueueMark &) = delete;
};

using PKeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using BioPtr = std::unique_ptr<BIO, decltype(&BIO_free_all)>;
using MdCtxPtr = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

BioPtr bio_from_string(const std::string &contents) {
    return BioPtr(
        BIO_new_mem_buf(contents.data(), static_cast<int>(contents.size())),
        BIO_free_all);
}

PKeyPtr load_private_key(const std::string &pem) {
    BioPtr bio = bio_from_string(pem);
    if (!bio) {
        return PKeyPtr(nullptr, EVP_PKEY_free);
    }
    return PKeyPtr(PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr,
                                           const_cast<char *>("")),
                   EVP_PKEY_free);
}

PKeyPtr load_public_key(const std::string &pem) {
    BioPtr bio = bio_from_string(pem);
    if (!bio) {
        return PKeyPtr(nullptr, EVP_PKEY_free);
    }
    return PKeyPtr(PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr),
                   EVP_PKEY_free);
}

#endif // SCITOKENS_HAVE_MLDSA

} // namespace

const ParamSet *find_param_set(const std::string &alg) {
    for (size_t i = 0; i < g_num_param_sets; i++) {
        if (alg == g_param_sets[i].name) {
            return &g_param_sets[i];
        }
    }
    return nullptr;
}

bool mldsa_supported(const std::string &alg) {
    const ParamSet *params = find_param_set(alg);
    if (!params) {
        return false;
    }
#ifdef SCITOKENS_HAVE_MLDSA
    std::atomic<int> &cached = g_supported_cache[params - g_param_sets];
    int state = cached.load(std::memory_order_acquire);
    if (state == 0) {
        // Benign race: concurrent first callers may each run the check, but
        // they all compute and store the same answer.
        ErrorQueueMark mark;
        EVP_SIGNATURE *sig =
            EVP_SIGNATURE_fetch(nullptr, params->name, nullptr);
        state = sig ? 1 : 2;
        EVP_SIGNATURE_free(sig);
        cached.store(state, std::memory_order_release);
    }
    return state == 1;
#else
    return false;
#endif
}

std::string unsupported_message(const std::string &alg) {
    return "Algorithm " + alg +
           " is not supported by this build: it requires OpenSSL 3.5 or "
           "later with ML-DSA support";
}

std::string pem_from_public_bytes(const std::string &alg,
                                  const std::string &raw_pub) {
#ifdef SCITOKENS_HAVE_MLDSA
    const ParamSet *params = find_param_set(alg);
    if (!params || !mldsa_supported(alg)) {
        throw UnsupportedKeyException(unsupported_message(alg));
    }
    if (raw_pub.size() != params->public_key_len) {
        throw UnsupportedKeyException("Invalid " + alg + " public key length");
    }
    ErrorQueueMark mark;

    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(
        EVP_PKEY_CTX_new_from_name(nullptr, params->name, nullptr),
        EVP_PKEY_CTX_free);
    if (!ctx) {
        throw UnsupportedKeyException(unsupported_message(alg));
    }

    std::unique_ptr<OSSL_PARAM_BLD, decltype(&OSSL_PARAM_BLD_free)> bld(
        OSSL_PARAM_BLD_new(), OSSL_PARAM_BLD_free);
    if (!bld ||
        !OSSL_PARAM_BLD_push_octet_string(bld.get(), OSSL_PKEY_PARAM_PUB_KEY,
                                          raw_pub.data(), raw_pub.size())) {
        throw UnsupportedKeyException("Failed to build " + alg +
                                      " public key parameters");
    }
    std::unique_ptr<OSSL_PARAM, decltype(&OSSL_PARAM_free)> ossl_params(
        OSSL_PARAM_BLD_to_param(bld.get()), OSSL_PARAM_free);
    if (!ossl_params) {
        throw UnsupportedKeyException("Failed to build " + alg +
                                      " public key parameters");
    }

    EVP_PKEY *raw_pkey = nullptr;
    if (EVP_PKEY_fromdata_init(ctx.get()) <= 0 ||
        EVP_PKEY_fromdata(ctx.get(), &raw_pkey, EVP_PKEY_PUBLIC_KEY,
                          ossl_params.get()) <= 0 ||
        raw_pkey == nullptr) {
        EVP_PKEY_free(raw_pkey);
        throw UnsupportedKeyException("Failed to load the " + alg +
                                      " public key");
    }
    PKeyPtr pkey(raw_pkey, EVP_PKEY_free);

    BioPtr bio(BIO_new(BIO_s_mem()), BIO_free_all);
    if (!bio || PEM_write_bio_PUBKEY(bio.get(), pkey.get()) != 1) {
        throw UnsupportedKeyException("Failed to serialize the " + alg +
                                      " public key");
    }
    char *mem_data = nullptr;
    long mem_len = BIO_get_mem_data(bio.get(), &mem_data);
    if (mem_len <= 0 || mem_data == nullptr) {
        throw UnsupportedKeyException("Failed to serialize the " + alg +
                                      " public key");
    }
    return std::string(mem_data, static_cast<size_t>(mem_len));
#else
    (void)raw_pub;
    throw UnsupportedKeyException(unsupported_message(alg));
#endif
}

bool check_signing_key(const std::string &alg, const std::string &public_pem,
                       const std::string &private_pem, std::string &err) {
    if (!is_mldsa_alg(alg)) {
        err = "Algorithm " + alg + " is not an ML-DSA algorithm";
        return false;
    }
    if (!mldsa_supported(alg)) {
        err = unsupported_message(alg);
        return false;
    }
#ifdef SCITOKENS_HAVE_MLDSA
    ErrorQueueMark mark;
    PKeyPtr priv = load_private_key(private_pem);
    if (!priv) {
        err = "Unable to parse the " + alg + " private key";
        return false;
    }
    if (!EVP_PKEY_is_a(priv.get(), alg.c_str())) {
        err = "Private key is not an " + alg + " key";
        return false;
    }
    if (!public_pem.empty()) {
        PKeyPtr pub = load_public_key(public_pem);
        if (!pub) {
            err = "Unable to parse the " + alg + " public key";
            return false;
        }
        if (!EVP_PKEY_is_a(pub.get(), alg.c_str())) {
            err = "Public key is not an " + alg + " key";
            return false;
        }
        if (EVP_PKEY_eq(priv.get(), pub.get()) != 1) {
            err = "The " + alg + " public key does not match the private key";
            return false;
        }
    }
    return true;
#else
    (void)public_pem;
    (void)private_pem;
    return false;
#endif
}

#ifdef SCITOKENS_HAVE_MLDSA

algorithm::algorithm(const std::string &public_pem,
                     const std::string &private_pem, const std::string &name)
    : m_name(name), m_params(find_param_set(name)) {
    if (!m_params || !mldsa_supported(name)) {
        throw UnsupportedKeyException(unsupported_message(name));
    }
    ErrorQueueMark mark;
    PKeyPtr pkey = private_pem.empty() ? load_public_key(public_pem)
                                       : load_private_key(private_pem);
    if (!pkey) {
        throw UnsupportedKeyException("Unable to load the " + name + " key");
    }
    // Bind the key to the algorithm: an ML-DSA-65 key (or an EC key) must
    // never be used under the name ML-DSA-44.
    if (!EVP_PKEY_is_a(pkey.get(), name.c_str())) {
        throw UnsupportedKeyException("Key is not an " + name + " key");
    }
    m_pkey = std::shared_ptr<EVP_PKEY>(pkey.release(), EVP_PKEY_free);
}

std::string algorithm::sign(const std::string &data,
                            std::error_code &ec) const {
    ec.clear();
    ErrorQueueMark mark;
    MdCtxPtr ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!ctx) {
        ec = jwt::error::signature_generation_error::create_context_failed;
        return {};
    }
    // Pure ML-DSA: no digest, default (empty) context string.
    if (EVP_DigestSignInit_ex(ctx.get(), nullptr, nullptr, nullptr, nullptr,
                              m_pkey.get(), nullptr) != 1) {
        ec = jwt::error::signature_generation_error::signinit_failed;
        return {};
    }
    const unsigned char *tbs =
        reinterpret_cast<const unsigned char *>(data.data());
    size_t sig_len = 0;
    if (EVP_DigestSign(ctx.get(), nullptr, &sig_len, tbs, data.size()) != 1 ||
        sig_len == 0) {
        ec = jwt::error::signature_generation_error::signfinal_failed;
        return {};
    }
    std::string sig(sig_len, '\0');
    if (EVP_DigestSign(ctx.get(), reinterpret_cast<unsigned char *>(&sig[0]),
                       &sig_len, tbs, data.size()) != 1) {
        ec = jwt::error::signature_generation_error::signfinal_failed;
        return {};
    }
    sig.resize(sig_len);
    if (sig.size() != m_params->signature_len) {
        ec = jwt::error::signature_generation_error::signfinal_failed;
        return {};
    }
    return sig;
}

void algorithm::verify(const std::string &data, const std::string &signature,
                       std::error_code &ec) const {
    ec.clear();
    if (signature.size() != m_params->signature_len) {
        ec = jwt::error::signature_verification_error::invalid_signature;
        return;
    }
    ErrorQueueMark mark;
    MdCtxPtr ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!ctx) {
        ec = jwt::error::signature_verification_error::create_context_failed;
        return;
    }
    if (EVP_DigestVerifyInit_ex(ctx.get(), nullptr, nullptr, nullptr, nullptr,
                                m_pkey.get(), nullptr) != 1) {
        ec = jwt::error::signature_verification_error::verifyinit_failed;
        return;
    }
    int rc = EVP_DigestVerify(
        ctx.get(), reinterpret_cast<const unsigned char *>(signature.data()),
        signature.size(), reinterpret_cast<const unsigned char *>(data.data()),
        data.size());
    if (rc != 1) {
        ec = jwt::error::signature_verification_error::invalid_signature;
    }
}

#endif // SCITOKENS_HAVE_MLDSA

} // namespace mldsa
} // namespace scitokens

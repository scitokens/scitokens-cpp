#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <getopt.h>
#include <iomanip>
#include <memory>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/sha.h>

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
#include <openssl/core_names.h>
#include <openssl/param_build.h>
#endif

// Only for the SCITOKENS_HAVE_MLDSA compile-time guard.
#include "scitokens_mldsa.h"

#define EC_NAME NID_X9_62_prime256v1

namespace {

const char usage[] =
    "\n"
    "Generate a signing key pair and output in JWKS and PEM formats.\n"
    "\n"
    "Syntax: %s [--alg algorithm] [--kid key_id] [--jwks jwks_file]\n"
    "           [--private private_file] [--public public_file]\n"
    "\n"
    " Options\n"
    "    -h | --help                    Display usage\n"
    "    -a | --alg     <algorithm>     Signing algorithm: ES256, ML-DSA-44, "
    "ML-DSA-65\n"
    "                                   or ML-DSA-87 (default: \"ES256\").  "
    "ML-DSA\n"
    "                                   requires OpenSSL 3.5 or later.\n"
    "    -k | --kid        <key_id>     Key ID for the JWKS (default: "
    "generated from public key fingerprint)\n"
    "    -j | --jwks    <jwks_file>     Output file for JWKS (default: "
    "\"jwks.json\")\n"
    "    -p | --private <private_file>  Output file for private key PEM "
    "(default: \"private.pem\")\n"
    "    -P | --public  <public_file>   Output file for public key PEM "
    "(default: \"public.pem\")\n"
    "\n";

const struct option long_options[] = {{"help", no_argument, NULL, 'h'},
                                      {"alg", required_argument, NULL, 'a'},
                                      {"kid", required_argument, NULL, 'k'},
                                      {"jwks", required_argument, NULL, 'j'},
                                      {"private", required_argument, NULL, 'p'},
                                      {"public", required_argument, NULL, 'P'},
                                      {0, 0, 0, 0}};

const char short_options[] = "ha:k:j:p:P:";

std::string g_alg = "ES256";
std::string g_kid = ""; // Empty by default, will be generated from fingerprint
std::string g_jwks_file = "jwks.json";
std::string g_private_file = "private.pem";
std::string g_public_file = "public.pem";

int init_arguments(int argc, char *argv[]) {
    int arg;
    while ((arg = getopt_long(argc, argv, short_options, long_options,
                              nullptr)) != -1) {
        switch (arg) {
        case 'h':
            printf(usage, argv[0]);
            exit(0);
            break;
        case 'a':
            g_alg = optarg;
            break;
        case 'k':
            g_kid = optarg;
            break;
        case 'j':
            g_jwks_file = optarg;
            break;
        case 'p':
            g_private_file = optarg;
            break;
        case 'P':
            g_public_file = optarg;
            break;
        default:
            fprintf(stderr, usage, argv[0]);
            exit(1);
            break;
        }
    }

    if (optind != argc) {
        fprintf(stderr, "%s: invalid option -- %s\n", argv[0], argv[optind]);
        fprintf(stderr, usage, argv[0]);
        exit(1);
    }

    if (g_alg != "ES256" && g_alg != "ML-DSA-44" && g_alg != "ML-DSA-65" &&
        g_alg != "ML-DSA-87") {
        fprintf(stderr, "%s: unsupported algorithm: %s\n", argv[0],
                g_alg.c_str());
        fprintf(stderr, usage, argv[0]);
        exit(1);
    }

    return 0;
}

// Base64url encode without padding
std::string base64url_encode(const unsigned char *data, size_t len) {
    static const char base64_chars[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    std::string result;
    result.reserve(((len + 2) / 3) * 4);

    for (size_t i = 0; i < len; i += 3) {
        unsigned int val = data[i] << 16;
        if (i + 1 < len)
            val |= data[i + 1] << 8;
        if (i + 2 < len)
            val |= data[i + 2];

        result.push_back(base64_chars[(val >> 18) & 0x3F]);
        result.push_back(base64_chars[(val >> 12) & 0x3F]);
        if (i + 1 < len) {
            result.push_back(base64_chars[(val >> 6) & 0x3F]);
        }
        if (i + 2 < len) {
            result.push_back(base64_chars[val & 0x3F]);
        }
    }

    // Remove padding
    return result;
}

// Extract coordinates from EC key for JWKS
bool extract_ec_coordinates(EVP_PKEY *pkey, std::string &x_coord,
                            std::string &y_coord) {
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    // For OpenSSL 3.0+, use the BIGNUM parameter API which is more reliable
    BIGNUM *x_bn = nullptr;
    BIGNUM *y_bn = nullptr;

    if (EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_X, &x_bn) != 1 ||
        EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_Y, &y_bn) != 1) {
        BN_free(x_bn);
        BN_free(y_bn);
        return false;
    }

    std::unique_ptr<BIGNUM, decltype(&BN_free)> x(x_bn, BN_free);
    std::unique_ptr<BIGNUM, decltype(&BN_free)> y(y_bn, BN_free);

    // Convert BIGNUMs to fixed-size byte arrays (32 bytes for P-256)
    unsigned char x_buf[32] = {0};
    unsigned char y_buf[32] = {0};

    int x_len = BN_num_bytes(x.get());
    int y_len = BN_num_bytes(y.get());

    // Pad with zeros on the left if necessary
    BN_bn2bin(x.get(), x_buf + (32 - x_len));
    BN_bn2bin(y.get(), y_buf + (32 - y_len));

    x_coord = base64url_encode(x_buf, 32);
    y_coord = base64url_encode(y_buf, 32);
#else
    std::unique_ptr<EC_KEY, decltype(&EC_KEY_free)> ec_key(
        EVP_PKEY_get1_EC_KEY(pkey), EC_KEY_free);
    if (!ec_key) {
        return false;
    }

    const EC_POINT *pub_key = EC_KEY_get0_public_key(ec_key.get());
    const EC_GROUP *group = EC_KEY_get0_group(ec_key.get());
    if (!pub_key || !group) {
        return false;
    }

    std::unique_ptr<BIGNUM, decltype(&BN_free)> x(BN_new(), BN_free);
    std::unique_ptr<BIGNUM, decltype(&BN_free)> y(BN_new(), BN_free);

    // Use EC_POINT_get_affine_coordinates for OpenSSL 1.1.1+
    // or EC_POINT_get_affine_coordinates_GFp for older versions
    int result = 0;
#if OPENSSL_VERSION_NUMBER >= 0x10101000L
    result = EC_POINT_get_affine_coordinates(group, pub_key, x.get(), y.get(),
                                             nullptr);
#else
    result = EC_POINT_get_affine_coordinates_GFp(group, pub_key, x.get(),
                                                 y.get(), nullptr);
#endif

    if (result != 1) {
        return false;
    }

    // Convert BIGNUMs to fixed-size byte arrays (32 bytes for P-256)
    unsigned char x_buf[32] = {0};
    unsigned char y_buf[32] = {0};

    int x_len = BN_num_bytes(x.get());
    int y_len = BN_num_bytes(y.get());

    BN_bn2bin(x.get(), x_buf + (32 - x_len));
    BN_bn2bin(y.get(), y_buf + (32 - y_len));

    x_coord = base64url_encode(x_buf, 32);
    y_coord = base64url_encode(y_buf, 32);
#endif

    return true;
}

// Generate a key ID from the public key fingerprint
std::string generate_key_id(EVP_PKEY *pkey) {
    // Get the public key in DER format
    std::unique_ptr<BIO, decltype(&BIO_free_all)> bio(BIO_new(BIO_s_mem()),
                                                      BIO_free_all);
    if (!bio) {
        return "";
    }

    if (i2d_PUBKEY_bio(bio.get(), pkey) != 1) {
        return "";
    }

    // Get the DER data
    char *der_data = nullptr;
    long der_len = BIO_get_mem_data(bio.get(), &der_data);
    if (der_len <= 0 || !der_data) {
        return "";
    }

    // Compute SHA256 hash
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char *>(der_data), der_len, hash);

    // Convert first 4 bytes to hex (8 characters)
    std::ostringstream oss;
    for (int i = 0; i < 4; i++) {
        oss << std::hex << std::setfill('0') << std::setw(2)
            << static_cast<int>(hash[i]);
    }

    return oss.str();
}

// Escape a string for use inside a JSON string literal.
std::string json_escape(const std::string &in) {
    std::string out;
    out.reserve(in.size());
    for (unsigned char c : in) {
        switch (c) {
        case '"':
            out += "\\\"";
            break;
        case '\\':
            out += "\\\\";
            break;
        case '\b':
            out += "\\b";
            break;
        case '\f':
            out += "\\f";
            break;
        case '\n':
            out += "\\n";
            break;
        case '\r':
            out += "\\r";
            break;
        case '\t':
            out += "\\t";
            break;
        default:
            if (c < 0x20) {
                char buf[8];
                snprintf(buf, sizeof(buf), "\\u%04x", c);
                out += buf;
            } else {
                out += static_cast<char>(c);
            }
        }
    }
    return out;
}

// Write the private key PEM so that only its owner can read it.  The key is
// written to a new 0600 temporary file in the same directory (created with
// O_EXCL by mkstemp) through its own descriptor, flushed, and then renamed
// over the destination.  rename() replaces the directory entry atomically
// and never follows a symlink or writes into a hard-linked file, so an
// existing file with wider permissions, or a link planted at the path, is
// never written to, and a failure never leaves a partial key behind.  A
// destination that exists but is not a regular file is refused.
bool write_private_pem_secure(const std::string &pem) {
    const std::string &path = g_private_file;
    struct stat st;
    if (lstat(path.c_str(), &st) == 0 && !S_ISREG(st.st_mode)) {
        fprintf(stderr,
                "Refusing to write private key: %s is not a regular file\n",
                path.c_str());
        return false;
    }

    std::string tmpl = path + ".XXXXXX";
    std::vector<char> tmp_path(tmpl.begin(), tmpl.end());
    tmp_path.push_back('\0');
    int fd = mkstemp(tmp_path.data());
    if (fd < 0) {
        fprintf(stderr, "Failed to create a temporary file for %s: %s\n",
                path.c_str(), strerror(errno));
        return false;
    }
    auto fail = [&](const char *what) -> bool {
        fprintf(stderr, "Failed to %s private key %s: %s\n", what, path.c_str(),
                strerror(errno));
        if (fd >= 0) {
            close(fd);
        }
        unlink(tmp_path.data());
        return false;
    };

    if (fchmod(fd, S_IRUSR | S_IWUSR) != 0) {
        return fail("secure");
    }
    size_t written = 0;
    while (written < pem.size()) {
        ssize_t n = write(fd, pem.data() + written, pem.size() - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return fail("write");
        }
        written += static_cast<size_t>(n);
    }
    if (fsync(fd) != 0) {
        return fail("write");
    }
    int rc = close(fd);
    fd = -1;
    if (rc != 0) {
        return fail("write");
    }
    if (rename(tmp_path.data(), path.c_str()) != 0) {
        return fail("replace");
    }
    return true;
}

#ifdef SCITOKENS_HAVE_MLDSA

struct MldsaParams {
    const char *name;
    size_t public_key_len;
    unsigned char oid_last_byte; // 2.16.840.1.101.3.4.3.{17,18,19}
};

const MldsaParams g_mldsa_params[] = {{"ML-DSA-44", 1312, 0x11},
                                      {"ML-DSA-65", 1952, 0x12},
                                      {"ML-DSA-87", 2592, 0x13}};

const MldsaParams *find_mldsa_params(const std::string &alg) {
    for (const auto &params : g_mldsa_params) {
        if (alg == params.name) {
            return &params;
        }
    }
    return nullptr;
}

// Encode the private key as a seed-only PKCS#8 PEM (RFC 9881), the form that
// pyca/cryptography (and therefore the Python SciTokens tools) can load.
// OpenSSL 3.5 writes seed + expanded key by default, so build the 54-byte DER
// directly:
//   SEQUENCE { INTEGER 0, SEQUENCE { OID }, OCTET STRING { [0] seed } }
bool mldsa_seed_only_pem(EVP_PKEY *pkey, const MldsaParams &params,
                         std::string &pem) {
    unsigned char der[54] = {0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06,
                             0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
                             0x03, 0x00, 0x04, 0x22, 0x80, 0x20};
    const size_t seed_offset = 22;
    der[17] = params.oid_last_byte;

    size_t seed_len = 0;
    if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_ML_DSA_SEED,
                                        der + seed_offset, 32,
                                        &seed_len) != 1 ||
        seed_len != 32) {
        OPENSSL_cleanse(der, sizeof(der));
        fprintf(stderr, "Failed to read the %s seed\n", params.name);
        return false;
    }

    std::unique_ptr<BIO, decltype(&BIO_free_all)> bio(BIO_new(BIO_s_mem()),
                                                      BIO_free_all);
    bool ok = bio &&
              PEM_write_bio(bio.get(), "PRIVATE KEY", "", der, sizeof(der)) > 0;
    OPENSSL_cleanse(der, sizeof(der));
    if (!ok) {
        fprintf(stderr, "Failed to encode the %s private key\n", params.name);
        return false;
    }
    char *mem_data = nullptr;
    long mem_len = BIO_get_mem_data(bio.get(), &mem_data);
    if (mem_len <= 0 || !mem_data) {
        fprintf(stderr, "Failed to encode the %s private key\n", params.name);
        return false;
    }
    pem.assign(mem_data, mem_len);
    OPENSSL_cleanse(mem_data, mem_len);

    // Check that OpenSSL reads the file back as the same key.
    std::unique_ptr<BIO, decltype(&BIO_free_all)> rbio(
        BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())),
        BIO_free_all);
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> readback(
        rbio ? PEM_read_bio_PrivateKey(rbio.get(), nullptr, nullptr,
                                       const_cast<char *>(""))
             : nullptr,
        EVP_PKEY_free);
    if (!readback || !EVP_PKEY_is_a(readback.get(), params.name) ||
        EVP_PKEY_eq(readback.get(), pkey) != 1) {
        OPENSSL_cleanse(&pem[0], pem.size());
        pem.clear();
        fprintf(stderr, "Seed-only %s private key did not round-trip\n",
                params.name);
        return false;
    }
    return true;
}

int run_mldsa(const MldsaParams &params) {
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(
        EVP_PKEY_CTX_new_from_name(nullptr, params.name, nullptr),
        EVP_PKEY_CTX_free);
    EVP_PKEY *pkey = nullptr;
    if (!ctx || EVP_PKEY_keygen_init(ctx.get()) <= 0 ||
        EVP_PKEY_keygen(ctx.get(), &pkey) <= 0 || !pkey) {
        EVP_PKEY_free(pkey);
        ERR_clear_error();
        fprintf(stderr,
                "Failed to generate an %s key: this OpenSSL does not support "
                "ML-DSA (OpenSSL 3.5 or later is required)\n",
                params.name);
        return 1;
    }
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> pkey_ptr(pkey,
                                                                 EVP_PKEY_free);

    std::string pub_raw(params.public_key_len, '\0');
    size_t pub_len = 0;
    if (EVP_PKEY_get_octet_string_param(
            pkey_ptr.get(), OSSL_PKEY_PARAM_PUB_KEY,
            reinterpret_cast<unsigned char *>(&pub_raw[0]), pub_raw.size(),
            &pub_len) != 1 ||
        pub_len != params.public_key_len) {
        fprintf(stderr, "Failed to extract the %s public key\n", params.name);
        return 1;
    }
    std::string pub_b64 = base64url_encode(
        reinterpret_cast<const unsigned char *>(pub_raw.data()),
        pub_raw.size());

    std::string private_pem;
    if (!mldsa_seed_only_pem(pkey_ptr.get(), params, private_pem)) {
        return 1;
    }

    if (g_kid.empty()) {
        g_kid = generate_key_id(pkey_ptr.get());
        if (g_kid.empty()) {
            fprintf(stderr, "Failed to generate key ID from fingerprint\n");
            return 1;
        }
    }

    // RFC 9964 "AKP" public key; "priv" is never written to the JWKS.
    std::ofstream jwks_out(g_jwks_file);
    if (!jwks_out) {
        fprintf(stderr, "Failed to open %s for writing\n", g_jwks_file.c_str());
        return 1;
    }
    jwks_out << "{\n";
    jwks_out << "  \"keys\": [\n";
    jwks_out << "    {\n";
    jwks_out << "      \"alg\": \"" << params.name << "\",\n";
    jwks_out << "      \"kty\": \"AKP\",\n";
    jwks_out << "      \"use\": \"sig\",\n";
    jwks_out << "      \"kid\": \"" << json_escape(g_kid) << "\",\n";
    jwks_out << "      \"pub\": \"" << pub_b64 << "\"\n";
    jwks_out << "    }\n";
    jwks_out << "  ]\n";
    jwks_out << "}\n";
    jwks_out.close();
    if (!jwks_out) {
        fprintf(stderr, "Failed to write %s\n", g_jwks_file.c_str());
        return 1;
    }
    printf("JWKS written to: %s\n", g_jwks_file.c_str());

    std::unique_ptr<BIO, decltype(&BIO_free_all)> pub_bio(
        BIO_new_file(g_public_file.c_str(), "w"), BIO_free_all);
    if (!pub_bio) {
        fprintf(stderr, "Failed to open %s for writing\n",
                g_public_file.c_str());
        return 1;
    }
    if (PEM_write_bio_PUBKEY(pub_bio.get(), pkey_ptr.get()) != 1) {
        fprintf(stderr, "Failed to write public key\n");
        return 1;
    }
    printf("Public key written to: %s\n", g_public_file.c_str());

    bool wrote = write_private_pem_secure(private_pem);
    OPENSSL_cleanse(&private_pem[0], private_pem.size());
    if (!wrote) {
        return 1;
    }
    printf("Private key written to: %s\n", g_private_file.c_str());
    return 0;
}

#endif // SCITOKENS_HAVE_MLDSA

} // namespace

int main(int argc, char *argv[]) {
    if (init_arguments(argc, argv)) {
        return 1;
    }

    if (g_alg != "ES256") {
#ifdef SCITOKENS_HAVE_MLDSA
        const MldsaParams *params = find_mldsa_params(g_alg);
        if (params) {
            return run_mldsa(*params);
        }
#endif
        fprintf(stderr,
                "%s is not supported by this build: it requires OpenSSL 3.5 "
                "or later with ML-DSA support\n",
                g_alg.c_str());
        return 1;
    }

    // Generate EC key
    EVP_PKEY *pkey = nullptr;

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(
        EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr), EVP_PKEY_CTX_free);

    if (!ctx || EVP_PKEY_keygen_init(ctx.get()) <= 0) {
        fprintf(stderr, "Failed to initialize EC key generation context\n");
        return 1;
    }

    OSSL_PARAM params[2];
    const char *curve_name = "prime256v1";
    params[0] = OSSL_PARAM_construct_utf8_string(
        OSSL_PKEY_PARAM_GROUP_NAME, const_cast<char *>(curve_name), 0);
    params[1] = OSSL_PARAM_construct_end();

    if (EVP_PKEY_CTX_set_params(ctx.get(), params) <= 0) {
        fprintf(stderr, "Failed to set EC curve parameters\n");
        return 1;
    }

    if (EVP_PKEY_keygen(ctx.get(), &pkey) <= 0) {
        fprintf(stderr, "Failed to generate EC key\n");
        return 1;
    }

    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> pkey_ptr(pkey,
                                                                 EVP_PKEY_free);
#else
    std::unique_ptr<EC_KEY, decltype(&EC_KEY_free)> ec_key(
        EC_KEY_new_by_curve_name(EC_NAME), EC_KEY_free);

    if (!ec_key) {
        fprintf(stderr, "Failed to create EC key\n");
        return 1;
    }

    if (EC_KEY_generate_key(ec_key.get()) != 1) {
        fprintf(stderr, "Failed to generate EC key\n");
        return 1;
    }

    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> pkey_ptr(EVP_PKEY_new(),
                                                                 EVP_PKEY_free);
    if (!pkey_ptr) {
        fprintf(stderr, "Failed to create EVP_PKEY\n");
        return 1;
    }

    if (EVP_PKEY_assign_EC_KEY(pkey_ptr.get(), ec_key.get()) != 1) {
        fprintf(stderr, "Failed to assign EC key to EVP_PKEY\n");
        return 1;
    }
    // Successfully assigned; release ownership from ec_key
    ec_key.release();
#endif

    // Extract EC coordinates for JWKS
    std::string x_coord, y_coord;
    if (!extract_ec_coordinates(pkey_ptr.get(), x_coord, y_coord)) {
        fprintf(stderr, "Failed to extract EC coordinates\n");
        return 1;
    }

    // Generate key ID from fingerprint if not specified
    if (g_kid.empty()) {
        g_kid = generate_key_id(pkey_ptr.get());
        if (g_kid.empty()) {
            fprintf(stderr, "Failed to generate key ID from fingerprint\n");
            return 1;
        }
    }

    // Write JWKS file
    std::ofstream jwks_out(g_jwks_file);
    if (!jwks_out) {
        fprintf(stderr, "Failed to open %s for writing\n", g_jwks_file.c_str());
        return 1;
    }

    jwks_out << "{\n";
    jwks_out << "  \"keys\": [\n";
    jwks_out << "    {\n";
    jwks_out << "      \"alg\": \"ES256\",\n";
    jwks_out << "      \"kty\": \"EC\",\n";
    jwks_out << "      \"use\": \"sig\",\n";
    jwks_out << "      \"crv\": \"P-256\",\n";
    jwks_out << "      \"kid\": \"" << json_escape(g_kid) << "\",\n";
    jwks_out << "      \"x\": \"" << x_coord << "\",\n";
    jwks_out << "      \"y\": \"" << y_coord << "\"\n";
    jwks_out << "    }\n";
    jwks_out << "  ]\n";
    jwks_out << "}\n";

    printf("JWKS written to: %s\n", g_jwks_file.c_str());

    // Write public key PEM
    std::unique_ptr<BIO, decltype(&BIO_free_all)> pub_bio(
        BIO_new_file(g_public_file.c_str(), "w"), BIO_free_all);
    if (!pub_bio) {
        fprintf(stderr, "Failed to open %s for writing\n",
                g_public_file.c_str());
        return 1;
    }

    if (PEM_write_bio_PUBKEY(pub_bio.get(), pkey_ptr.get()) != 1) {
        fprintf(stderr, "Failed to write public key\n");
        return 1;
    }

    printf("Public key written to: %s\n", g_public_file.c_str());

    // Write private key PEM with secure permissions (0600)
    std::unique_ptr<BIO, decltype(&BIO_free_all)> priv_bio(BIO_new(BIO_s_mem()),
                                                           BIO_free_all);
    if (!priv_bio ||
        PEM_write_bio_PrivateKey(priv_bio.get(), pkey_ptr.get(), nullptr,
                                 nullptr, 0, nullptr, nullptr) != 1) {
        fprintf(stderr, "Failed to write private key\n");
        return 1;
    }
    char *priv_data = nullptr;
    long priv_len = BIO_get_mem_data(priv_bio.get(), &priv_data);
    if (priv_len <= 0 || !priv_data) {
        fprintf(stderr, "Failed to write private key\n");
        return 1;
    }
    std::string private_pem(priv_data, priv_len);
    OPENSSL_cleanse(priv_data, priv_len);
    bool wrote = write_private_pem_secure(private_pem);
    OPENSSL_cleanse(&private_pem[0], private_pem.size());
    if (!wrote) {
        return 1;
    }

    printf("Private key written to: %s\n", g_private_file.c_str());

    return 0;
}

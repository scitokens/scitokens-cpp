
#include <cctype>
#include <chrono>
#include <functional>
#include <memory>
#include <sstream>
#include <sys/stat.h>
#include <unordered_map>

#include <jwt-cpp/base.h>
#include <jwt-cpp/jwt.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <picojson/picojson.h>

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
#include <openssl/evp.h>
#include <openssl/param_build.h>
#endif
#define EC_NAME NID_X9_62_prime256v1

#include "scitokens_internal.h"

using namespace scitokens;

namespace {

struct CurlRaii {

    CurlRaii() { curl_global_init(CURL_GLOBAL_DEFAULT); }

    ~CurlRaii() { curl_global_cleanup(); }
};

CurlRaii myCurl;

// Maximum number of HTTP redirects followed when fetching issuer metadata or
// keys.
constexpr long max_curl_redirects = 5;

std::mutex key_refresh_mutex;

// Per-issuer mutex map for preventing thundering herd on new issuers
std::mutex issuer_mutex_map_lock;
std::unordered_map<std::string, std::shared_ptr<std::mutex>> issuer_mutexes;
constexpr size_t MAX_ISSUER_MUTEXES = 1000;

// Get or create a mutex for a specific issuer
std::shared_ptr<std::mutex> get_issuer_mutex(const std::string &issuer) {
    std::lock_guard<std::mutex> guard(issuer_mutex_map_lock);

    auto it = issuer_mutexes.find(issuer);
    if (it != issuer_mutexes.end()) {
        return it->second;
    }

    // Prevent resource exhaustion: limit the number of cached mutexes
    if (issuer_mutexes.size() >= MAX_ISSUER_MUTEXES) {
        // Remove mutexes that are no longer in use
        // Since we hold issuer_mutex_map_lock, no other thread can acquire
        // a reference to these mutexes, making this check safe
        for (auto iter = issuer_mutexes.begin();
             iter != issuer_mutexes.end();) {
            if (iter->second.use_count() == 1) {
                // Only we hold a reference, safe to remove
                iter = issuer_mutexes.erase(iter);
            } else {
                ++iter;
            }
        }

        // If still at capacity after cleanup, fail rather than unbounded growth
        if (issuer_mutexes.size() >= MAX_ISSUER_MUTEXES) {
            throw std::runtime_error(
                "Too many concurrent issuers - resource exhaustion prevented");
        }
    }

    auto mutex_ptr = std::make_shared<std::mutex>();
    issuer_mutexes[issuer] = mutex_ptr;
    return mutex_ptr;
}

} // namespace

namespace scitokens {

// Define the static once_flag for Validator
std::once_flag Validator::m_background_refresh_once;

namespace internal {

// BackgroundRefreshManager implementation
void BackgroundRefreshManager::start() {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_running.load(std::memory_order_acquire)) {
        return; // Already running
    }
    m_shutdown.store(false, std::memory_order_release);
    m_running.store(true, std::memory_order_release);
    m_thread = std::make_unique<std::thread>(
        &BackgroundRefreshManager::refresh_loop, this);
}

void BackgroundRefreshManager::stop() {
    std::unique_ptr<std::thread> thread_to_join;

    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (!m_running.load(std::memory_order_acquire)) {
            return; // Not running
        }

        m_shutdown.store(true, std::memory_order_release);
        m_running.store(false, std::memory_order_release);
        thread_to_join = std::move(m_thread);
    }

    m_cv.notify_all();

    if (thread_to_join && thread_to_join->joinable()) {
        thread_to_join->join();
    }
}

void BackgroundRefreshManager::refresh_loop() {
    while (!m_shutdown.load(std::memory_order_acquire)) {
        auto interval = configurer::Configuration::get_refresh_interval();
        auto threshold = configurer::Configuration::get_refresh_threshold();

        // Wait for the interval or until shutdown
        {
            std::unique_lock<std::mutex> lock(m_mutex);
            m_cv.wait_for(lock, std::chrono::milliseconds(interval), [this]() {
                return m_shutdown.load(std::memory_order_acquire);
            });
        }

        if (m_shutdown.load(std::memory_order_acquire)) {
            break;
        }

        // Get list of issuers from the database
        auto now = std::time(NULL);
        auto issuers = scitokens::Validator::get_all_issuers_from_db(now);

        for (const auto &issuer_pair : issuers) {
            if (m_shutdown.load(std::memory_order_acquire)) {
                break;
            }

            const auto &issuer = issuer_pair.first;
            const auto &next_update = issuer_pair.second;

            // Calculate time until next_update in milliseconds
            int64_t time_until_update = (next_update - now) * 1000;

            // If next update is within threshold, try to refresh
            if (time_until_update <= threshold) {
                auto &stats =
                    MonitoringStats::instance().get_issuer_stats(issuer);
                try {
                    // Perform refresh (this will use the refresh_jwks method)
                    scitokens::Validator::refresh_jwks(issuer);
                    stats.inc_background_successful_refresh();
                } catch (std::exception &) {
                    // Track failed refresh attempts
                    stats.inc_background_failed_refresh();
                    // Silently ignore errors in background refresh to avoid
                    // disrupting the application. Background refresh is a
                    // best-effort optimization. If it fails, the next token
                    // verification will trigger a foreground refresh as usual.
                }
            }
        }

        // Write monitoring file from background thread if configured
        // This avoids writing from verify() when background thread is running
        MonitoringStats::instance().maybe_write_monitoring_file();
    }
}

SimpleCurlGet::GetStatus SimpleCurlGet::perform_start(const std::string &url) {
    m_len = 0;

    m_curl_multi.reset(curl_multi_init());
    if (!m_curl_multi) {
        throw CurlException("Failed to create a new curl async handle.");
    }
    m_curl.reset(curl_easy_init());
    if (!m_curl) {
        throw CurlException("Failed to create a new curl handle.");
    }

    if (m_maxbytes > 0) {
        size_t new_size = std::min(m_maxbytes, 8 * 1024);
        if (m_data.size() < new_size) {
            m_data.resize(new_size);
        }
    }

    long timeout = m_timeout > 120 ? 120 : m_timeout;

    CURLcode rv = curl_easy_setopt(m_curl.get(), CURLOPT_URL, url.c_str());
    if (rv != CURLE_OK) {
        throw CurlException("Failed to set CURLOPT_URL.");
    }
    rv = curl_easy_setopt(m_curl.get(), CURLOPT_WRITEFUNCTION, &write_data);
    if (rv != CURLE_OK) {
        throw CurlException("Failed to set CURLOPT_WRITEFUNCTION.");
    }
    rv = curl_easy_setopt(m_curl.get(), CURLOPT_WRITEDATA, this);
    if (rv != CURLE_OK) {
        throw CurlException("Failed to set CURLOPT_WRITEDATA.");
    }
    rv = curl_easy_setopt(m_curl.get(), CURLOPT_TIMEOUT, timeout);
    if (rv != CURLE_OK) {
        throw CurlException("Failed to set CURLOPT_TIMEOUT.");
    }
    rv = curl_easy_setopt(m_curl.get(), CURLOPT_FOLLOWLOCATION, 1L);
    if (rv != CURLE_OK) {
        throw CurlException("Failed to set CURLOPT_FOLLOWLOCATION.");
    }
    // Only ever talk HTTPS: both for the initial request and for any redirect
    // libcurl follows.  The URLs fetched here (issuer metadata and the
    // jwks_uri it names) come from the token and from the issuer, so they must
    // not be able to downgrade to plain HTTP or switch to another protocol.
#if LIBCURL_VERSION_NUM >= 0x075500 // 7.85.0 added the *_STR variants
    rv = curl_easy_setopt(m_curl.get(), CURLOPT_PROTOCOLS_STR, "https");
    if (rv != CURLE_OK) {
        throw CurlException("Failed to set CURLOPT_PROTOCOLS_STR.");
    }
    rv = curl_easy_setopt(m_curl.get(), CURLOPT_REDIR_PROTOCOLS_STR, "https");
    if (rv != CURLE_OK) {
        throw CurlException("Failed to set CURLOPT_REDIR_PROTOCOLS_STR.");
    }
#else
    rv = curl_easy_setopt(m_curl.get(), CURLOPT_PROTOCOLS,
                          static_cast<long>(CURLPROTO_HTTPS));
    if (rv != CURLE_OK) {
        throw CurlException("Failed to set CURLOPT_PROTOCOLS.");
    }
    rv = curl_easy_setopt(m_curl.get(), CURLOPT_REDIR_PROTOCOLS,
                          static_cast<long>(CURLPROTO_HTTPS));
    if (rv != CURLE_OK) {
        throw CurlException("Failed to set CURLOPT_REDIR_PROTOCOLS.");
    }
#endif
    rv = curl_easy_setopt(m_curl.get(), CURLOPT_MAXREDIRS, max_curl_redirects);
    if (rv != CURLE_OK) {
        throw CurlException("Failed to set CURLOPT_MAXREDIRS.");
    }
    // Disable signal handling to avoid issues in multi-threaded contexts.
    rv = curl_easy_setopt(m_curl.get(), CURLOPT_NOSIGNAL, 1L);
    if (rv != CURLE_OK) {
        throw CurlException("Failed to set CURLOPT_NOSIGNAL.");
    }

    auto ca_file = configurer::Configuration::get_tls_ca_file();
    if (!ca_file.empty()) {
        rv = curl_easy_setopt(m_curl.get(), CURLOPT_CAINFO, ca_file.c_str());
        if (rv != CURLE_OK) {
            throw CurlException("Failed to set CURLOPT_CAINFO.");
        }
    }

    {
        auto mres = curl_multi_add_handle(m_curl_multi.get(), m_curl.get());
        if (mres) {
            throw CurlException("Failed to add curl handle to async object");
        }
    }

    return perform_continue();
}

std::string SimpleCurlGet::get_url() const {
    if (!m_curl) {
        return "";
    }

    char *url = nullptr;
    auto rv = curl_easy_getinfo(m_curl.get(), CURLINFO_EFFECTIVE_URL, &url);
    if (rv != CURLE_OK) {
        return "";
    }

    return std::string(url);
}

SimpleCurlGet::GetStatus SimpleCurlGet::perform_continue() {
    int still_running;
    auto resm = curl_multi_perform(m_curl_multi.get(), &still_running);
    if (!resm && still_running) {
        resm = curl_multi_timeout(m_curl_multi.get(), &m_timeout_ms);
        if (resm) {
            throw CurlException(curl_multi_strerror(resm));
        }
        if (m_timeout_ms < 0) {
            m_timeout_ms = 100;
        }
        FD_ZERO(m_read_fd_set);
        FD_ZERO(m_write_fd_set);
        FD_ZERO(m_exc_fd_set);
        resm = curl_multi_fdset(m_curl_multi.get(), m_read_fd_set,
                                m_write_fd_set, m_exc_fd_set, &m_max_fd);
        if (resm) {
            throw CurlException(curl_multi_strerror(resm));
        }
        if (m_max_fd < 0)
            m_timeout_ms = 100;
        return GetStatus();
    }
    if (resm) {
        throw CurlException(curl_multi_strerror(resm));
    }

    CURLMsg *msg;
    CURLcode res = static_cast<CURLcode>(-1);
    do {
        int msgq = 0;
        msg = curl_multi_info_read(m_curl_multi.get(), &msgq);
        if (msg && (msg->msg == CURLMSG_DONE)) {
            CURL *easy_handle = msg->easy_handle;
            res = msg->data.result;
            curl_multi_remove_handle(m_curl_multi.get(), easy_handle);
        }
    } while (msg);
    if (res == CURLE_UNSUPPORTED_PROTOCOL) {
        // Most likely a redirect to a non-HTTPS URL, which perform_start
        // forbids.
        throw CurlException(std::string(curl_easy_strerror(res)) +
                            " (only https:// URLs and redirects are allowed)");
    }
    if (res) {
        throw CurlException(curl_easy_strerror(res));
    }

    long status_code;
    res = curl_easy_getinfo(m_curl.get(), CURLINFO_RESPONSE_CODE, &status_code);
    if (res != CURLE_OK) {
        throw CurlException(curl_easy_strerror(res));
    }
    GetStatus status;
    status.m_done = true;
    status.m_status_code = status_code;
    return status;
}

int SimpleCurlGet::perform(const std::string &url, time_t expiry_time) {
    GetStatus status = perform_start(url);
    while (!status.m_done) {
        auto now = time(NULL);
        int timeout_ms = 1000 * (expiry_time - now);
        if (timeout_ms < 0)
            timeout_ms = 0;
        if (m_timeout_ms < timeout_ms)
            timeout_ms = m_timeout_ms;
        struct timeval timeout;
        timeout.tv_sec = timeout_ms / 1000;
        timeout.tv_usec = (timeout_ms % 1000) * 1000;
        // Return value of select is ignored; curl will take care of it.
        select(m_max_fd + 1, m_read_fd_set, m_write_fd_set, m_exc_fd_set,
               &timeout);
        status = perform_continue();
    }
    return status.m_status_code;
}

void SimpleCurlGet::get_data(char *&buffer, size_t &len) {
    buffer = &m_data[0];
    len = m_len;
}

size_t SimpleCurlGet::write_data(void *buffer, size_t size, size_t nmemb,
                                 void *userp) {
    SimpleCurlGet *myself = reinterpret_cast<SimpleCurlGet *>(userp);
    size_t new_data = size * nmemb;
    size_t new_length = myself->m_len + new_data;

    if (myself->m_maxbytes > 0 &&
        (new_length > static_cast<size_t>(myself->m_maxbytes))) {
        return 0;
    }
    if (myself->m_data.size() < new_length) {
        myself->m_data.resize(new_length);
    }
    memcpy(&(myself->m_data[myself->m_len]), buffer, new_data);
    myself->m_len = new_length;
    return new_data;
}

} // namespace internal

} // namespace scitokens

namespace {

void parse_url(const std::string &url, std::string &schema, std::string &netloc,
               std::string &path) {
    const std::string prot_end("://");
    std::string::const_iterator prot_iter =
        std::search(url.begin(), url.end(), prot_end.begin(), prot_end.end());
    schema.reserve(distance(url.begin(), prot_iter));
    std::transform(url.begin(), prot_iter, std::back_inserter(schema),
                   std::function<int(int)>(tolower));
    if (prot_iter == url.end()) {
        throw InvalidIssuerException("Issuer URL missing hostname.");
    }
    std::advance(prot_iter, prot_end.length());
    std::string::const_iterator path_iter =
        std::find(prot_iter, url.end(), '/');
    netloc.reserve(std::distance(prot_iter, path_iter));
    std::transform(prot_iter, path_iter, std::back_inserter(netloc),
                   std::function<int(int)>(tolower));
    std::string::const_iterator query_iter =
        std::find(path_iter, url.end(), '?');
    path.assign(path_iter, query_iter);
}

// Returns true if the URL's scheme is https (compared case-insensitively).
bool is_https_url(const std::string &url) {
    const std::string prefix("https://");
    if (url.size() < prefix.size()) {
        return false;
    }
    for (size_t idx = 0; idx < prefix.size(); idx++) {
        if (std::tolower(static_cast<unsigned char>(url[idx])) != prefix[idx]) {
            return false;
        }
    }
    return true;
}

void get_metadata_endpoint(const std::string &issuer,
                           std::string &openid_metadata,
                           std::string &oauth_metadata) {
    std::string schema, netloc, path;
    parse_url(issuer, schema, netloc, path);
    if (schema != "https") {
        throw InvalidIssuerException("Issuer URL must be HTTPS");
    }
    if (path == "/") {
        path = "";
    }
    std::string new_path = "/.well-known/oauth-authorization-server" + path;
    oauth_metadata = "https://" + netloc + new_path;

    openid_metadata = issuer + "/.well-known/openid-configuration";
}

/*
  "keys": [
    {
      "alg": "RS256",
      "e": "AQAB",
      "kid": "key-rs256",
      "kty": "RSA",
      "n":
"uGDGTLXnqh3mfopjys6sFUBvFl3F4Qt6NEYphq_u_aBhtN1X9NEyb78uB_I1KjciJNGLIQU0ECsJiFx6qV1hR9xE1dPyrS3bU92AVtnBrvzUtTU-aUZAmZQiuAC_rC0-z_TOQr6qJkkUgZtxR9n9op55ZBpRfZD5dzhkW4Dm146vfTKt0D4cIMoMNJS5xQx9nibeB4E8hryZDW_fPeD0XZDcpByNyP0jFDYkxdUtQFvyRpz4WMZ4ejUfvW3gf4LRAfGZJtMnsZ7ZW4RfoQbhiXKMfWeBEjQDiXh0r-KuZLykxhYJtpf7fTnPna753IzMgRMmW3F69iQn2LQN3LoSMw==",
      "use": "sig"
    },
    {
      "alg": "ES256",
      "kid": "key-es356",
      "kty": "EC",
      "use": "sig",
      "x": "ncSCrGTBTXXOhNiAOTwNdPjwRz1hVY4saDNiHQK9Bh4=",
      "y": "sCsFXvx7FAAklwq3CzRCBcghqZOFPB2dKUayS6LY_Lo="
    }
  ]
}
*/
picojson::value::object find_key_id(const picojson::value json,
                                    const std::string &kid) {
    if (!json.is<picojson::object>()) {
        throw JsonException("Top-level JSON is not an object.");
    }
    auto top_obj = json.get<picojson::object>();
    auto iter = top_obj.find("keys");
    if (iter == top_obj.end() || (!iter->second.is<picojson::array>())) {
        throw JsonException("Metadata resource is missing 'keys' array value");
    }
    auto keys_array = iter->second.get<picojson::array>();
    if (kid.empty()) {
        if (keys_array.size() != 1) {
            throw JsonException("Key ID empty but multiple keys published.");
        }
        auto &key = keys_array.at(0);
        return key.get<picojson::object>();
    } else {
        for (auto &key : keys_array) {
            if (!key.is<picojson::object>()) {
                continue;
            }

            auto key_obj = key.get<picojson::object>();
            iter = key_obj.find("kid");
            if (iter == key_obj.end() || (!iter->second.is<std::string>())) {
                continue;
            }

            std::string cur_kid = iter->second.get<std::string>();

            if (cur_kid == kid) {
                return key_obj;
            }
        }
        throw JsonException("Key ID is not published by the issuer.");
    }
}

struct local_base64url : public jwt::alphabet::base64url {
    static const std::string &fill() {
        static std::string fill = "=";
        return fill;
    }
};

// Assuming a padding, decode
std::string b64url_decode_nopadding(const std::string &input) {
    std::string result = input;
    switch (result.size() % 4) {
    case 1:
        result += "="; // fallthrough
    case 2:
        result += "="; // fallthrough
    case 3:
        result += "="; // fallthrough
    default:
        break;
    }
    return jwt::base::decode<local_base64url>(result);
}

// Base64-encode without padding.
std::string b64url_encode_nopadding(const std::string &input) {
    std::string result = jwt::base::encode<local_base64url>(input);
    auto pos = result.find("=");
    return result.substr(0, pos);
}

// Build a PEM public key from an RFC 9964 "AKP" JWK.  The JWK's structure is
// checked before ML-DSA support so that malformed keys are reported the same
// way on every platform.
std::string mldsa_pem_from_jwk(const picojson::value::object &key_obj,
                               const std::string &alg) {
    const mldsa::ParamSet *params = mldsa::find_param_set(alg);
    if (!params) {
        throw UnsupportedKeyException(
            "Issuer is using an unsupported algorithm");
    }
    if (key_obj.find("priv") != key_obj.end()) {
        throw JsonException(
            "AKP public key must not contain the private key (\"priv\")");
    }
    auto iter = key_obj.find("pub");
    if (iter == key_obj.end() || !iter->second.is<std::string>()) {
        throw JsonException("AKP key is missing the \"pub\" value");
    }
    std::string pub_b64 = iter->second.get<std::string>();
    // RFC 9964 JWK members use base64url without padding (RFC 7515,
    // Section 2).  Accept only the canonical encoding: no padding, no
    // non-alphabet characters and no non-zero trailing bits.
    if (pub_b64.find('=') != std::string::npos) {
        throw JsonException("AKP key \"pub\" value is not valid base64url");
    }
    std::string raw_pub;
    try {
        raw_pub = b64url_decode_nopadding(pub_b64);
    } catch (const std::exception &) {
        throw JsonException("AKP key \"pub\" value is not valid base64url");
    }
    if (b64url_encode_nopadding(raw_pub) != pub_b64) {
        throw JsonException("AKP key \"pub\" value is not valid base64url");
    }
    if (raw_pub.size() != params->public_key_len) {
        throw JsonException("AKP key \"pub\" has the wrong length for " + alg);
    }
    if (!mldsa::mldsa_supported(alg)) {
        throw UnsupportedKeyException(mldsa::unsupported_message(alg));
    }
    return mldsa::pem_from_public_bytes(alg, raw_pub);
}

std::string es256_from_coords(const std::string &x_str,
                              const std::string &y_str) {
    auto x_decode = b64url_decode_nopadding(x_str);
    auto y_decode = b64url_decode_nopadding(y_str);
    std::unique_ptr<BIO, decltype(&BIO_free_all)> pubkey_bio(
        BIO_new(BIO_s_mem()), BIO_free_all);
    std::unique_ptr<BIGNUM, decltype(&BN_free)> x_bignum(
        BN_bin2bn(reinterpret_cast<const unsigned char *>(x_decode.c_str()),
                  x_decode.size(), nullptr),
        BN_free);
    std::unique_ptr<BIGNUM, decltype(&BN_free)> y_bignum(
        BN_bin2bn(reinterpret_cast<const unsigned char *>(y_decode.c_str()),
                  y_decode.size(), nullptr),
        BN_free);

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    unsigned char *buf;
    OSSL_PARAM *params;
    std::unique_ptr<EC_GROUP, decltype(&EC_GROUP_free)> ec_group(
        EC_GROUP_new_by_curve_name(EC_NAME), EC_GROUP_free);
    if (!ec_group.get()) {
        throw UnsupportedKeyException("Unable to get OpenSSL EC group");
    }

    std::unique_ptr<EC_POINT, decltype(&EC_POINT_free)> Q_point(
        EC_POINT_new(ec_group.get()), EC_POINT_free);
    if (!Q_point.get()) {
        throw UnsupportedKeyException("Unable to allocate new EC point");
    }

    if (!EC_POINT_set_affine_coordinates(ec_group.get(), Q_point.get(),
                                         x_bignum.get(), y_bignum.get(),
                                         NULL)) {
        throw UnsupportedKeyException("Invalid elliptic curve point in key");
    }

    size_t out_len =
        EC_POINT_point2buf(ec_group.get(), Q_point.get(),
                           POINT_CONVERSION_UNCOMPRESSED, &buf, NULL);
    if (out_len == 0) {
        throw UnsupportedKeyException(
            "Failed to convert EC point to octet base buffer");
    }

    std::unique_ptr<OSSL_PARAM_BLD, decltype(&OSSL_PARAM_BLD_free)> param_build(
        OSSL_PARAM_BLD_new(), OSSL_PARAM_BLD_free);
    if (!param_build.get() ||
        !OSSL_PARAM_BLD_push_utf8_string(param_build.get(), "group",
                                         "prime256v1", 0) ||
        !OSSL_PARAM_BLD_push_octet_string(param_build.get(), "pub", buf,
                                          out_len) ||
        (params = OSSL_PARAM_BLD_to_param(param_build.get())) == NULL) {
        throw UnsupportedKeyException(
            "Failed to build EC public key parameters");
    }

    EVP_PKEY *pkey = NULL;
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ec_ctx(
        EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL), EVP_PKEY_CTX_free);
    if (!ec_ctx.get()) {
        throw UnsupportedKeyException("Failed to set EC PKEY context");
    }

    if (EVP_PKEY_fromdata_init(ec_ctx.get()) <= 0 ||
        EVP_PKEY_fromdata(ec_ctx.get(), &pkey, EVP_PKEY_PUBLIC_KEY, params) <=
            0 ||
        pkey == NULL) {
        throw UnsupportedKeyException("Failed to set the EC public key");
    }

    if (PEM_write_bio_PUBKEY(pubkey_bio.get(), pkey) == 0) {
        throw UnsupportedKeyException("Failed to serialize EC public key");
    }
    EVP_PKEY_free(pkey);
    OSSL_PARAM_free(params);
    OPENSSL_free(buf);
#else
    std::unique_ptr<EC_KEY, decltype(&EC_KEY_free)> ec(
        EC_KEY_new_by_curve_name(EC_NAME), EC_KEY_free);
    if (!ec.get()) {
        throw UnsupportedKeyException(
            "OpenSSL does not support the P-256 curve");
    }

    EC_GROUP *params = (EC_GROUP *)EC_KEY_get0_group(ec.get());
    if (!params) {
        throw UnsupportedKeyException("Unable to get OpenSSL EC group");
    }

    std::unique_ptr<EC_POINT, decltype(&EC_POINT_free)> Q_point(
        EC_POINT_new(params), EC_POINT_free);
    if (!Q_point.get()) {
        throw UnsupportedKeyException("Unable to allocate new EC point");
    }

    if (EC_POINT_set_affine_coordinates_GFp(
            params, Q_point.get(), x_bignum.get(), y_bignum.get(), NULL) != 1) {
        throw UnsupportedKeyException("Invalid elliptic curve point in key");
    }

    if (EC_KEY_set_public_key(ec.get(), Q_point.get()) != 1) {
        throw UnsupportedKeyException("Unable to set the EC public key");
    }

    if (PEM_write_bio_EC_PUBKEY(pubkey_bio.get(), ec.get()) == 0) {
        throw UnsupportedKeyException("Failed to serialize EC public key");
    }
#endif

    char *mem_data;
    size_t mem_len = BIO_get_mem_data(pubkey_bio.get(), &mem_data);
    std::string result = std::string(mem_data, mem_len);
    return result;
}

std::string rs256_from_coords(const std::string &e_str,
                              const std::string &n_str) {
    auto e_decode = b64url_decode_nopadding(e_str);
    auto n_decode = b64url_decode_nopadding(n_str);
    std::unique_ptr<BIO, decltype(&BIO_free_all)> pubkey_bio(
        BIO_new(BIO_s_mem()), BIO_free_all);
    std::unique_ptr<BIGNUM, decltype(&BN_free)> e_bignum(
        BN_bin2bn(reinterpret_cast<const unsigned char *>(e_decode.c_str()),
                  e_decode.size(), nullptr),
        BN_free);
    std::unique_ptr<BIGNUM, decltype(&BN_free)> n_bignum(
        BN_bin2bn(reinterpret_cast<const unsigned char *>(n_decode.c_str()),
                  n_decode.size(), nullptr),
        BN_free);

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    // ========================================
    // OpenSSL 3.x: Use EVP_PKEY API
    // ========================================
    OSSL_PARAM *params;
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> rsa_ctx(
        EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL), EVP_PKEY_CTX_free);
    if (!rsa_ctx.get()) {
        throw UnsupportedKeyException("Failed to set RSA PKEY context");
    }

    std::unique_ptr<OSSL_PARAM_BLD, decltype(&OSSL_PARAM_BLD_free)> param_build(
        OSSL_PARAM_BLD_new(), OSSL_PARAM_BLD_free);
    if (!param_build.get() ||
        !OSSL_PARAM_BLD_push_BN_pad(param_build.get(), "e", e_bignum.get(),
                                    BN_num_bytes(e_bignum.get())) ||
        !OSSL_PARAM_BLD_push_BN_pad(param_build.get(), "n", n_bignum.get(),
                                    BN_num_bytes(n_bignum.get())) ||
        (params = OSSL_PARAM_BLD_to_param(param_build.get())) == NULL) {
        throw UnsupportedKeyException(
            "Failed to build RSA public key parameters");
    }

    EVP_PKEY *pkey = NULL;
    if (EVP_PKEY_fromdata_init(rsa_ctx.get()) <= 0 ||
        EVP_PKEY_fromdata(rsa_ctx.get(), &pkey, EVP_PKEY_PUBLIC_KEY, params) <=
            0 ||
        pkey == NULL) {
        throw UnsupportedKeyException("Failed to set the RSA public key");
    }

    if (PEM_write_bio_PUBKEY(pubkey_bio.get(), pkey) == 0) {
        throw UnsupportedKeyException("Failed to serialize RSA public key");
    }
    EVP_PKEY_free(pkey);
    OSSL_PARAM_free(params);
    // Note: OSSL_PARAM_BLD_push_BN_pad() copied the BIGNUM data, so unique_ptr
    // still owns the original BIGNUMs and will free them automatically

#else
    // ========================================
    // OpenSSL 1.x: Use RSA structure API
    // ========================================
    std::unique_ptr<RSA, decltype(&RSA_free)> rsa(RSA_new(), RSA_free);

#if OPENSSL_VERSION_NUMBER < 0x10100000L || defined(LIBRESSL_VERSION_NUMBER)
    // OpenSSL 1.0.x / LibreSSL: Direct member assignment transfers ownership
    rsa->e = e_bignum.get();
    rsa->n = n_bignum.get();
    rsa->d = nullptr;
#else
    // OpenSSL 1.1.x: RSA_set0_key() transfers ownership
    RSA_set0_key(rsa.get(), n_bignum.get(), e_bignum.get(), nullptr);
#endif

    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> pkey(EVP_PKEY_new(),
                                                             EVP_PKEY_free);
    if (EVP_PKEY_set1_RSA(pkey.get(), rsa.get()) != 1) {
        throw UnsupportedKeyException("Failed to set the public key");
    }

    if (PEM_write_bio_PUBKEY(pubkey_bio.get(), pkey.get()) == 0) {
        throw UnsupportedKeyException("Failed to serialize RSA public key");
    }

    // Release BIGNUMs from unique_ptr - ownership was transferred to RSA
    // structure
    e_bignum.release();
    n_bignum.release();
#endif

    char *mem_data;
    size_t mem_len = BIO_get_mem_data(pubkey_bio.get(), &mem_data);
    std::string result = std::string(mem_data, mem_len);
    return result;
}

/**
 * Normalize path: collapse etc.
 * >>> normalize_path('/a/b///c')
 * '/a/b/c'
 */
std::string normalize_absolute_path(const std::string &path) {
    std::vector<std::string> path_components_filtered;
    std::stringstream path_stream(path);
    std::string component;
    while (std::getline(path_stream, component, '/')) {
        if (component == "..") {
            if (!path_components_filtered.empty()) {
                path_components_filtered.pop_back();
            }
        } else if (!component.empty() && component != ".") {
            path_components_filtered.push_back(component);
        }
    }

    std::stringstream normalized_path;
    for (const auto &normalized_component : path_components_filtered) {
        normalized_path << "/" << normalized_component;
    }

    std::string result = normalized_path.str();
    return result.empty() ? "/" : result;
}

std::string percent_decode_once(const std::string &input, bool &changed) {
    std::string output;
    output.reserve(input.size());
    changed = false;

    auto hex_to_int = [](char value) {
        if (value >= '0' && value <= '9') {
            return value - '0';
        }
        if (value >= 'a' && value <= 'f') {
            return 10 + (value - 'a');
        }
        if (value >= 'A' && value <= 'F') {
            return 10 + (value - 'A');
        }
        return -1;
    };

    for (size_t idx = 0; idx < input.size(); ++idx) {
        if (input[idx] == '%' && idx + 2 < input.size()) {
            int upper = hex_to_int(input[idx + 1]);
            int lower = hex_to_int(input[idx + 2]);
            if (upper >= 0 && lower >= 0) {
                output.push_back(static_cast<char>((upper << 4) | lower));
                changed = true;
                idx += 2;
                continue;
            }
        }
        output.push_back(input[idx]);
    }

    return output;
}

bool normalize_scope_path_strict(const std::string &raw_path,
                                 std::string &normalized_path) {
    constexpr size_t MAX_SCOPE_DECODE_PASSES = 4;

    std::vector<std::string> path_components_filtered;
    std::stringstream path_stream(raw_path);
    std::string raw_component;
    while (std::getline(path_stream, raw_component, '/')) {
        std::string decoded_component = raw_component;
        for (size_t pass = 0; pass < MAX_SCOPE_DECODE_PASSES; ++pass) {
            bool changed = false;
            decoded_component = percent_decode_once(decoded_component, changed);
            if (decoded_component == "..") {
                return false;
            }
            if (!changed) {
                break;
            }
        }

        // If we still have percent-encodings after the allowed decode passes,
        // reject the component to prevent downstream decoders from turning it
        // into a traversal such as ".." later.
        if (decoded_component.find('%') != std::string::npos) {
            return false;
        }

        // Scope paths are attacker-controlled token input and must not gain
        // broader access while being decoded and canonicalized.

        // After decoding, components must not contain path separators or NULs.
        // Otherwise, an encoded slash could be reintroduced as a real path
        // segment (e.g., "foo%2F..%2Fbar" -> "foo/../bar"), or "%00" could
        // produce a NUL that causes later C-string truncation.
        if (decoded_component.find('/') != std::string::npos ||
            decoded_component.find('\\') != std::string::npos ||
            decoded_component.find('\0') != std::string::npos) {
            return false;
        }

        if (decoded_component == "..") {
            return false;
        }
        if (!decoded_component.empty() && decoded_component != ".") {
            path_components_filtered.push_back(decoded_component);
        }
    }

    std::stringstream canonical_path;
    for (const auto &component : path_components_filtered) {
        canonical_path << "/" << component;
    }
    normalized_path = canonical_path.str();
    if (normalized_path.empty()) {
        normalized_path = "/";
    }
    return true;
}

bool path_matches_scope(const std::string &requested_path,
                        const std::string &authorized_path) {
    // Scope matching must respect path segment boundaries so "/john" does not
    // authorize sibling paths such as "/johnathan".
    if (authorized_path == "/") {
        return true;
    }
    if (requested_path == authorized_path) {
        return true;
    }
    return requested_path.size() > authorized_path.size() &&
           requested_path.compare(0, authorized_path.size(), authorized_path) ==
               0 &&
           requested_path[authorized_path.size()] == '/';
}

} // namespace
  //
static std::unordered_map<std::string, jwt::claim>
json_to_claim_map(const picojson::object &json) {
    std::unordered_map<std::string, jwt::claim> m;
    for (const auto &[name, value] : json) {
        m.emplace(name, jwt::claim(value));
    }
    return m; // nvro
}

void SciToken::deserialize(const std::string &data,
                           const std::vector<std::string> allowed_issuers) {
    m_decoded.reset(new jwt::decoded_jwt<jwt::traits::kazuho_picojson>(data));

    scitokens::Validator val;
    val.add_allowed_issuers(allowed_issuers);
    val.set_validate_all_claims_scitokens_1(false);
    val.set_validate_profile(m_deserialize_profile);
    val.verify(*m_decoded);

    // Set all the claims
    m_claims = json_to_claim_map(m_decoded->get_payload_json());

    // Copy over the profile
    m_profile = val.get_profile();
}

std::unique_ptr<SciTokenAsyncStatus>
SciToken::deserialize_start(const std::string &data,
                            const std::vector<std::string> allowed_issuers) {
    m_decoded.reset(new jwt::decoded_jwt<jwt::traits::kazuho_picojson>(data));

    std::unique_ptr<SciTokenAsyncStatus> status(new SciTokenAsyncStatus());
    status->m_validator.reset(new scitokens::Validator());
    status->m_validator->add_allowed_issuers(allowed_issuers);
    status->m_validator->set_validate_all_claims_scitokens_1(false);
    status->m_validator->set_validate_profile(m_deserialize_profile);

    status->m_status = status->m_validator->verify_async(*m_decoded);

    return deserialize_continue(std::move(status));
}

std::unique_ptr<SciTokenAsyncStatus>
SciToken::deserialize_continue(std::unique_ptr<SciTokenAsyncStatus> status) {

    // Check if the status is completed (verification is complete)
    if (status->m_status->m_done) {
        // Set all the claims
        m_claims = json_to_claim_map(m_decoded->get_payload_json());

        // Copy over the profile
        m_profile = status->m_validator->get_profile();
    } else {
        status->m_status = status->m_validator->verify_async_continue(
            std::move(status->m_status));
        if (status->m_status->m_done) {
            // Set all the claims
            m_claims = json_to_claim_map(m_decoded->get_payload_json());

            // Copy over the profile
            m_profile = status->m_validator->get_profile();
        }
    }

    return std::move(status);
}

std::unique_ptr<AsyncStatus>
Validator::get_public_keys_from_web(const std::string &issuer,
                                    unsigned timeout) {
    try {
        std::string openid_metadata, oauth_metadata;
        get_metadata_endpoint(issuer, openid_metadata, oauth_metadata);

        std::unique_ptr<AsyncStatus> status(new AsyncStatus());
        status->m_oauth_metadata_url = oauth_metadata;
        status->m_cget.reset(new internal::SimpleCurlGet(1024 * 1024, timeout));
        auto cget_status = status->m_cget->perform_start(openid_metadata);
        status->m_continue_fetch = true;
        if (!cget_status.m_done) {
            return status;
        }
        return get_public_keys_from_web_continue(std::move(status));
    } catch (const CurlException &e) {
        // Rethrow CURL errors during issuer key fetch as IssuerLookupException
        throw IssuerLookupException(e.what());
    }
}

std::unique_ptr<AsyncStatus> Validator::get_public_keys_from_web_continue(
    std::unique_ptr<AsyncStatus> status) {
    try {
        char *buffer;
        size_t len;

        switch (status->m_state) {

        case AsyncStatus::DOWNLOAD_METADATA: {
            auto cget_status = status->m_cget->perform_continue();
            if (!cget_status.m_done) {
                return std::move(status);
            }
            if (cget_status.m_status_code != 200) {
                if (status->m_oauth_fallback) {
                    throw IssuerLookupException(
                        "Failed to retrieve metadata provider "
                        "information for issuer.");
                } else {
                    status->m_oauth_fallback = true;
                    status->m_cget.reset(new internal::SimpleCurlGet());
                    cget_status = status->m_cget->perform_start(
                        status->m_oauth_metadata_url);
                    if (!cget_status.m_done) {
                        return std::move(status);
                    }
                    return get_public_keys_from_web_continue(std::move(status));
                }
            }
            status->m_cget->get_data(buffer, len);
            std::string metadata(buffer, len);
            picojson::value json_obj;
            auto err = picojson::parse(json_obj, metadata);
            if (!err.empty()) {
                throw JsonException("JSON parse failure when downloading from "
                                    "the metadata URL " +
                                    status->m_cget->get_url() + ": " + err);
            }
            if (!json_obj.is<picojson::object>()) {
                throw JsonException("Metadata resource " +
                                    status->m_cget->get_url() +
                                    " contains "
                                    "improperly-formatted JSON.");
            }
            auto top_obj = json_obj.get<picojson::object>();
            auto iter = top_obj.find("jwks_uri");
            if (iter == top_obj.end() || (!iter->second.is<std::string>())) {
                throw JsonException("Metadata resource " +
                                    status->m_cget->get_url() +
                                    " is missing 'jwks_uri' string value");
            }
            auto jwks_uri = iter->second.get<std::string>();
            if (!is_https_url(jwks_uri)) {
                throw IssuerLookupException(
                    "Metadata resource " + status->m_cget->get_url() +
                    " has a 'jwks_uri' that is not an https:// URL; refusing "
                    "to download the issuer's public keys insecurely");
            }
            status->m_has_metadata = true;
            status->m_state = AsyncStatus::DOWNLOAD_PUBLIC_KEY;
            status->m_cget.reset(new internal::SimpleCurlGet());
            status->m_cget->perform_start(jwks_uri);
            // This should also fall through the next state
        }

        case AsyncStatus::DOWNLOAD_PUBLIC_KEY: {
            auto cget_status = status->m_cget->perform_continue();
            if (!cget_status.m_done) {
                return std::move(status);
            }
            if (cget_status.m_status_code != 200) {
                throw IssuerLookupException(
                    "Failed to retrieve the issuer's key set");
            }

            status->m_cget->get_data(buffer, len);
            auto metadata = std::string(buffer, len);
            picojson::value json_obj;
            auto err = picojson::parse(json_obj, metadata);
            if (!err.empty()) {
                throw JsonException(
                    "JSON parse failure when downloading from the "
                    " public key URL " +
                    status->m_cget->get_url() + ": " + err);
            }
            status->m_cget.reset();

            auto now = std::time(NULL);
            // TODO: take expiration time from the cache-control header in the
            // response.

            int next_update_delta =
                configurer::Configuration::get_next_update_delta();
            int expiry_delta = configurer::Configuration::get_expiry_delta();
            status->m_next_update = now + next_update_delta;
            status->m_expires = now + expiry_delta;
            status->m_keys = json_obj;
            status->m_continue_fetch = false;
            status->m_done = true;
            status->m_state = AsyncStatus::DONE;
        }
        case AsyncStatus::DONE:
            status->m_done = true;

        } // Switch
        return std::move(status);
    } catch (const CurlException &e) {
        // Rethrow CURL errors during issuer key fetch as IssuerLookupException
        // (unless it's already an IssuerLookupException)
        if (dynamic_cast<const IssuerLookupException *>(&e)) {
            throw;
        }
        throw IssuerLookupException(e.what());
    }
}

std::string Validator::get_jwks(const std::string &issuer) {
    auto now = std::time(NULL);
    picojson::value jwks;
    int64_t next_update;
    try {
        if (get_public_keys_from_db(issuer, now, jwks, next_update)) {
            return jwks.serialize();
        }
    } catch (const NegativeCacheHitException &) {
        // Negative cache hit - return empty keys without incrementing counter
        // (counter is incremented elsewhere for validation failures)
        return std::string("{\"keys\": []}");
    }
    return std::string("{\"keys\": []}");
}

bool Validator::refresh_jwks(const std::string &issuer) {
    picojson::value keys;
    std::unique_ptr<scitokens::AsyncStatus> status = get_public_keys_from_web(
        issuer, internal::SimpleCurlGet::extended_timeout);
    while (!status->m_done) {
        status = get_public_keys_from_web_continue(std::move(status));
    }
    return store_public_keys(issuer, status->m_keys, status->m_next_update,
                             status->m_expires);
}

bool Validator::store_jwks(const std::string &issuer,
                           const std::string &jwks_str) {
    picojson::value jwks;
    std::string err = picojson::parse(jwks, jwks_str);
    auto now = std::time(NULL);
    int next_update_delta = configurer::Configuration::get_next_update_delta();
    int expiry_delta = configurer::Configuration::get_expiry_delta();
    int64_t next_update = now + next_update_delta, expires = now + expiry_delta;
    if (!err.empty()) {
        throw JsonException(err);
    }
    return store_public_keys(issuer, jwks, next_update, expires);
}

std::unique_ptr<AsyncStatus>
Validator::get_public_key_pem(const std::string &issuer, const std::string &kid,
                              std::string &public_pem, std::string &algorithm) {

    auto now = std::time(NULL);
    std::unique_ptr<AsyncStatus> result(new AsyncStatus());

    if (get_public_keys_from_db(issuer, now, result->m_keys,
                                result->m_next_update)) {
        std::unique_lock<std::mutex> lock(key_refresh_mutex, std::defer_lock);
        // If refresh is due *and* the key refresh mutex is free, try to update
        if (now > result->m_next_update && lock.try_lock()) {
            // Get a reference to this issuer's statistics
            auto &issuer_stats =
                internal::MonitoringStats::instance().get_issuer_stats(issuer);
            // Record that we're using a stale key (past next_update)
            issuer_stats.inc_stale_key_use();
            try {
                result->m_ignore_error = true;
                result = get_public_keys_from_web(
                    issuer, internal::SimpleCurlGet::default_timeout);
                // Hold refresh mutex in the new result
                result->m_refresh_lock = std::move(lock);
                // Mark that this is a refresh attempt for a known issuer
                result->m_is_refresh = true;
            } catch (std::runtime_error &) {
                result->m_do_store = false;
                // Record failed refresh for known issuer
                issuer_stats.inc_failed_refresh();
                // ignore the exception: we have a valid set of keys already
            }
        } else {
            // Got the keys from the DB, and they are still valid.
            result->m_continue_fetch = false;
            result->m_do_store = false;
            result->m_done = true;
        }
    } else {
        // No keys in the DB, or they are expired, so get them from the web.
        // Record that we had expired keys if the issuer was previously known
        auto &issuer_stats =
            internal::MonitoringStats::instance().get_issuer_stats(issuer);
        issuer_stats.inc_expired_key();

        // Use per-issuer lock to prevent thundering herd for new issuers.
        // Never block on the mutex: the async API can interleave several
        // operations on one thread, and an earlier in-flight AsyncStatus for
        // this issuer may already hold it -- a blocking acquire would
        // deadlock the thread against itself (std::mutex is not recursive).
        auto issuer_mutex = get_issuer_mutex(issuer);
        std::unique_lock<std::mutex> issuer_lock(*issuer_mutex,
                                                 std::try_to_lock);

        if (!issuer_lock.owns_lock()) {
            // Another operation is already fetching this issuer's keys.
            // Return a status that polls the keycache DB (and retries the
            // lock) on each continue call instead of blocking here.
            result->m_waiting_for_issuer = true;
            result->m_continue_fetch = true;
            result->m_issuer_mutex = issuer_mutex;
        }
        // Check again if keys are now in DB (another operation may have
        // fetched them before we acquired the lock)
        else if (get_public_keys_from_db(issuer, now, result->m_keys,
                                         result->m_next_update)) {
            // Keys are now available, use them
            result->m_continue_fetch = false;
            result->m_do_store = false;
            result->m_done = true;
            // Lock released here - no need to hold it
        } else {
            // Still no keys, fetch them from the web
            result = get_public_keys_from_web(
                issuer, internal::SimpleCurlGet::default_timeout);

            // Transfer ownership of the lock to the async status
            // The lock will be held until keys are stored in
            // get_public_key_pem_continue
            result->m_issuer_mutex = issuer_mutex;
            result->m_issuer_lock = std::move(issuer_lock);
        }
    }
    result->m_issuer = issuer;
    result->m_kid = kid;

    // Always call the continue because it formats the public_pem and algorithm
    return get_public_key_pem_continue(std::move(result), public_pem,
                                       algorithm);
}

std::unique_ptr<AsyncStatus>
Validator::get_public_key_pem_continue(std::unique_ptr<AsyncStatus> status,
                                       std::string &public_pem,
                                       std::string &algorithm) {

    if (status->m_waiting_for_issuer) {
        // Another operation held this issuer's fetch lock when we started.
        // See if it has stored keys in the meantime; a negative-cache entry
        // (the other fetch failed) propagates as an exception here.
        auto now = std::time(NULL);
        if (get_public_keys_from_db(status->m_issuer, now, status->m_keys,
                                    status->m_next_update)) {
            status->m_waiting_for_issuer = false;
            status->m_continue_fetch = false;
            status->m_do_store = false;
            // Fall through to the key-extraction code below.
        } else {
            // No keys yet: try to take over the fetch in case the other
            // operation failed or was abandoned without storing anything.
            std::unique_lock<std::mutex> issuer_lock(*status->m_issuer_mutex,
                                                     std::try_to_lock);
            if (!issuer_lock.owns_lock()) {
                // Still fetching; poll again on the next continue call.
                return std::move(status);
            }
            std::string issuer = status->m_issuer;
            std::string kid = status->m_kid;
            auto issuer_mutex = status->m_issuer_mutex;
            status = get_public_keys_from_web(
                issuer, internal::SimpleCurlGet::default_timeout);
            status->m_issuer = issuer;
            status->m_kid = kid;
            status->m_issuer_mutex = issuer_mutex;
            status->m_issuer_lock = std::move(issuer_lock);
            // Fall through: the m_continue_fetch block below drives the
            // download exactly as for a first-attempt fetch.
        }
    }

    if (status->m_continue_fetch) {
        // Save issuer and lock info before potentially moving status
        std::string issuer = status->m_issuer;
        auto issuer_mutex = status->m_issuer_mutex;
        std::unique_lock<std::mutex> issuer_lock(
            std::move(status->m_issuer_lock));

        try {
            status = get_public_keys_from_web_continue(std::move(status));
            if (status->m_continue_fetch) {
                // Restore the lock to status before returning
                status->m_issuer_mutex = issuer_mutex;
                status->m_issuer_lock = std::move(issuer_lock);
                return std::move(status);
            }
            // Success - restore the lock to status for later release
            status->m_issuer_mutex = issuer_mutex;
            status->m_issuer_lock = std::move(issuer_lock);
        } catch (...) {
            // Web fetch failed - store empty keys as negative cache entry
            // This prevents thundering herd on repeated failed lookups
            if (issuer_lock.owns_lock()) {
                // Store empty keys with short TTL for negative caching
                auto now = std::time(NULL);
                int negative_cache_ttl =
                    configurer::Configuration::get_next_update_delta();
                picojson::value empty_keys;
                picojson::object keys_obj;
                keys_obj["keys"] = picojson::value(picojson::array());
                empty_keys = picojson::value(keys_obj);
                try {
                    store_public_keys(issuer, empty_keys,
                                      now + negative_cache_ttl,
                                      now + negative_cache_ttl);
                } catch (const std::exception &) {
                    // Ignore standard cache write errors during cleanup to
                    // avoid masking the original exception
                }
                issuer_lock.unlock();
            }
            throw; // Re-throw the original exception
        }
    }
    if (status->m_do_store) {
        // Async web fetch completed successfully - record monitoring
        // This counts both initial fetches and refreshes
        auto &issuer_stats =
            internal::MonitoringStats::instance().get_issuer_stats(
                status->m_issuer);
        issuer_stats.inc_successful_key_lookup();
        store_public_keys(status->m_issuer, status->m_keys,
                          status->m_next_update, status->m_expires);
        // Release the per-issuer lock now that keys are stored
        // Other threads waiting on this issuer can now proceed
        if (status->m_issuer_lock.owns_lock()) {
            status->m_issuer_lock.unlock();
        }
    }
    status->m_done = true;

    auto key_obj = find_key_id(status->m_keys, status->m_kid);

    auto iter = key_obj.find("alg");
    std::string alg;
    if (iter == key_obj.end() || (!iter->second.is<std::string>())) {
        auto iter2 = key_obj.find("kty");
        if (iter2 == key_obj.end() || !iter2->second.is<std::string>()) {
            throw JsonException("Key is missing key type");
        } else {
            auto kty = iter2->second.get<std::string>();
            if (kty == "RSA") {
                alg = "RS256";
            } else if (kty == "AKP") {
                // RFC 9964: the parameter set must never be inferred.
                throw JsonException("AKP keys must include \"alg\" (RFC 9964)");
            } else if (kty == "EC") {
                auto iter3 = key_obj.find("crv");
                if (iter3 == key_obj.end() ||
                    !iter3->second.is<std::string>()) {
                    throw JsonException("EC key is missing curve name");
                }
                auto crv = iter3->second.get<std::string>();
                if (crv == "P-256") {
                    alg = "ES256";
                } else {
                    throw JsonException("Unsupported EC curve in public key");
                }
            } else {
                throw JsonException("Unknown public key type");
            }
        }
    } else {
        alg = iter->second.get<std::string>();
    }
    const bool is_mldsa = mldsa::is_mldsa_alg(alg);
    if (alg != "RS256" and alg != "ES256" and !is_mldsa) {
        throw UnsupportedKeyException(
            "Issuer is using an unsupported algorithm");
    }
    {
        // An AKP key must be used with an ML-DSA algorithm and vice versa.
        auto kty_iter = key_obj.find("kty");
        bool is_akp = kty_iter != key_obj.end() &&
                      kty_iter->second.is<std::string>() &&
                      kty_iter->second.get<std::string>() == "AKP";
        if (is_akp && !is_mldsa) {
            throw JsonException("AKP key has a non-ML-DSA algorithm: " + alg);
        }
        if (is_mldsa && !is_akp) {
            throw JsonException("Key with algorithm " + alg +
                                " must have key type \"AKP\"");
        }
    }
    std::string pem;

    if (is_mldsa) {
        pem = mldsa_pem_from_jwk(key_obj, alg);
    } else if (alg == "ES256") {
        iter = key_obj.find("x");
        if (iter == key_obj.end() || (!iter->second.is<std::string>())) {
            throw JsonException("Elliptic curve is missing x-coordinate");
        }
        auto x = iter->second.get<std::string>();
        iter = key_obj.find("y");
        if (iter == key_obj.end() || (!iter->second.is<std::string>())) {
            throw JsonException("Elliptic curve is missing y-coordinate");
        }
        auto y = iter->second.get<std::string>();
        pem = es256_from_coords(x, y);
    } else {
        iter = key_obj.find("e");
        if (iter == key_obj.end() || (!iter->second.is<std::string>())) {
            throw JsonException("Public key is missing exponent");
        }
        auto e = iter->second.get<std::string>();
        iter = key_obj.find("n");
        if (iter == key_obj.end() || (!iter->second.is<std::string>())) {
            throw JsonException("Public key is missing n-value");
        }
        auto n = iter->second.get<std::string>();
        pem = rs256_from_coords(e, n);
    }

    public_pem = pem;
    algorithm = alg;

    return std::move(status);
}

bool scitokens::Validator::store_public_ec_key(const std::string &issuer,
                                               const std::string &keyid,
                                               const std::string &public_key) {
    std::unique_ptr<BIO, decltype(&BIO_free_all)> pubkey_bio(
        BIO_new(BIO_s_mem()), BIO_free_all);
    if ((size_t)BIO_write(pubkey_bio.get(), public_key.data(),
                          public_key.size()) != public_key.size()) {
        return false;
    }

    std::unique_ptr<BIGNUM, decltype(&BN_free)> x_bignum(BN_new(), BN_free);
    std::unique_ptr<BIGNUM, decltype(&BN_free)> y_bignum(BN_new(), BN_free);

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> pkey(
        PEM_read_bio_PUBKEY(pubkey_bio.get(), nullptr, nullptr, nullptr),
        EVP_PKEY_free);
    if (!pkey.get()) {
        return false;
    }

    std::unique_ptr<EC_GROUP, decltype(&EC_GROUP_free)> ec_group(
        EC_GROUP_new_by_curve_name(EC_NAME), EC_GROUP_free);
    if (!ec_group.get()) {
        throw UnsupportedKeyException("Unable to get OpenSSL EC group");
    }

    std::unique_ptr<EC_POINT, decltype(&EC_POINT_free)> q_point(
        EC_POINT_new(ec_group.get()), EC_POINT_free);
    if (!q_point.get()) {
        throw UnsupportedKeyException("Unable to get OpenSSL EC point");
    }

    OSSL_PARAM *params;
    if (!EVP_PKEY_todata(pkey.get(), EVP_PKEY_PUBLIC_KEY, &params)) {
        throw UnsupportedKeyException(
            "Unable to get OpenSSL public key parameters");
    }

    const void *buf = NULL;
    size_t buf_len;
    OSSL_PARAM *p = OSSL_PARAM_locate(params, "pub");
    if (!p || !OSSL_PARAM_get_octet_string_ptr(p, &buf, &buf_len) ||
        !EC_POINT_oct2point(ec_group.get(), q_point.get(),
                            static_cast<const unsigned char *>(buf), buf_len,
                            nullptr)) {
        throw UnsupportedKeyException(
            "Failed to to set OpenSSL EC point with public key information");
    }

    if (!EC_POINT_get_affine_coordinates(ec_group.get(), q_point.get(),
                                         x_bignum.get(), y_bignum.get(),
                                         NULL)) {
        throw UnsupportedKeyException(
            "Unable to get OpenSSL affine coordinates");
    }

    OSSL_PARAM_free(params);
#else
    std::unique_ptr<EC_KEY, decltype(&EC_KEY_free)> pkey(
        PEM_read_bio_EC_PUBKEY(pubkey_bio.get(), nullptr, nullptr, nullptr),
        EC_KEY_free);
    if (!pkey) {
        return false;
    }

    EC_GROUP *params = (EC_GROUP *)EC_KEY_get0_group(pkey.get());
    if (!params) {
        throw UnsupportedKeyException("Unable to get OpenSSL EC group");
    }

    const EC_POINT *point = EC_KEY_get0_public_key(pkey.get());
    if (!point) {
        throw UnsupportedKeyException("Unable to get OpenSSL EC point");
    }

    if (!EC_POINT_get_affine_coordinates_GFp(params, point, x_bignum.get(),
                                             y_bignum.get(), nullptr)) {
        throw UnsupportedKeyException(
            "Unable to get OpenSSL affine coordinates");
    }
#endif

    auto x_num = BN_num_bytes(x_bignum.get());
    auto y_num = BN_num_bytes(y_bignum.get());
    std::vector<unsigned char> x_bin;
    x_bin.resize(x_num);
    std::vector<unsigned char> y_bin;
    y_bin.resize(y_num);
    BN_bn2bin(x_bignum.get(), &x_bin[0]);
    BN_bn2bin(y_bignum.get(), &y_bin[0]);
    std::string x_str(reinterpret_cast<char *>(&x_bin[0]), x_num);
    std::string y_str(reinterpret_cast<char *>(&y_bin[0]), y_num);

    picojson::object key_obj;
    key_obj["alg"] = picojson::value("ES256");
    key_obj["kid"] = picojson::value(keyid);
    key_obj["use"] = picojson::value("sig");
    key_obj["kty"] = picojson::value("EC");
    key_obj["x"] = picojson::value(b64url_encode_nopadding(x_str));
    key_obj["y"] = picojson::value(b64url_encode_nopadding(y_str));
    std::vector<picojson::value> key_list;
    key_list.emplace_back(key_obj);

    picojson::object top_obj;
    top_obj["keys"] = picojson::value(key_list);

    picojson::value top_value(top_obj);

    auto now = std::time(NULL);
    int next_update_delta = configurer::Configuration::get_next_update_delta();
    int expiry_delta = configurer::Configuration::get_expiry_delta();
    return store_public_keys(issuer, top_value, now + next_update_delta,
                             now + expiry_delta);
}

bool scitokens::Enforcer::scope_validator(const jwt::claim &claim,
                                          void *myself) {
    auto me = reinterpret_cast<scitokens::Enforcer *>(myself);
    if (claim.get_type() != jwt::json::type::string) {
        return false;
    }
    std::string scope = claim.as_string();
    std::string requested_path = normalize_absolute_path(me->m_test_path);
    auto scope_iter = scope.begin();
    // std::cout << "Comparing scope " << scope << " against test accesses " <<
    // me->m_test_authz << ":" << requested_path << std::endl;
    bool compat_modify = false, compat_create = false, compat_cancel = false;
    while (scope_iter != scope.end()) {
        while (*scope_iter == ' ') {
            scope_iter++;
        }
        auto next_scope_iter = std::find(scope_iter, scope.end(), ' ');
        std::string full_authz;
        full_authz.reserve(std::distance(scope_iter, next_scope_iter));
        full_authz.assign(scope_iter, next_scope_iter);
        auto sep_iter = full_authz.find(':');
        std::string authz = full_authz.substr(0, sep_iter);
        std::string path;
        if (sep_iter == std::string::npos) {
            path = "/";
        } else {
            path = full_authz.substr((++sep_iter));
        }
        if (!normalize_scope_path_strict(path, path)) {
            return false;
        }

        // If we are in compatibility mode and this is a WLCG token, then
        // translate the authorization names to utilize the SciToken-style
        // names.
        std::string alt_authz;
        if (me->m_validate_profile == SciToken::Profile::COMPAT &&
            me->m_validator.get_profile() == SciToken::Profile::WLCG_1_0) {
            if (authz == "storage.read") {
                authz = "read";
            } else if (authz == "storage.create") {
                authz = "write";
                alt_authz = "create";
            } else if (authz == "storage.modify") {
                authz = "write";
                alt_authz = "modify";
            } else if (authz == "compute.read") {
                authz = "condor";
                path = "/READ";
            } else if (authz == "compute.modify") {
                compat_modify = true;
            } else if (authz == "compute.create") {
                compat_create = true;
            } else if (authz == "compute.cancel") {
                compat_cancel = true;
            }
        }

        if (me->m_test_authz.empty()) {
            me->m_gen_acls.emplace_back(authz, path);
            if (!alt_authz.empty())
                me->m_gen_acls.emplace_back(alt_authz, path);
        } else if (((me->m_test_authz == authz) ||
                    (!alt_authz.empty() && (me->m_test_authz == alt_authz))) &&
                   path_matches_scope(requested_path, path)) {
            return true;
        }

        scope_iter = next_scope_iter;
    }

    // Compatibility mode: the combination on compute modify, create, and cancel
    // mode are equivalent to the condor:/WRITE authorization.
    if (compat_modify && compat_create && compat_cancel) {
        if (me->m_test_authz.empty()) {
            me->m_gen_acls.emplace_back("condor", "/WRITE");
        } else if ((me->m_test_authz == "condor") &&
                   path_matches_scope(requested_path, "/WRITE")) {
            return true;
        }
    }

    return me->m_test_authz.empty();
}

// Configuration class functions
std::pair<bool, std::string>
configurer::Configuration::set_cache_home(const std::string dir_path) {
    // If setting to "", then we should treat as though it is unsetting the
    // config
    if (dir_path.length() == 0) { // User is configuring to empty string
        std::lock_guard<std::mutex> lock(get_cache_home_mutex());
        get_cache_home_string() = dir_path;
        get_cache_home_set().store(false, std::memory_order_relaxed);
        return std::make_pair(true, "");
    }

    std::vector<std::string> path_components =
        path_split(dir_path); // cleans any extraneous /'s
    std::string cleaned_dir_path;
    for (const auto &component :
         path_components) { // add the / back to the path components
        cleaned_dir_path += "/" + component;
    }

    // Check that the cache_home exists, and if not try to create it
    auto rp = mkdir_and_parents_if_needed(
        cleaned_dir_path); // Structured bindings not introduced until cpp 17
    if (!rp.first) {       //
        std::string err_prefix{
            "An issue was encountered with the provided cache home path: "};
        return std::make_pair(false, err_prefix + rp.second);
    }

    // Now it exists and we can write to it, set the value and let
    // scitokens_cache handle the rest
    {
        std::lock_guard<std::mutex> lock(get_cache_home_mutex());
        get_cache_home_string() = cleaned_dir_path;
        get_cache_home_set().store(true, std::memory_order_relaxed);
    }
    return std::make_pair(true, "");
}

void configurer::Configuration::set_tls_ca_file(const std::string ca_file) {
    std::lock_guard<std::mutex> lock(get_tls_ca_file_mutex());
    get_tls_ca_file_string() = ca_file;
    get_tls_ca_file_set().store(!ca_file.empty(), std::memory_order_relaxed);
}

std::string configurer::Configuration::get_cache_home() {
    // Fast path: check if the value has been set
    if (!get_cache_home_set().load(std::memory_order_relaxed)) {
        return "";
    }
    // Slow path: acquire lock and read the value
    std::lock_guard<std::mutex> lock(get_cache_home_mutex());
    return get_cache_home_string();
}

std::string configurer::Configuration::get_tls_ca_file() {
    // Fast path: check if the value has been set
    if (!get_tls_ca_file_set().load(std::memory_order_relaxed)) {
        return "";
    }
    // Slow path: acquire lock and read the value
    std::lock_guard<std::mutex> lock(get_tls_ca_file_mutex());
    return get_tls_ca_file_string();
}

// bool configurer::Configuration::check_dir(const std::string dir_path) {
//     struct stat info;
//     return stat(dir_path.c_str(), &info) == 0 && (info.st_mode & S_IFDIR);
// }

std::pair<bool, std::string>
configurer::Configuration::mkdir_and_parents_if_needed(
    const std::string dir_path) {
    // SciTokens-cpp already makes assumptions about using Linux file paths,
    // so making that assumption here as well.

    // Using these perms because that's what the actual cache file uses in
    // scitokens_cache
    mode_t mode = 0700; // Maybe these permissions should be configurable?

    int result;
    std::string currentLevel;
    std::vector<std::string> path_components = path_split(dir_path);
    for (const auto &component : path_components) {
        currentLevel += "/" + component;
        result = mkdir(currentLevel.c_str(), mode);
        if ((result < 0) && errno != EEXIST) {
            std::string err_prefix{"There was an error while creating/checking "
                                   "the directory: mkdir error: "};
            return std::make_pair(false, err_prefix + strerror(errno));
        }
    }

    return std::make_pair(true, "");
}

std::vector<std::string>
configurer::Configuration::path_split(std::string path) {
    std::vector<std::string> path_components;
    std::stringstream ss(path);
    std::string component;

    while (std::getline(ss, component, '/')) {
        if (!component.empty()) {
            path_components.push_back(component);
        }
    }

    if (path_components[0] == "") {
        path_components.erase(path_components.begin());
    }
    return path_components;
}

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <cstdlib>
#include <exception>
#include <stdexcept>
#include <string.h>
#include <sys/stat.h>

#include "scitokens.h"
#include "scitokens_internal.h"

/**
 * GLOBALS
 */

// These are kept for backwards compatibility but are now handled by
// construct-on-first-use in the Configuration class accessor functions
// See scitokens_internal.h for the new implementation
std::atomic_int configurer::Configuration::m_next_update_delta{0};
std::atomic_int configurer::Configuration::m_expiry_delta{0};
std::shared_ptr<std::string> configurer::Configuration::m_cache_home;
std::shared_ptr<std::string> configurer::Configuration::m_tls_ca_file;

namespace {

// Helper function to convert string to lowercase
std::string to_lowercase(const std::string &str) {
    std::string result = str;
    std::transform(result.begin(), result.end(), result.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    return result;
}

// Load configuration from environment variables on library initialization
void load_config_from_environment() {
    // List of known configuration keys with their types and corresponding env
    // var names
    struct ConfigMapping {
        const char *config_key;
        const char *env_var_suffix; // After SCITOKEN_CONFIG_
        bool is_int;
    };

    const std::array<ConfigMapping, 9> known_configs = {
        {{"keycache.update_interval_s", "KEYCACHE_UPDATE_INTERVAL_S", true},
         {"keycache.expiration_interval_s", "KEYCACHE_EXPIRATION_INTERVAL_S",
          true},
         {"keycache.cache_home", "KEYCACHE_CACHE_HOME", false},
         {"keycache.allow_in_memory", "KEYCACHE_ALLOW_IN_MEMORY", false},
         {"tls.ca_file", "TLS_CA_FILE", false},
         {"monitoring.file", "MONITORING_FILE", false},
         {"monitoring.file_interval_s", "MONITORING_FILE_INTERVAL_S", true},
         {"keycache.refresh_interval_ms", "KEYCACHE_REFRESH_INTERVAL_MS", true},
         {"keycache.refresh_threshold_ms", "KEYCACHE_REFRESH_THRESHOLD_MS",
          true}}};

    const char *prefix = "SCITOKEN_CONFIG_";

    // Check each known configuration
    for (const auto &config : known_configs) {
        // Build the full environment variable name
        std::string env_var = prefix + std::string(config.env_var_suffix);

        // Also try case variations (uppercase, lowercase, mixed)
        const char *env_value = std::getenv(env_var.c_str());
        if (!env_value) {
            // Try with lowercase
            std::string env_var_lower = to_lowercase(env_var);
            env_value = std::getenv(env_var_lower.c_str());
        }

        if (!env_value) {
            continue; // Not set in environment
        }

        char *err_msg = nullptr;
        if (config.is_int) {
            try {
                int value = std::stoi(env_value);
                scitoken_config_set_int(config.config_key, value, &err_msg);
            } catch (const std::invalid_argument &) {
                // Silently ignore invalid integer format during initialization
            } catch (const std::out_of_range &) {
                // Silently ignore out-of-range values during initialization
            }
        } else {
            scitoken_config_set_str(config.config_key, env_value, &err_msg);
        }

        // Free error message if any (we ignore errors during initialization)
        if (err_msg) {
            free(err_msg);
        }
    }
}

// Use constructor attribute to run on library load
__attribute__((constructor)) void init_scitokens_config() {
    load_config_from_environment();
}

} // anonymous namespace

// Monitoring file config (empty string means disabled)
// Protected by mutex; atomic flag for fast-path check
std::string configurer::Configuration::m_monitoring_file;
std::mutex configurer::Configuration::m_monitoring_file_mutex;
std::atomic<bool> configurer::Configuration::m_monitoring_file_configured{
    false};
std::atomic_int configurer::Configuration::m_monitoring_file_interval{60};

void configurer::Configuration::set_monitoring_file(const std::string &path) {
    std::lock_guard<std::mutex> lock(m_monitoring_file_mutex);
    m_monitoring_file = path;
    // Update the atomic flag after setting the string
    m_monitoring_file_configured.store(!path.empty(),
                                       std::memory_order_release);
}

std::string configurer::Configuration::get_monitoring_file() {
    std::lock_guard<std::mutex> lock(m_monitoring_file_mutex);
    return m_monitoring_file;
}

void configurer::Configuration::set_monitoring_file_interval(int seconds) {
    m_monitoring_file_interval = seconds;
}

int configurer::Configuration::get_monitoring_file_interval() {
    return m_monitoring_file_interval;
}

// Background refresh config
std::atomic_bool configurer::Configuration::m_background_refresh_enabled{false};
std::atomic_bool configurer::Configuration::m_allow_in_memory{false};
std::atomic_int configurer::Configuration::m_refresh_interval_ms{
    60000}; // 60 seconds
std::atomic_int configurer::Configuration::m_refresh_threshold_ms{
    600000}; // 10 minutes

SciTokenKey scitoken_key_create(const char *key_id, const char *alg,
                                const char *public_contents,
                                const char *private_contents, char **err_msg) {
    if (key_id == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Key ID cannot be NULL.");
        }
        return nullptr;
    }
    if (alg == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Algorithm cannot be NULL.");
        }
        return nullptr;
    }
    if (public_contents == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Public key contents cannot be NULL.");
        }
        return nullptr;
    }
    if (private_contents == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Private key contents cannot be NULL.");
        }
        return nullptr;
    }
    // ML-DSA keys are validated up front so that an unsupported platform or
    // a key that does not match the algorithm name is reported here rather
    // than when the token is serialized.  RS256/ES256 are not checked here.
    if (scitokens::mldsa::is_mldsa_alg(alg)) {
        std::string check_err;
        if (!scitokens::mldsa::check_signing_key(alg, public_contents,
                                                 private_contents, check_err)) {
            if (err_msg) {
                *err_msg = strdup(check_err.c_str());
            }
            return nullptr;
        }
    }
    return new scitokens::SciTokenKey(key_id, alg, public_contents,
                                      private_contents);
}

void scitoken_key_destroy(SciTokenKey token) {
    scitokens::SciTokenKey *real_token =
        reinterpret_cast<scitokens::SciTokenKey *>(token);
    delete real_token;
}

SciToken scitoken_create(SciTokenKey private_key) {
    scitokens::SciTokenKey *key =
        reinterpret_cast<scitokens::SciTokenKey *>(private_key);
    if (key == nullptr) {
        // A key is only needed for signing; tokens used for deserialization
        // may be created without one.  (Dereferencing the null handle here
        // was previously undefined behavior.)
        scitokens::SciTokenKey empty_key;
        return new scitokens::SciToken(empty_key);
    }
    return new scitokens::SciToken(*key);
}

void scitoken_destroy(SciToken token) {
    scitokens::SciToken *real_token =
        reinterpret_cast<scitokens::SciToken *>(token);
    delete real_token;
}

int scitoken_set_claim_string(SciToken token, const char *key,
                              const char *value, char **err_msg) {
    scitokens::SciToken *real_token =
        reinterpret_cast<scitokens::SciToken *>(token);
    if (real_token == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Token passed is not initialized.");
        }
        return -1;
    }
    if (key == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Claim key passed is not initialized.");
        }
        return -1;
    }
    if (value == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Claim value passed is not initialized.");
        }
        return -1;
    }
    try {
        real_token->set_claim(key, jwt::claim(std::string(value)));
    } catch (std::exception &exc) {
        if (err_msg) {
            *err_msg = strdup(exc.what());
        }
        return -1;
    }
    return 0;
}

void scitoken_set_serialize_profile(SciToken token, SciTokenProfile profile) {
    scitoken_set_serialize_mode(token, profile);
}

void scitoken_set_serialize_mode(SciToken token, SciTokenProfile profile) {
    scitokens::SciToken *real_token =
        reinterpret_cast<scitokens::SciToken *>(token);
    if (real_token == nullptr) {
        return;
    }

    real_token->set_serialize_mode(
        static_cast<scitokens::SciToken::Profile>(profile));
}

void scitoken_set_deserialize_profile(SciToken token, SciTokenProfile profile) {
    scitokens::SciToken *real_token =
        reinterpret_cast<scitokens::SciToken *>(token);
    if (real_token == nullptr) {
        return;
    }

    real_token->set_deserialize_mode(
        static_cast<scitokens::SciToken::Profile>(profile));
}

int scitoken_get_claim_string(const SciToken token, const char *key,
                              char **value, char **err_msg) {
    scitokens::SciToken *real_token =
        reinterpret_cast<scitokens::SciToken *>(token);
    if (real_token == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Token passed is not initialized.");
        }
        return -1;
    }
    if (key == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Claim key passed is not initialized.");
        }
        return -1;
    }
    if (value == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Output value pointer may not be null.");
        }
        return -1;
    }
    std::string claim_str;
    try {
        claim_str = real_token->get_claim_string(key);
    } catch (std::exception &exc) {
        if (err_msg) {
            *err_msg = strdup(exc.what());
        }
        return -1;
    }
    *value = strdup(claim_str.c_str());
    return 0;
}

int scitoken_set_claim_string_list(const SciToken token, const char *key,
                                   const char **value, char **err_msg) {
    auto real_token = reinterpret_cast<scitokens::SciToken *>(token);
    if (real_token == nullptr) {
        if (err_msg)
            *err_msg = strdup(
                "NULL scitoken passed to scitoken_get_claim_string_list");
        return -1;
    }
    std::vector<std::string> claim_list;
    int idx = 0;
    while (value[idx++]) {
    }
    claim_list.reserve(idx);

    idx = 0;
    while (value[idx++]) {
        claim_list.emplace_back(value[idx - 1]);
    }
    real_token->set_claim_list(key, claim_list);

    return 0;
}

int scitoken_get_claim_string_list(const SciToken token, const char *key,
                                   char ***value, char **err_msg) {
    auto real_token = reinterpret_cast<scitokens::SciToken *>(token);
    if (real_token == nullptr) {
        if (err_msg)
            *err_msg = strdup(
                "NULL scitoken passed to scitoken_get_claim_string_list");
        return -1;
    }
    std::vector<std::string> claim_list;
    try {
        claim_list = real_token->get_claim_list(key);
    } catch (std::exception &exc) {
        if (err_msg) {
            *err_msg = strdup(exc.what());
        }
        return -1;
    }
    // calloc null-initializes every slot, so a partially-filled list is
    // always terminated and safe to hand to scitoken_free_string_list.
    auto claim_list_c =
        static_cast<char **>(calloc(claim_list.size() + 1, sizeof(char *)));
    if (claim_list_c == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Failed to allocate string list");
        }
        return -1;
    }
    int idx = 0;
    for (const auto &entry : claim_list) {
        claim_list_c[idx] = strdup(entry.c_str());
        if (!claim_list_c[idx]) {
            scitoken_free_string_list(claim_list_c);
            if (err_msg) {
                *err_msg =
                    strdup("Failed to create a copy of string entry in list");
            }
            return -1;
        }
        idx++;
    }
    *value = claim_list_c;
    return 0;
}

void scitoken_free_string_list(char **value) {
    if (value == nullptr) {
        return;
    }
    // Note: the previous do/while formulation read value[idx] after the
    // terminating nullptr on an empty list (heap out-of-bounds read).
    for (int idx = 0; value[idx]; idx++) {
        free(value[idx]);
    }
    free(value);
}

int scitoken_get_expiration(const SciToken token, long long *expiry,
                            char **err_msg) {
    if (!token) {
        if (err_msg) {
            *err_msg = strdup("Token cannot be NULL");
        }
        return -1;
    }
    if (!expiry) {
        if (err_msg) {
            *err_msg = strdup("Expiry output parameter cannot be NULL");
        }
        return -1;
    }
    scitokens::SciToken *real_token =
        reinterpret_cast<scitokens::SciToken *>(token);
    if (!real_token->has_claim("exp")) {
        *expiry = -1;
        return 0;
    }

    long long result;
    try {
        auto claim_value = real_token->get_claim("exp").to_json();
        if (claim_value.is<int64_t>()) {
            // Integer value
            result = claim_value.get<int64_t>();
        } else if (claim_value.is<double>()) {
            // Float value - convert to integer (truncate)
            // Float value - convert to integer using std::floor().
            // This ensures expiration is not extended by fractional seconds.
            result =
                static_cast<long long>(std::floor(claim_value.get<double>()));
        } else {
            if (err_msg) {
                *err_msg =
                    strdup("'exp' claim must be a number (integer or float)");
            }
            return -1;
        }
    } catch (std::exception &exc) {
        if (err_msg) {
            *err_msg = strdup(exc.what());
        }
        return -1;
    }
    *expiry = result;
    return 0;
}

void scitoken_set_lifetime(SciToken token, int lifetime) {
    if (token == nullptr) {
        return;
    }
    scitokens::SciToken *real_token =
        reinterpret_cast<scitokens::SciToken *>(token);
    real_token->set_lifetime(lifetime);
}

int scitoken_serialize(const SciToken token, char **value, char **err_msg) {
    if (value == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Output variable not provided");
        }
        return -1;
    }
    scitokens::SciToken *real_token =
        reinterpret_cast<scitokens::SciToken *>(token);
    try {
        std::string serialized = real_token->serialize();
        *value = strdup(serialized.c_str());
    } catch (std::exception &exc) {
        if (err_msg) {
            *err_msg = strdup(exc.what());
        }
        return -1;
    }
    return 0;
}

int scitoken_deserialize(const char *value, SciToken *token,
                         char const *const *allowed_issuers, char **err_msg) {
    if (value == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Token may not be NULL");
        }
        return -1;
    }
    if (token == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Output token not provided");
        }
        return -1;
    }

    scitokens::SciTokenKey key;
    scitokens::SciToken *real_token = new scitokens::SciToken(key);

    int retval =
        scitoken_deserialize_v2(value, reinterpret_cast<SciToken>(real_token),
                                allowed_issuers, err_msg);
    if (retval) {
        delete real_token;
    } else {
        *token = real_token;
    }
    return retval;
}

int scitoken_deserialize_v2(const char *value, SciToken token,
                            char const *const *allowed_issuers,
                            char **err_msg) {
    scitokens::SciToken *real_token =
        reinterpret_cast<scitokens::SciToken *>(token);

    std::vector<std::string> allowed_issuers_vec;
    if (allowed_issuers != nullptr) {
        for (int idx = 0; allowed_issuers[idx]; idx++) {
            allowed_issuers_vec.push_back(allowed_issuers[idx]);
        }
    }

    try {
        real_token->deserialize(value, allowed_issuers_vec);
    } catch (std::exception &exc) {
        if (err_msg) {
            *err_msg = strdup(exc.what());
        }
        return -1;
    }
    return 0;
}

int scitoken_deserialize_start(const char *value, SciToken *token,
                               char const *const *allowed_issuers,
                               SciTokenStatus *status_out, char **err_msg) {
    if (value == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Token may not be NULL");
        }
        return -1;
    }
    if (token == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Output token not provided");
        }
        return -1;
    }

    scitokens::SciTokenKey key;
    scitokens::SciToken *real_token = new scitokens::SciToken(key);

    std::vector<std::string> allowed_issuers_vec;
    if (allowed_issuers != nullptr) {
        for (int idx = 0; allowed_issuers[idx]; idx++) {
            allowed_issuers_vec.push_back(allowed_issuers[idx]);
        }
    }

    std::unique_ptr<scitokens::SciTokenAsyncStatus> status;
    try {
        status = real_token->deserialize_start(value, allowed_issuers_vec);
    } catch (std::exception &exc) {
        if (err_msg) {
            *err_msg = strdup(exc.what());
        }
        delete real_token;
        *status_out = nullptr;
        return -1;
    }

    // Check if we're done
    if (status->m_status->m_done) {
        *token = real_token;
        *status_out = nullptr;
        return 0;
    }

    *token = real_token;
    *status_out = status.release();
    return 0;
}

int scitoken_deserialize_continue(SciToken *token, SciTokenStatus *status,
                                  char **err_msg) {
    if (token == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Output token not provided");
        }
        return -1;
    }

    scitokens::SciToken *real_token =
        reinterpret_cast<scitokens::SciToken *>(*token);
    std::unique_ptr<scitokens::SciTokenAsyncStatus> real_status(
        reinterpret_cast<scitokens::SciTokenAsyncStatus *>(*status));

    if (*status == nullptr || real_status->m_status->m_done) {
        *status = nullptr;
        return 0;
    }

    try {
        real_status = real_token->deserialize_continue(std::move(real_status));
    } catch (std::exception &exc) {
        *status = nullptr;
        if (err_msg) {
            *err_msg = strdup(exc.what());
        }
        return -1;
    }

    if (real_status->m_status->m_done) {
        *status = nullptr;
    } else {
        *status = real_status.release();
    }
    return 0;
}

int scitoken_store_public_ec_key(const char *issuer, const char *keyid,
                                 const char *key, char **err_msg) {
    bool success;
    try {
        success = scitokens::Validator::store_public_ec_key(issuer, keyid, key);
    } catch (std::exception &exc) {
        if (err_msg) {
            *err_msg = strdup(exc.what());
        }
        return -1;
    }

    return success ? 0 : -1;
}

Validator validator_create() { return new Validator(); }

void validator_destroy(Validator validator) {
    scitokens::Validator *real_validator =
        reinterpret_cast<scitokens::Validator *>(validator);
    delete real_validator;
}

void validator_set_token_profile(Validator validator, SciTokenProfile profile) {
    if (validator == nullptr) {
        return;
    }
    auto real_validator = reinterpret_cast<scitokens::Validator *>(validator);
    real_validator->set_validate_profile(
        static_cast<scitokens::SciToken::Profile>(profile));
}

int validator_add(Validator validator, const char *claim,
                  StringValidatorFunction validator_func, char **err_msg) {
    if (validator == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Validator may not be a null pointer");
        }
        return -1;
    }
    auto real_validator = reinterpret_cast<scitokens::Validator *>(validator);
    if (claim == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Claim name may not be a null pointer");
        }
        return -1;
    }
    if (validator_func == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Validator function may not be a null pointer");
        }
        return -1;
    }
    real_validator->add_string_validator(claim, validator_func);
    return 0;
}

int validator_add_critical_claims(Validator validator, const char **claims,
                                  char **err_msg) {
    if (validator == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Validator may not be a null pointer");
        }
        return -1;
    }
    auto real_validator = reinterpret_cast<scitokens::Validator *>(validator);
    if (claims == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Claim list may not be a null pointer");
        }
        return -1;
    }
    std::vector<std::string> claims_vec;
    for (int idx = 0; claims[idx]; idx++) {
        claims_vec.push_back(claims[idx]);
    }
    real_validator->add_critical_claims(claims_vec);
    return 0;
}

int validator_validate(Validator validator, SciToken scitoken, char **err_msg) {
    if (validator == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Validator may not be a null pointer");
        }
        return -1;
    }
    auto real_validator = reinterpret_cast<scitokens::Validator *>(validator);
    if (scitoken == nullptr) {
        if (err_msg) {
            *err_msg = strdup("SciToken may not be a null pointer");
        }
        return -1;
    }
    auto real_scitoken = reinterpret_cast<scitokens::SciToken *>(scitoken);

    try {
        real_validator->verify(*real_scitoken, time(NULL) + 20);
    } catch (std::exception &exc) {
        if (err_msg) {
            *err_msg = strdup(exc.what());
        }
        return -1;
    }
    return 0;
}

int validator_set_time(Validator validator, time_t now, char **err_msg) {
    if (validator == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Validator may not be a null pointer");
        }
        return -1;
    }
    auto real_validator = reinterpret_cast<scitokens::Validator *>(validator);

    real_validator->set_now(std::chrono::system_clock::from_time_t(now));

    return 0;
}

Enforcer enforcer_create(const char *issuer, const char **audience_list,
                         char **err_msg) {
    if (issuer == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Issuer may not be a null pointer");
        }
        return nullptr;
    }
    std::vector<std::string> aud_list;
    if (audience_list != nullptr) {
        for (int idx = 0; audience_list[idx]; idx++) {
            aud_list.push_back(audience_list[idx]);
        }
    }

    return new scitokens::Enforcer(issuer, aud_list);
}

void enforcer_destroy(Enforcer enf) {
    if (enf == nullptr) {
        return;
    }
    auto real_enf = reinterpret_cast<scitokens::Enforcer *>(enf);
    delete real_enf;
}

void enforcer_acl_free(Acl *acls) {
    for (int idx = 0;
         acls[idx].authz != nullptr || acls[idx].resource != nullptr; idx++) {
        free(const_cast<char *>(acls[idx].authz));
        free(const_cast<char *>(acls[idx].resource));
    }
    free(acls);
}

void enforcer_set_validate_profile(Enforcer enf, SciTokenProfile profile) {
    if (enf == nullptr) {
        return;
    }

    auto real_enf = reinterpret_cast<scitokens::Enforcer *>(enf);
    real_enf->set_validate_profile(
        static_cast<scitokens::SciToken::Profile>(profile));
}

namespace {

Acl *convert_acls(scitokens::Enforcer::AclsList &acls_list, char **err_msg) {
    // calloc null-initializes every entry (including the terminator), so a
    // partially-filled array is always safe to hand to enforcer_acl_free;
    // the previous malloc left the tail uninitialized, and the error paths
    // below freed uninitialized pointers.
    Acl *acl_result =
        static_cast<Acl *>(calloc(acls_list.size() + 1, sizeof(Acl)));
    if (acl_result == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Failed to allocate the ACL list.");
        }
        return nullptr;
    }
    size_t idx = 0;
    for (const auto &acl : acls_list) {
        acl_result[idx].authz = strdup(acl.first.c_str());
        if (acl_result[idx].authz == nullptr) {
            enforcer_acl_free(acl_result);
            if (err_msg) {
                *err_msg =
                    strdup("ACL was generated without an authorization set.");
            }
            return nullptr;
        }
        acl_result[idx].resource = strdup(acl.second.c_str());
        if (acl_result[idx].resource == nullptr) {
            enforcer_acl_free(acl_result);
            if (err_msg) {
                *err_msg = strdup("ACL was generated without a resource set.");
            }
            return nullptr;
        }
        idx++;
    }
    return acl_result;
}

} // namespace

int enforcer_set_time(Enforcer enf, time_t now, char **err_msg) {
    if (enf == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Enforcer may not be a null pointer");
        }
        return -1;
    }
    auto real_enf = reinterpret_cast<scitokens::Enforcer *>(enf);

    real_enf->set_now(std::chrono::system_clock::from_time_t(now));

    return 0;
}

int enforcer_generate_acls(const Enforcer enf, const SciToken scitoken,
                           Acl **acls, char **err_msg) {
    if (enf == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Enforcer may not be a null pointer");
        }
        return -1;
    }
    auto real_enf = reinterpret_cast<scitokens::Enforcer *>(enf);
    if (scitoken == nullptr) {
        if (err_msg) {
            *err_msg = strdup("SciToken may not be a null pointer");
        }
        return -1;
    }
    auto real_scitoken = reinterpret_cast<scitokens::SciToken *>(scitoken);

    scitokens::Enforcer::AclsList acls_list;
    try {
        acls_list = real_enf->generate_acls(*real_scitoken);
    } catch (std::exception &exc) {
        if (err_msg) {
            *err_msg = strdup(exc.what());
        }
        return -1;
    }
    auto result_acls = convert_acls(acls_list, err_msg);
    if (!result_acls) {
        return -1;
    }
    *acls = result_acls;
    return 0;
}

int enforcer_generate_acls_start(const Enforcer enf, const SciToken scitoken,
                                 SciTokenStatus *status_out, Acl **acls,
                                 char **err_msg) {
    if (enf == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Enforcer may not be a null pointer");
        }
        return -1;
    }
    auto real_enf = reinterpret_cast<scitokens::Enforcer *>(enf);
    if (scitoken == nullptr) {
        if (err_msg) {
            *err_msg = strdup("SciToken may not be a null pointer");
        }
        return -1;
    }
    auto real_scitoken = reinterpret_cast<scitokens::SciToken *>(scitoken);

    scitokens::Enforcer::AclsList acls_list;
    std::unique_ptr<scitokens::AsyncStatus> status;
    try {
        status = real_enf->generate_acls_start(*real_scitoken, acls_list);
    } catch (std::exception &exc) {
        if (err_msg) {
            *err_msg = strdup(exc.what());
        }
        return -1;
    }
    if (status->m_done) {
        auto result_acls = convert_acls(acls_list, err_msg);
        if (!result_acls) {
            return -1;
        }
        *acls = result_acls;
        *status_out = nullptr;
        return 0;
    }
    *status_out = status.release();
    return 0;
}

int enforcer_generate_acls_continue(const Enforcer enf, SciTokenStatus *status,
                                    Acl **acls, char **err_msg) {
    if (enf == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Enforcer may not be a null pointer");
        }
        return -1;
    }
    auto real_enf = reinterpret_cast<scitokens::Enforcer *>(enf);
    if (status == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Status may not be a null pointer");
        }
        return -1;
    }

    scitokens::Enforcer::AclsList acls_list;
    std::unique_ptr<scitokens::AsyncStatus> status_internal(
        reinterpret_cast<scitokens::AsyncStatus *>(*status));
    try {
        status_internal = real_enf->generate_acls_continue(
            std::move(status_internal), acls_list);
    } catch (std::exception &exc) {
        *status = nullptr;
        if (err_msg) {
            *err_msg = strdup(exc.what());
        }
        return -1;
    }
    if (status_internal->m_done) {
        auto result_acls = convert_acls(acls_list, err_msg);
        if (!result_acls) {
            return -1;
        }
        *acls = result_acls;
        *status = nullptr;
        return 0;
    }
    *status = status_internal.release();
    return 0;
}

int enforcer_test(const Enforcer enf, const SciToken scitoken, const Acl *acl,
                  char **err_msg) {
    if (enf == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Enforcer may not be a null pointer");
        }
        return -1;
    }
    auto real_enf = reinterpret_cast<scitokens::Enforcer *>(enf);
    if (scitoken == nullptr) {
        if (err_msg) {
            *err_msg = strdup("SciToken may not be a null pointer");
        }
        return -1;
    }
    auto real_scitoken = reinterpret_cast<scitokens::SciToken *>(scitoken);
    if (acl == nullptr) {
        if (err_msg) {
            *err_msg = strdup("ACL may not be a null pointer");
        }
        return -1;
    }

    try {
        return real_enf->test(*real_scitoken, acl->authz, acl->resource) == true
                   ? 0
                   : -1;
    } catch (std::exception &exc) {
        if (err_msg) {
            *err_msg = strdup(exc.what());
        }
        return -1;
    }
    return 0;
}

void scitoken_status_free(SciTokenStatus status) {
    std::unique_ptr<scitokens::AsyncStatus> status_real(
        reinterpret_cast<scitokens::AsyncStatus *>(status));
}

int scitoken_status_get_timeout_val(const SciTokenStatus *status,
                                    time_t expiry_time, struct timeval *timeout,
                                    char **err_msg) {
    if (status == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Status object may not be a null pointer");
        }
        return -1;
    }
    if (timeout == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Timeout object may not be a null pointer");
        }
        return -1;
    }

    auto real_status =
        reinterpret_cast<const scitokens::SciTokenAsyncStatus *>(*status);
    struct timeval timeout_internal =
        real_status->m_status->get_timeout_val(expiry_time);
    timeout->tv_sec = timeout_internal.tv_sec;
    timeout->tv_usec = timeout_internal.tv_usec;
    return 0;
}

int scitoken_status_get_read_fd_set(SciTokenStatus *status,
                                    fd_set **read_fd_set, char **err_msg) {
    if (status == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Status object may not be a null pointer");
        }
        return -1;
    }
    if (read_fd_set == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Read fd_set object may not be a null pointer");
        }
        return -1;
    }

    auto real_status =
        reinterpret_cast<const scitokens::SciTokenAsyncStatus *>(*status);
    *read_fd_set = real_status->m_status->get_read_fd_set();
    return 0;
}

int scitoken_status_get_write_fd_set(SciTokenStatus *status,
                                     fd_set **write_fd_set, char **err_msg) {
    if (status == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Status object may not be a null pointer");
        }
        return -1;
    }
    if (write_fd_set == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Write fd_set object may not be a null pointer");
        }
        return -1;
    }

    auto real_status =
        reinterpret_cast<const scitokens::SciTokenAsyncStatus *>(*status);
    *write_fd_set = real_status->m_status->get_write_fd_set();
    return 0;
}

int scitoken_status_get_exc_fd_set(SciTokenStatus *status, fd_set **exc_fd_set,
                                   char **err_msg) {
    if (status == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Status object may not be a null pointer");
        }
        return -1;
    }
    if (exc_fd_set == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Read fd_set object may not be a null pointer");
        }
        return -1;
    }

    auto real_status =
        reinterpret_cast<const scitokens::SciTokenAsyncStatus *>(*status);
    *exc_fd_set = real_status->m_status->get_exc_fd_set();
    return 0;
}

int scitoken_status_get_max_fd(const SciTokenStatus *status, int *max_fd,
                               char **err_msg) {
    if (status == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Status object may not be a null pointer");
        }
        return -1;
    }
    if (max_fd == nullptr) {
        if (err_msg) {
            *err_msg = strdup("Max FD may not be a null pointer");
        }
        return -1;
    }

    auto real_status =
        reinterpret_cast<const scitokens::SciTokenAsyncStatus *>(*status);
    *max_fd = real_status->m_status->get_max_fd();
    return 0;
}

int keycache_refresh_jwks(const char *issuer, char **err_msg) {
    if (!issuer) {
        if (err_msg) {
            *err_msg = strdup("Issuer may not be a null pointer");
        }
        return -1;
    }
    try {
        if (!scitokens::Validator::refresh_jwks(issuer)) {
            if (err_msg) {
                *err_msg = strdup("Failed to refresh JWKS cache for issuer.");
            }
            return -1;
        }
    } catch (std::exception &exc) {
        if (err_msg) {
            *err_msg = strdup(exc.what());
        }
        return -1;
    }
    return 0;
}

int keycache_get_cached_jwks(const char *issuer, char **jwks, char **err_msg) {
    if (!issuer) {
        if (err_msg) {
            *err_msg = strdup("Issuer may not be a null pointer");
        }
        return -1;
    }
    if (!jwks) {
        if (err_msg) {
            *err_msg = strdup("JWKS output pointer may not be null.");
        }
        return -1;
    }
    try {
        *jwks = strdup(scitokens::Validator::get_jwks(issuer).c_str());
    } catch (std::exception &exc) {
        if (err_msg) {
            *err_msg = strdup(exc.what());
        }
        return -1;
    }
    return 0;
}

int keycache_set_jwks(const char *issuer, const char *jwks, char **err_msg) {
    if (!issuer) {
        if (err_msg) {
            *err_msg = strdup("Issuer may not be a null pointer");
        }
        return -1;
    }
    if (!jwks) {
        if (err_msg) {
            *err_msg = strdup("JWKS pointer may not be null.");
        }
        return -1;
    }
    try {
        if (!scitokens::Validator::store_jwks(issuer, jwks)) {
            if (err_msg) {
                *err_msg = strdup("Failed to set the JWKS cache for issuer.");
            }
            return -1;
        }
    } catch (std::exception &exc) {
        if (err_msg) {
            *err_msg = strdup(exc.what());
        }
        return -1;
    }
    return 0;
}

int keycache_set_background_refresh(int enabled, char **err_msg) {
    try {
        bool enable = (enabled != 0);
        configurer::Configuration::set_background_refresh_enabled(enable);

        if (enable) {
            scitokens::internal::BackgroundRefreshManager::get_instance()
                .start();
        } else {
            scitokens::internal::BackgroundRefreshManager::get_instance()
                .stop();
        }
    } catch (std::exception &exc) {
        if (err_msg) {
            *err_msg = strdup(exc.what());
        }
        return -1;
    }
    return 0;
}

int keycache_stop_background_refresh(char **err_msg) {
    return keycache_set_background_refresh(0, err_msg);
}

int keycache_load_jwks(const char *issuer, char **jwks, char **err_msg) {
    if (!issuer) {
        if (err_msg) {
            *err_msg = strdup("Issuer may not be a null pointer");
        }
        return -1;
    }
    if (!jwks) {
        if (err_msg) {
            *err_msg = strdup("JWKS output pointer may not be null.");
        }
        return -1;
    }
    try {
        *jwks = strdup(scitokens::Validator::load_jwks(issuer).c_str());
    } catch (std::exception &exc) {
        if (err_msg) {
            *err_msg = strdup(exc.what());
        }
        return -1;
    }
    return 0;
}

int keycache_get_jwks_metadata(const char *issuer, char **metadata,
                               char **err_msg) {
    if (!issuer) {
        if (err_msg) {
            *err_msg = strdup("Issuer may not be a null pointer");
        }
        return -1;
    }
    if (!metadata) {
        if (err_msg) {
            *err_msg = strdup("Metadata output pointer may not be null.");
        }
        return -1;
    }
    try {
        *metadata =
            strdup(scitokens::Validator::get_jwks_metadata(issuer).c_str());
    } catch (std::exception &exc) {
        if (err_msg) {
            *err_msg = strdup(exc.what());
        }
        return -1;
    }
    return 0;
}

int keycache_get_location(char **cache_file, int *using_in_memory_fallback,
                          char **err_msg) {
    if (!cache_file) {
        if (err_msg) {
            *err_msg = strdup("Cache file output pointer may not be null.");
        }
        return -1;
    }
    if (!using_in_memory_fallback) {
        if (err_msg) {
            *err_msg = strdup("In-memory indicator pointer may not be null.");
        }
        return -1;
    }

    try {
        std::string cache_location;
        bool in_memory_fallback = false;
        if (!scitokens::internal::get_keycache_location(cache_location,
                                                        in_memory_fallback)) {
            if (err_msg) {
                *err_msg = strdup("Failed to determine keycache location.");
            }
            return -1;
        }

        *cache_file = strdup(cache_location.c_str());
        if (!(*cache_file)) {
            if (err_msg) {
                *err_msg =
                    strdup("Failed to allocate memory for keycache path.");
            }
            return -1;
        }
        *using_in_memory_fallback = in_memory_fallback ? 1 : 0;
    } catch (std::exception &exc) {
        if (err_msg) {
            *err_msg = strdup(exc.what());
        }
        return -1;
    }
    return 0;
}

int keycache_delete_jwks(const char *issuer, char **err_msg) {
    if (!issuer) {
        if (err_msg) {
            *err_msg = strdup("Issuer may not be a null pointer");
        }
        return -1;
    }
    try {
        if (!scitokens::Validator::delete_jwks(issuer)) {
            if (err_msg) {
                *err_msg =
                    strdup("Failed to delete JWKS cache entry for issuer.");
            }
            return -1;
        }
    } catch (std::exception &exc) {
        if (err_msg) {
            *err_msg = strdup(exc.what());
        }
        return -1;
    }
    return 0;
}

int config_set_int(const char *key, int value, char **err_msg) {
    return scitoken_config_set_int(key, value, err_msg);
}

int scitoken_config_set_int(const char *key, int value, char **err_msg) {
    if (!key) {
        if (err_msg) {
            *err_msg = strdup("A key must be provided.");
        }
        return -1;
    }

    std::string _key = key;
    if (_key == "keycache.update_interval_s") {
        if (value < 0) {
            if (err_msg) {
                *err_msg = strdup("Update interval must be positive.");
            }
            return -1;
        }
        configurer::Configuration::set_next_update_delta(value);
        return 0;
    }

    else if (_key == "keycache.expiration_interval_s") {
        if (value < 0) {
            if (err_msg) {
                *err_msg = strdup("Expiry interval must be positive.");
            }
            return -1;
        }
        configurer::Configuration::set_expiry_delta(value);
        return 0;
    }

    else if (_key == "monitoring.file_interval_s") {
        if (value < 0) {
            if (err_msg) {
                *err_msg = strdup("Interval cannot be negative.");
            }
            return -1;
        }
        configurer::Configuration::set_monitoring_file_interval(value);
        return 0;
    }

    else if (_key == "keycache.refresh_interval_ms") {
        if (value < 0) {
            if (err_msg) {
                *err_msg = strdup("Refresh interval must be positive.");
            }
            return -1;
        }
        configurer::Configuration::set_refresh_interval(value);
        return 0;
    }

    else if (_key == "keycache.refresh_threshold_ms") {
        if (value < 0) {
            if (err_msg) {
                *err_msg = strdup("Refresh threshold must be positive.");
            }
            return -1;
        }
        configurer::Configuration::set_refresh_threshold(value);
        return 0;
    }

    else {
        if (err_msg) {
            *err_msg = strdup("Key not recognized.");
        }
        return -1;
    }
}

int config_get_int(const char *key, char **err_msg) {
    return scitoken_config_get_int(key, err_msg);
}

int scitoken_config_get_int(const char *key, char **err_msg) {
    if (!key) {
        if (err_msg) {
            *err_msg = strdup("A key must be provided.");
        }
        return -1;
    }

    std::string _key = key;
    if (_key == "keycache.update_interval_s") {
        return configurer::Configuration::get_next_update_delta();
    }

    else if (_key == "keycache.expiration_interval_s") {
        return configurer::Configuration::get_expiry_delta();
    }

    else if (_key == "monitoring.file_interval_s") {
        return configurer::Configuration::get_monitoring_file_interval();
    }

    else if (_key == "keycache.refresh_interval_ms") {
        return configurer::Configuration::get_refresh_interval();
    }

    else if (_key == "keycache.refresh_threshold_ms") {
        return configurer::Configuration::get_refresh_threshold();
    }

    else {
        if (err_msg) {
            *err_msg = strdup("Key not recognized.");
        }
        return -1;
    }
}

int scitoken_config_set_str(const char *key, const char *value,
                            char **err_msg) {
    if (!key) {
        if (err_msg) {
            *err_msg = strdup("A key must be provided.");
        }
        return -1;
    }

    std::string _key = key;
    if (_key == "keycache.cache_home") {
        auto rp = configurer::Configuration::set_cache_home(value);
        if (!rp.first) { // There was an error, pass rp.second to err_msg
            if (err_msg) {
                *err_msg = strdup(rp.second.c_str());
            }
            return -1;
        }
    } else if (_key == "keycache.allow_in_memory") {
        std::string val = value ? to_lowercase(value) : "";
        bool enabled = (val == "1" || val == "true" || val == "yes");
        configurer::Configuration::set_allow_in_memory(enabled);
    } else if (_key == "tls.ca_file") {
        configurer::Configuration::set_tls_ca_file(value ? std::string(value)
                                                         : "");
    } else if (_key == "monitoring.file") {
        configurer::Configuration::set_monitoring_file(
            value ? std::string(value) : "");
    } else {
        if (err_msg) {
            *err_msg = strdup("Key not recognized.");
        }
        return -1;
    }
    return 0;
}

int scitoken_config_get_str(const char *key, char **output, char **err_msg) {
    if (!key) {
        if (err_msg) {
            *err_msg = strdup("A key must be provided.");
        }
        return -1;
    }

    std::string _key = key;
    if (_key == "keycache.cache_home") {
        *output = strdup(configurer::Configuration::get_cache_home().c_str());
    } else if (_key == "keycache.allow_in_memory") {
        *output =
            strdup(configurer::Configuration::get_allow_in_memory() ? "true"
                                                                    : "false");
    } else if (_key == "tls.ca_file") {
        *output = strdup(configurer::Configuration::get_tls_ca_file().c_str());
    } else if (_key == "monitoring.file") {
        *output =
            strdup(configurer::Configuration::get_monitoring_file().c_str());
    }

    else {
        if (err_msg) {
            *err_msg = strdup("Key not recognized.");
        }
        return -1;
    }
    return 0;
}

int scitoken_get_monitoring_json(char **json_out, char **err_msg) {
    if (!json_out) {
        if (err_msg) {
            *err_msg = strdup("JSON output pointer may not be null.");
        }
        return -1;
    }
    try {
        std::string json =
            scitokens::internal::MonitoringStats::instance().get_json();
        *json_out = strdup(json.c_str());
    } catch (std::exception &exc) {
        if (err_msg) {
            *err_msg = strdup(exc.what());
        }
        return -1;
    }
    return 0;
}

int scitoken_reset_monitoring_stats(char **err_msg) {
    try {
        scitokens::internal::MonitoringStats::instance().reset();
    } catch (std::exception &exc) {
        if (err_msg) {
            *err_msg = strdup(exc.what());
        }
        return -1;
    }
    return 0;
}

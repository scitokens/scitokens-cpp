
#include <cctype>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <limits>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include <pwd.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef PICOJSON_USE_INT64
#define PICOJSON_USE_INT64
#endif
#include <picojson/picojson.h>
#include <sqlite3.h>

#include <cmath>
#include <openssl/sha.h>

#include "scitokens_internal.h"

namespace {

// Timeout in milliseconds to wait when database is locked
// This handles concurrent access from multiple threads/processes
constexpr int SQLITE_BUSY_TIMEOUT_MS = 5000;

// Default time before expiry when next_update should occur (4 hours)
constexpr int64_t DEFAULT_NEXT_UPDATE_OFFSET_S = 4 * 3600;

// URI for the shared in-memory SQLite database used as fallback when
// the file-based keycache is not writable
const std::string IN_MEMORY_DB_URI =
    "file:scitokens_keycache?mode=memory&cache=shared";

// Persistent connection that keeps the shared in-memory database alive.
// Without this anchor, the database would be destroyed when the last
// connection is closed between cache operations.
sqlite3 *g_inmem_anchor = nullptr;
std::once_flag g_inmem_once;
bool g_inmem_ready = false;

struct CacheLocationInfo {
    std::string cache_file;
    std::string active_db_path;
    std::string error_detail;
    bool using_in_memory_fallback{false};
};

enum class CacheLookupResult { Found, NotFound, ParseError, Expired };

std::string issuer_hash(const std::string &issuer) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char *>(issuer.data()),
           issuer.size(), hash);

    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (int i = 0; i < SHA256_DIGEST_LENGTH; i++) {
        oss << std::setw(2) << static_cast<int>(hash[i]);
    }
    return oss.str();
}

bool extract_json_objects(const std::string &content,
                          std::vector<std::string> &objects) {
    size_t idx = 0;
    const size_t len = content.size();

    while (idx < len) {
        while (idx < len && isspace(static_cast<unsigned char>(content[idx]))) {
            idx++;
        }
        if (idx >= len) {
            break;
        }
        if (content[idx] != '{') {
            // Non-whitespace outside JSON stops parsing; later data is ignored.
            return true;
        }

        size_t start = idx;
        int depth = 0;
        bool in_string = false;
        bool escape = false;
        for (; idx < len; idx++) {
            char c = content[idx];
            if (in_string) {
                if (escape) {
                    escape = false;
                    continue;
                }
                if (c == '\\') {
                    escape = true;
                } else if (c == '"') {
                    in_string = false;
                }
            } else {
                if (c == '"') {
                    in_string = true;
                } else if (c == '{') {
                    depth++;
                } else if (c == '}') {
                    depth--;
                    if (depth == 0) {
                        objects.emplace_back(
                            content.substr(start, idx - start + 1));
                        idx++;
                        break;
                    }
                }
            }
        }

        if (depth != 0) {
            return false; // Unbalanced braces
        }
    }
    return true;
}

CacheLookupResult parse_cache_object_for_issuer(const picojson::value &val,
                                                const std::string &issuer,
                                                int64_t now,
                                                picojson::value &keys,
                                                int64_t &next_update) {
    if (!val.is<picojson::object>()) {
        return CacheLookupResult::ParseError;
    }

    const auto &root = val.get<picojson::object>();
    auto issuer_it = root.find(issuer);
    if (issuer_it == root.end()) {
        return CacheLookupResult::NotFound;
    }

    if (!issuer_it->second.is<picojson::object>()) {
        return CacheLookupResult::ParseError;
    }

    const auto &entry_obj = issuer_it->second.get<picojson::object>();

    auto exp_it = entry_obj.find("expiration");
    if (exp_it == entry_obj.end()) {
        return CacheLookupResult::ParseError;
    }

    double expiration_time;
    if (exp_it->second.is<int64_t>()) {
        expiration_time = static_cast<double>(exp_it->second.get<int64_t>());
    } else if (exp_it->second.is<double>()) {
        expiration_time = exp_it->second.get<double>();
    } else {
        return CacheLookupResult::ParseError;
    }

    auto jwks_it = entry_obj.find("jwks");
    if (jwks_it == entry_obj.end() || !jwks_it->second.is<picojson::object>()) {
        return CacheLookupResult::ParseError;
    }

    // next_update is an implementation-specific extension, not part of the
    // system cache format. Honor an entry until its required expiration time.
    if (static_cast<double>(now) > expiration_time) {
        return CacheLookupResult::Expired;
    }
    keys = jwks_it->second;
    // Clamp far-future values; converting an out-of-range double is undefined.
    const double max_time =
        static_cast<double>(std::numeric_limits<int64_t>::max());
    next_update = expiration_time >= max_time
                      ? std::numeric_limits<int64_t>::max()
                      : static_cast<int64_t>(std::ceil(expiration_time));
    return CacheLookupResult::Found;
}

CacheLookupResult parse_cache_file_for_issuer(const std::string &path,
                                              const std::string &issuer,
                                              int64_t now,
                                              picojson::value &keys,
                                              int64_t &next_update) {
    std::ifstream infile(path);
    if (!infile) {
        return CacheLookupResult::NotFound;
    }

    std::stringstream buffer;
    buffer << infile.rdbuf();
    std::string content = buffer.str();

    std::vector<std::string> objects;
    if (!extract_json_objects(content, objects)) {
        return CacheLookupResult::ParseError;
    }
    CacheLookupResult status = CacheLookupResult::NotFound;
    bool expired_seen = false;
    for (const auto &obj_str : objects) {
        picojson::value val;
        try {
            if (!picojson::parse(val, obj_str).empty()) {
                return CacheLookupResult::ParseError;
            }
        } catch (const std::exception &) {
            // picojson throws, rather than returning an error, for numbers
            // that do not fit in a double.
            return CacheLookupResult::ParseError;
        }

        auto res =
            parse_cache_object_for_issuer(val, issuer, now, keys, next_update);
        if (res == CacheLookupResult::ParseError) {
            return res;
        }
        if (res == CacheLookupResult::Found) {
            // Later JSON objects override earlier entries for an issuer.
            status = CacheLookupResult::Found;
            expired_seen = false;
        } else if (res == CacheLookupResult::Expired) {
            status = CacheLookupResult::Expired;
            expired_seen = true;
        }
    }

    if (expired_seen) {
        return CacheLookupResult::Expired;
    }
    return status;
}

CacheLookupResult parse_cache_dir_for_issuer(const std::string &dir,
                                             const std::string &issuer,
                                             int64_t now, picojson::value &keys,
                                             int64_t &next_update) {
    const std::string path = dir + "/" + issuer_hash(issuer);
    struct stat st;
    if (stat(path.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) {
        return CacheLookupResult::NotFound;
    }

    return parse_cache_file_for_issuer(path, issuer, now, keys, next_update);
}

// Check whether a JWKS can be used to look up a key ID.  An empty key ID means
// the caller did not ask for a specific key, so any key will do.
bool jwks_has_key_id(const picojson::value &jwks, const std::string &kid) {
    const auto &keys = jwks.get("keys");
    if (!keys.is<picojson::array>()) {
        return false;
    }
    const auto &keys_array = keys.get<picojson::array>();
    if (kid.empty()) {
        return !keys_array.empty();
    }
    for (const auto &key : keys_array) {
        if (key.is<picojson::object>() && key.get("kid").is<std::string>() &&
            key.get("kid").get<std::string>() == kid) {
            return true;
        }
    }
    return false;
}

bool get_public_keys_from_system_cache(const std::string &issuer,
                                       const std::string &kid, int64_t now,
                                       picojson::value &keys,
                                       int64_t &next_update,
                                       bool &expired_hit) {

    expired_hit = false;

    struct Location {
        enum class Type { Dir, File } type;
        std::string path;
        // Set for locations the standard reserves for system administrator
        // overrides; other locations are copies of what the issuer publishes.
        bool admin_override;
    };

    std::vector<Location> search_order;
    const char *env_dir = getenv("JWKS_CACHE_DIR");
    const char *env_file = getenv("JWKS_CACHE_FILE");

    if (env_dir && strlen(env_dir) > 0) {
        search_order.push_back({Location::Type::Dir, env_dir, false});
    }
    if (env_file && strlen(env_file) > 0) {
        search_order.push_back({Location::Type::File, env_file, false});
    }

    search_order.push_back({Location::Type::Dir, "/etc/jwks", true});
    search_order.push_back(
        {Location::Type::File, "/etc/jwks/cache.json", true});
    search_order.push_back({Location::Type::Dir, "/var/cache/jwks", false});
    search_order.push_back(
        {Location::Type::File, "/var/cache/jwks/cache.json", false});

    for (const auto &loc : search_order) {
        struct stat st;
        if (stat(loc.path.c_str(), &st) != 0) {
            continue;
        }

        CacheLookupResult res = CacheLookupResult::NotFound;
        picojson::value found_keys;
        int64_t found_next_update = 0;
        if (loc.type == Location::Type::Dir) {
            if (!S_ISDIR(st.st_mode)) {
                continue;
            }
            res = parse_cache_dir_for_issuer(loc.path, issuer, now, found_keys,
                                             found_next_update);
        } else {
            if (!S_ISREG(st.st_mode)) {
                continue;
            }
            res = parse_cache_file_for_issuer(loc.path, issuer, now, found_keys,
                                              found_next_update);
        }

        if (res == CacheLookupResult::Found) {
            // The issuer may have published a new key since this copy was
            // made.  The standard says to stop searching the system caches
            // here, but the keycache and the issuer can still be consulted.
            // Entries from an administrator are final, so that a key left out
            // of an override stays rejected.
            if (!loc.admin_override && !jwks_has_key_id(found_keys, kid)) {
                return false;
            }
            keys = std::move(found_keys);
            next_update = found_next_update;
            return true;
        }
        if (res == CacheLookupResult::ParseError) {
            // Only a valid entry ends the search, so one corrupt file must not
            // prevent the remaining locations, the keycache or the issuer's
            // web endpoint from being used.  Count it so it can be noticed.
            scitokens::internal::MonitoringStats::instance()
                .get_issuer_stats(issuer)
                .inc_system_cache_parse_error();
        }
        if (res == CacheLookupResult::Expired) {
            expired_hit = true;
        }
    }

    return false;
}

// Open a SQLite database, using URI mode so that shared in-memory
// databases are supported.
int open_cachedb(const std::string &db_path, sqlite3 **db) {
    return sqlite3_open_v2(
        db_path.c_str(), db,
        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_URI, nullptr);
}

// Ensure the in-memory anchor connection is open and the table exists.
// Thread-safe via std::call_once.  Returns true only if the shared
// in-memory database is actually usable.
bool ensure_inmem_anchor() {
    std::call_once(g_inmem_once, [] {
        int rc = open_cachedb(IN_MEMORY_DB_URI, &g_inmem_anchor);
        if (rc != SQLITE_OK) {
            if (g_inmem_anchor) {
                sqlite3_close(g_inmem_anchor);
                g_inmem_anchor = nullptr;
            }
            return;
        }
        sqlite3_busy_timeout(g_inmem_anchor, SQLITE_BUSY_TIMEOUT_MS);
        char *err_msg = nullptr;
        rc = sqlite3_exec(g_inmem_anchor,
                          "CREATE TABLE IF NOT EXISTS keycache ("
                          "issuer text UNIQUE PRIMARY KEY NOT NULL,"
                          "keys text NOT NULL)",
                          NULL, 0, &err_msg);
        if (rc) {
            sqlite3_free(err_msg);
            sqlite3_close(g_inmem_anchor);
            g_inmem_anchor = nullptr;
            return;
        }
        g_inmem_ready = true;
    });
    return g_inmem_ready;
}

// Try to fall back to the in-memory database when allow_in_memory is enabled.
// Returns true if fallback succeeded and db_path was changed.
bool try_inmem_fallback(std::string &db_path) {
    if (!configurer::Configuration::get_allow_in_memory()) {
        return false;
    }
    if (!ensure_inmem_anchor()) {
        return false;
    }
    db_path = IN_MEMORY_DB_URI;
    return true;
}

// Open a SQLite cache database.  When the file-based path is not
// accessible and keycache.allow_in_memory is enabled, transparently
// retries with the shared in-memory database.
int open_cachedb_with_fallback(std::string &db_path, sqlite3 **db) {
    int rc = open_cachedb(db_path, db);
    if (rc == SQLITE_OK) {
        return rc;
    }
    // File-based open failed; try in-memory fallback.
    if (*db) {
        sqlite3_close(*db);
        *db = nullptr;
    }
    if (try_inmem_fallback(db_path)) {
        rc = open_cachedb(db_path, db);
    }
    return rc;
}

void initialize_cachedb(const std::string &keycache_file) {

    sqlite3 *db;
    int rc = open_cachedb(keycache_file, &db);
    if (rc != SQLITE_OK) {
        std::cerr << "SQLite key cache creation failed." << std::endl;
        sqlite3_close(db);
        return;
    }
    // Set busy timeout to handle concurrent access
    sqlite3_busy_timeout(db, SQLITE_BUSY_TIMEOUT_MS);
    char *err_msg = nullptr;
    rc = sqlite3_exec(db,
                      "CREATE TABLE IF NOT EXISTS keycache ("
                      "issuer text UNIQUE PRIMARY KEY NOT NULL,"
                      "keys text NOT NULL)",
                      NULL, 0, &err_msg);
    if (rc) {
        std::cerr << "Sqlite table creation failed: " << err_msg << std::endl;
        sqlite3_free(err_msg);
    }
    sqlite3_close(db);
}

/**
 * Get the Cache file location
 *  1. User-defined through config api
 *  2. $XDG_CACHE_HOME
 *  3. .cache subdirectory of home directory as returned by the password
 * database
 *  4. If all of the above fail and keycache.allow_in_memory is true,
 *     fall back to a shared in-memory SQLite database
 */
CacheLocationInfo resolve_cache_location() {
    CacheLocationInfo location_info;
    const char *xdg_cache_home = getenv("XDG_CACHE_HOME");

    auto bufsize = sysconf(_SC_GETPW_R_SIZE_MAX);
    bufsize = (bufsize == -1) ? 16384 : bufsize;

    std::unique_ptr<char[]> buf(new char[bufsize]);

    std::string home_dir;
    struct passwd pwd, *result = NULL;
    getpwuid_r(geteuid(), &pwd, buf.get(), bufsize, &result);
    if (result && result->pw_dir) {
        home_dir = result->pw_dir;
        home_dir += "/.cache";
    }

    // Figure out where to plop the cache based on priority
    std::string cache_dir;
    std::string configured_cache_dir =
        configurer::Configuration::get_cache_home();
    if (configured_cache_dir.length() > 0) { // The variable has been configured
        cache_dir = configured_cache_dir;
    } else {
        cache_dir = xdg_cache_home ? xdg_cache_home : home_dir.c_str();
    }

    if (cache_dir.size() == 0) {
        if (try_inmem_fallback(location_info.active_db_path)) {
            location_info.using_in_memory_fallback = true;
        }
        return location_info;
    }

    std::string keycache_dir = cache_dir + "/scitokens";
    location_info.cache_file = keycache_dir + "/scitokens_cpp.sqllite";

    int r = mkdir(cache_dir.c_str(), 0700);
    if ((r < 0) && errno != EEXIST) {
        location_info.error_detail =
            "mkdir(" + cache_dir + "): " + strerror(errno);
        if (try_inmem_fallback(location_info.active_db_path)) {
            location_info.using_in_memory_fallback = true;
        }
        return location_info;
    }

    r = mkdir(keycache_dir.c_str(), 0700);
    if ((r < 0) && errno != EEXIST) {
        location_info.error_detail =
            "mkdir(" + keycache_dir + "): " + strerror(errno);
        if (try_inmem_fallback(location_info.active_db_path)) {
            location_info.using_in_memory_fallback = true;
        }
        return location_info;
    }

    initialize_cachedb(location_info.cache_file);
    location_info.active_db_path = location_info.cache_file;

    return location_info;
}

std::string get_cache_file() { return resolve_cache_location().active_db_path; }

} // namespace

bool scitokens::internal::get_keycache_location(
    std::string &cache_file, bool &using_in_memory_fallback) {
    auto location_info = resolve_cache_location();
    using_in_memory_fallback = location_info.using_in_memory_fallback;

    if (location_info.using_in_memory_fallback) {
        // Report the expected on-disk file location when known; otherwise
        // report the in-memory URI.
        cache_file = location_info.cache_file.empty()
                         ? location_info.active_db_path
                         : location_info.cache_file;
    } else {
        // Prefer the active file path; if initialization failed, still surface
        // the expected target path for diagnostics.
        cache_file = location_info.active_db_path.empty()
                         ? location_info.cache_file
                         : location_info.active_db_path;
    }

    return !cache_file.empty();
}

namespace {

// Remove a given issuer from the database.  Starts a new transaction
// if `new_transaction` is true.
// If a failure occurs, then this function returns nonzero and closes
// the database handle.
int remove_issuer_entry(sqlite3 *db, const std::string &issuer,
                        bool new_transaction) {

    int rc;
    if (new_transaction) {
        if ((rc = sqlite3_exec(db, "BEGIN", 0, 0, 0)) != SQLITE_OK) {
            sqlite3_close(db);
            return -1;
        }
    }

    sqlite3_stmt *stmt;
    rc = sqlite3_prepare_v2(db, "DELETE FROM keycache WHERE issuer = ?", -1,
                            &stmt, NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }

    if (sqlite3_bind_text(stmt, 1, issuer.c_str(), issuer.size(),
                          SQLITE_STATIC) != SQLITE_OK) {
        sqlite3_finalize(stmt);
        sqlite3_close(db);
        return -1;
    }

    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        sqlite3_finalize(stmt);
        sqlite3_close(db);
        return -1;
    }

    sqlite3_finalize(stmt);

    if (new_transaction) {
        if ((rc = sqlite3_exec(db, "COMMIT", 0, 0, 0)) != SQLITE_OK) {
            sqlite3_close(db);
            return -1;
        }
    }

    return 0;
}

} // namespace

bool scitokens::Validator::get_public_keys_from_db(
    const std::string issuer, int64_t now, picojson::value &keys,
    int64_t &next_update, const std::string &kid, bool *system_cache_expired) {
    bool expired_hit = false;
    if (get_public_keys_from_system_cache(issuer, kid, now, keys, next_update,
                                          expired_hit)) {
        scitokens::internal::MonitoringStats::instance()
            .get_issuer_stats(issuer)
            .inc_system_cache_hit();
        return true;
    }

    if (system_cache_expired) {
        *system_cache_expired = expired_hit;
    }

    auto location = resolve_cache_location();
    auto cache_fname = location.active_db_path;
    if (cache_fname.size() == 0) {
        std::string msg =
            "Failed to open the keycache; unable to determine the "
            "cache directory";
        if (!location.cache_file.empty()) {
            msg += " (target: " + location.cache_file + ")";
        }
        if (!location.error_detail.empty()) {
            msg += ": " + location.error_detail;
        }
        throw std::runtime_error(msg);
    }

    sqlite3 *db;
    int rc = open_cachedb_with_fallback(cache_fname, &db);
    if (rc) {
        sqlite3_close(db);
        throw std::runtime_error("Failed to open the keycache at " +
                                 cache_fname);
    }
    // Set busy timeout to handle concurrent access
    sqlite3_busy_timeout(db, SQLITE_BUSY_TIMEOUT_MS);

    sqlite3_stmt *stmt;
    rc = sqlite3_prepare_v2(db, "SELECT keys from keycache where issuer = ?",
                            -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return false;
    }

    if (sqlite3_bind_text(stmt, 1, issuer.c_str(), issuer.size(),
                          SQLITE_STATIC) != SQLITE_OK) {
        sqlite3_finalize(stmt);
        sqlite3_close(db);
        return false;
    }

    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        const unsigned char *data = sqlite3_column_text(stmt, 0);
        std::string metadata(reinterpret_cast<const char *>(data));
        sqlite3_finalize(stmt);
        picojson::value json_obj;
        auto err = picojson::parse(json_obj, metadata);
        if (!err.empty() || !json_obj.is<picojson::object>()) {
            if (remove_issuer_entry(db, issuer, true) != 0) {
                return false;
            }
            sqlite3_close(db);
            return false;
        }
        auto top_obj = json_obj.get<picojson::object>();
        auto iter = top_obj.find("jwks");
        if (iter == top_obj.end() || !iter->second.is<picojson::object>()) {
            if (remove_issuer_entry(db, issuer, true) != 0) {
                return false;
            }
            sqlite3_close(db);
            return false;
        }
        auto keys_local = iter->second;

        // Check if this is a negative cache entry (empty keys array)
        if (keys_local.is<picojson::object>()) {
            auto jwks_obj = keys_local.get<picojson::object>();
            auto keys_iter = jwks_obj.find("keys");
            if (keys_iter != jwks_obj.end() &&
                keys_iter->second.is<picojson::array>()) {
                auto keys_array = keys_iter->second.get<picojson::array>();
                if (keys_array.empty()) {
                    // Check if negative cache has expired
                    iter = top_obj.find("expires");
                    if (iter != top_obj.end() && iter->second.is<int64_t>()) {
                        auto expiry = iter->second.get<int64_t>();
                        if (now > expiry) {
                            // Negative cache expired, remove and return false
                            if (remove_issuer_entry(db, issuer, true) != 0) {
                                return false;
                            }
                            sqlite3_close(db);
                            return false;
                        }
                    }
                    // Negative cache still valid - throw exception
                    sqlite3_close(db);
                    throw NegativeCacheHitException(issuer);
                }
            }
        }

        iter = top_obj.find("expires");
        if (iter == top_obj.end() || !iter->second.is<int64_t>()) {
            if (remove_issuer_entry(db, issuer, true) != 0) {
                return false;
            }
            sqlite3_close(db);
            return false;
        }
        auto expiry = iter->second.get<int64_t>();
        if (now > expiry) {
            if (remove_issuer_entry(db, issuer, true) != 0) {
                return false;
            }
            sqlite3_close(db);
            return false;
        }
        sqlite3_close(db);
        iter = top_obj.find("next_update");
        if (iter == top_obj.end() || !iter->second.is<int64_t>()) {
            next_update = expiry - DEFAULT_NEXT_UPDATE_OFFSET_S;
        } else {
            next_update = iter->second.get<int64_t>();
        }
        keys = keys_local;
        return true;
    } else if (rc == SQLITE_DONE) {
        sqlite3_finalize(stmt);
        sqlite3_close(db);
        return false;
    } else {
        // TODO: log error?
        sqlite3_finalize(stmt);
        sqlite3_close(db);
        return false;
    }
}

bool scitokens::Validator::store_public_keys(const std::string &issuer,
                                             const picojson::value &keys,
                                             int64_t next_update,
                                             int64_t expires) {
    picojson::object top_obj;
    top_obj["jwks"] = keys;
    top_obj["next_update"] = picojson::value(next_update);
    top_obj["expires"] = picojson::value(expires);
    picojson::value db_value(top_obj);
    std::string db_str = db_value.serialize();

    auto location = resolve_cache_location();
    auto cache_fname = location.active_db_path;
    if (cache_fname.size() == 0) {
        std::string msg =
            "Failed to open the keycache for writing; unable to determine the "
            "cache directory";
        if (!location.cache_file.empty()) {
            msg += " (target: " + location.cache_file + ")";
        }
        if (!location.error_detail.empty()) {
            msg += ": " + location.error_detail;
        }
        throw std::runtime_error(msg);
    }

    sqlite3 *db;
    int rc = open_cachedb_with_fallback(cache_fname, &db);
    if (rc) {
        sqlite3_close(db);
        throw std::runtime_error("Failed to open the keycache for writing at " +
                                 cache_fname);
    }
    // Set busy timeout to handle concurrent access
    sqlite3_busy_timeout(db, SQLITE_BUSY_TIMEOUT_MS);

    if ((rc = sqlite3_exec(db, "BEGIN", 0, 0, 0)) != SQLITE_OK) {
        sqlite3_close(db);
        return false;
    }

    if (remove_issuer_entry(db, issuer, false) != 0) {
        return false;
    }

    sqlite3_stmt *stmt;
    rc = sqlite3_prepare_v2(db, "INSERT INTO keycache VALUES (?, ?)", -1, &stmt,
                            NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return false;
    }

    if (sqlite3_bind_text(stmt, 1, issuer.c_str(), issuer.size(),
                          SQLITE_STATIC) != SQLITE_OK) {
        sqlite3_finalize(stmt);
        sqlite3_close(db);
        return false;
    }

    if (sqlite3_bind_text(stmt, 2, db_str.c_str(), db_str.size(),
                          SQLITE_STATIC) != SQLITE_OK) {
        sqlite3_finalize(stmt);
        sqlite3_close(db);
        return false;
    }

    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        sqlite3_finalize(stmt);
        sqlite3_close(db);
        return false;
    }
    sqlite3_finalize(stmt);

    if (sqlite3_exec(db, "COMMIT", 0, 0, 0) != SQLITE_OK) {
        sqlite3_close(db);
        return false;
    }

    sqlite3_close(db);
    return true;
}

std::vector<std::pair<std::string, int64_t>>
scitokens::Validator::get_all_issuers_from_db(int64_t now) {
    std::vector<std::pair<std::string, int64_t>> result;

    auto cache_fname = get_cache_file();
    if (cache_fname.size() == 0) {
        return result;
    }

    sqlite3 *db;
    int rc = open_cachedb_with_fallback(cache_fname, &db);
    if (rc) {
        sqlite3_close(db);
        return result;
    }

    sqlite3_stmt *stmt;
    rc = sqlite3_prepare_v2(db, "SELECT issuer, keys FROM keycache", -1, &stmt,
                            NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return result;
    }

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        const unsigned char *issuer_data = sqlite3_column_text(stmt, 0);
        const unsigned char *keys_data = sqlite3_column_text(stmt, 1);

        if (!issuer_data || !keys_data) {
            continue;
        }

        std::string issuer(reinterpret_cast<const char *>(issuer_data));
        std::string metadata(reinterpret_cast<const char *>(keys_data));

        // Parse the metadata to get next_update and check expiry
        picojson::value json_obj;
        auto err = picojson::parse(json_obj, metadata);
        if (!err.empty() || !json_obj.is<picojson::object>()) {
            continue;
        }

        auto top_obj = json_obj.get<picojson::object>();

        // Get expiry time
        auto expires_iter = top_obj.find("expires");
        if (expires_iter == top_obj.end() ||
            !expires_iter->second.is<int64_t>()) {
            continue;
        }
        auto expiry = expires_iter->second.get<int64_t>();

        // Get next_update time
        auto next_update_iter = top_obj.find("next_update");
        int64_t next_update;
        if (next_update_iter == top_obj.end() ||
            !next_update_iter->second.is<int64_t>()) {
            // If next_update is not set, default to 4 hours before expiry
            next_update = expiry - DEFAULT_NEXT_UPDATE_OFFSET_S;
        } else {
            next_update = next_update_iter->second.get<int64_t>();
        }

        // Include expired entries - they should be refreshed after a long
        // downtime If expired, set next_update to now so they get refreshed
        // immediately
        if (now > expiry) {
            next_update = now;
        }

        result.push_back({issuer, next_update});
    }

    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return result;
}

std::string scitokens::Validator::load_jwks(const std::string &issuer) {
    auto now = std::time(NULL);
    picojson::value jwks;
    int64_t next_update;
    bool system_cache_expired = false;

    try {
        // Try to get from cache
        if (get_public_keys_from_db(issuer, now, jwks, next_update, "",
                                    &system_cache_expired)) {
            // Check if refresh is needed (expired based on next_update)
            if (now <= next_update) {
                // Still valid, return cached version
                return jwks.serialize();
            }
            // Past next_update, need to refresh
        } else if (system_cache_expired) {
            internal::MonitoringStats::instance()
                .get_issuer_stats(issuer)
                .inc_system_cache_expired();
        }
    } catch (const NegativeCacheHitException &) {
        // Negative cache hit - return empty keys
        return std::string("{\"keys\": []}");
    }

    // Either not in cache or past next_update - refresh
    if (!refresh_jwks(issuer)) {
        throw CurlException("Failed to load JWKS for issuer: " + issuer);
    }

    // Get the newly refreshed JWKS
    return get_jwks(issuer);
}

std::string scitokens::Validator::get_jwks_metadata(const std::string &issuer) {
    auto now = std::time(NULL);
    int64_t next_update = -1;
    int64_t expires = -1;

    // The system cache takes precedence over the database, so describe its
    // entry if there is one.  It is used until it expires.
    picojson::value keys;
    bool expired_hit = false;
    if (get_public_keys_from_system_cache(issuer, "", now, keys, expires,
                                          expired_hit)) {
        picojson::object metadata_obj;
        metadata_obj["expires"] = picojson::value(expires);
        metadata_obj["next_update"] = picojson::value(expires);
        return picojson::value(metadata_obj).serialize();
    }

    // Get the metadata from database without expiry check
    auto location = resolve_cache_location();
    auto cache_fname = location.active_db_path;
    if (cache_fname.size() == 0) {
        std::string msg =
            "Failed to open the keycache; unable to determine the "
            "cache directory";
        if (!location.cache_file.empty()) {
            msg += " (target: " + location.cache_file + ")";
        }
        if (!location.error_detail.empty()) {
            msg += ": " + location.error_detail;
        }
        throw std::runtime_error(msg);
    }

    sqlite3 *db;
    int rc = open_cachedb_with_fallback(cache_fname, &db);
    if (rc) {
        sqlite3_close(db);
        throw std::runtime_error("Failed to open the keycache at " +
                                 cache_fname);
    }
    sqlite3_busy_timeout(db, SQLITE_BUSY_TIMEOUT_MS);

    sqlite3_stmt *stmt;
    rc = sqlite3_prepare_v2(db, "SELECT keys from keycache where issuer = ?",
                            -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        throw std::runtime_error("Failed to prepare database query");
    }

    if (sqlite3_bind_text(stmt, 1, issuer.c_str(), issuer.size(),
                          SQLITE_STATIC) != SQLITE_OK) {
        sqlite3_finalize(stmt);
        sqlite3_close(db);
        throw std::runtime_error("Failed to bind issuer to query");
    }

    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        const unsigned char *data = sqlite3_column_text(stmt, 0);
        std::string metadata(reinterpret_cast<const char *>(data));
        sqlite3_finalize(stmt);
        sqlite3_close(db);

        picojson::value json_obj;
        auto err = picojson::parse(json_obj, metadata);
        if (!err.empty() || !json_obj.is<picojson::object>()) {
            throw JsonException("Invalid JSON in cache entry");
        }

        auto top_obj = json_obj.get<picojson::object>();

        // Extract expires
        auto iter = top_obj.find("expires");
        if (iter != top_obj.end() && iter->second.is<int64_t>()) {
            expires = iter->second.get<int64_t>();
        }

        // Extract next_update
        iter = top_obj.find("next_update");
        if (iter != top_obj.end() && iter->second.is<int64_t>()) {
            next_update = iter->second.get<int64_t>();
        } else if (expires != -1) {
            // Default next_update to 4 hours before expiry
            next_update = expires - DEFAULT_NEXT_UPDATE_OFFSET_S;
        }

        // Build metadata JSON (add future keys at top level if needed)
        picojson::object metadata_obj;
        if (expires != -1) {
            metadata_obj["expires"] = picojson::value(expires);
        }
        if (next_update != -1) {
            metadata_obj["next_update"] = picojson::value(next_update);
        }

        return picojson::value(metadata_obj).serialize();
    } else {
        sqlite3_finalize(stmt);
        sqlite3_close(db);
        throw std::runtime_error("Issuer not found in cache");
    }
}

bool scitokens::Validator::delete_jwks(const std::string &issuer) {
    auto cache_fname = get_cache_file();
    if (cache_fname.size() == 0) {
        return false;
    }

    sqlite3 *db;
    int rc = open_cachedb_with_fallback(cache_fname, &db);
    if (rc) {
        sqlite3_close(db);
        return false;
    }
    sqlite3_busy_timeout(db, SQLITE_BUSY_TIMEOUT_MS);

    // Use the existing remove_issuer_entry function
    // Note: remove_issuer_entry closes the database on error
    if (remove_issuer_entry(db, issuer, true) != 0) {
        // Database already closed by remove_issuer_entry
        return false;
    }

    sqlite3_close(db);
    return true;
}

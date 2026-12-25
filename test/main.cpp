#include "../src/scitokens.h"
#include "../src/scitokens_mldsa.h"
#include "test_utils.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <fstream>
#include <gtest/gtest.h>
#include <iomanip>
#include <iostream>
#include <memory>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#ifdef SCITOKENS_HAVE_MLDSA
#include <openssl/core_names.h>
#include <openssl/provider.h>
#endif
#ifndef PICOJSON_USE_INT64
#define PICOJSON_USE_INT64
#endif
#include <jwt-cpp/jwt.h>
#include <picojson/picojson.h>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

using scitokens_test::SecureTempDir;

namespace {

const char ec_private[] =
    "-----BEGIN EC PRIVATE KEY-----\n"
    "MHcCAQEEIESSMxT7PLTR9A/aqd+CM0/6vv6fQWqDm0mNx8uE9EbpoAoGCCqGSM49\n"
    "AwEHoUQDQgAE1i+ImZ//iQhOPh0OMfZzdbmPH+3G1ouWezolCugQYWIRqNmwq3zR\n"
    "EnTbe4EmymTpJ1MJTPP/tCEUP3G/QqQuhA==\n"
    "-----END EC PRIVATE KEY-----\n";

const char ec_public[] =
    "-----BEGIN PUBLIC KEY-----\n"
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE1i+ImZ//iQhOPh0OMfZzdbmPH+3G\n"
    "1ouWezolCugQYWIRqNmwq3zREnTbe4EmymTpJ1MJTPP/tCEUP3G/QqQuhA==\n"
    "-----END PUBLIC KEY-----\n";

const char ec_private_2[] =
    "-----BEGIN EC PRIVATE KEY-----\n"
    "MHcCAQEEIJH6NpWPHcM7wxL/bv89Nezug+KEUQjI9fZxhrBHNA1ioAoGCCqGSM49\n"
    "AwEHoUQDQgAEb8M7AxRN+DmbfYOoA6DeHCcSeA+kXWCq4E/g2ME/uBOdP8RE0tql\n"
    "e8fxYcaPikgMcppGq2ycTiLGgEYXgsq2JA==\n"
    "-----END EC PRIVATE KEY-----\n";

const char ec_public_2[] =
    "-----BEGIN PUBLIC KEY-----\n"
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEb8M7AxRN+DmbfYOoA6DeHCcSeA+k\n"
    "XWCq4E/g2ME/uBOdP8RE0tqle8fxYcaPikgMcppGq2ycTiLGgEYXgsq2JA==\n"
    "-----END PUBLIC KEY-----\n";

TEST(SciTokenTest, CreateToken) {
    SciToken token = scitoken_create(nullptr);
    ASSERT_TRUE(token != nullptr);
    scitoken_destroy(token);
}

TEST(SciTokenTest, SignToken) {
    char *err_msg = nullptr;

    std::unique_ptr<void, decltype(&scitoken_key_destroy)> mykey(
        scitoken_key_create("1", "ES256", ec_public, ec_private, &err_msg),
        scitoken_key_destroy);
    ASSERT_TRUE(mykey.get() != nullptr) << err_msg;

    std::unique_ptr<void, decltype(&scitoken_destroy)> mytoken(
        scitoken_create(mykey.get()), scitoken_destroy);
    ASSERT_TRUE(mytoken.get() != nullptr);

    auto rv = scitoken_set_claim_string(
        mytoken.get(), "iss", "https://demo.scitokens.org/gtest", &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    char *value;
    rv = scitoken_serialize(mytoken.get(), &value, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    EXPECT_TRUE(value != nullptr);
    std::unique_ptr<char, decltype(&free)> value_ptr(value, free);

    ASSERT_TRUE(strlen(value) > 50);
}

class SerializeTest : public ::testing::Test {
  protected:
    void SetUp() override {
        char *err_msg = nullptr;
        m_key = KeyPtr(
            scitoken_key_create("1", "ES256", ec_public, ec_private, &err_msg),
            scitoken_key_destroy);
        ASSERT_TRUE(m_key.get() != nullptr) << err_msg;

        m_token = TokenPtr(scitoken_create(m_key.get()), scitoken_destroy);
        ASSERT_TRUE(m_token.get() != nullptr);

        auto rv = scitoken_set_claim_string(
            m_token.get(), "iss", "https://demo.scitokens.org/gtest", &err_msg);
        ASSERT_TRUE(rv == 0) << err_msg;

        rv = scitoken_store_public_ec_key("https://demo.scitokens.org/gtest",
                                          "1", ec_public, &err_msg);
        ASSERT_TRUE(rv == 0) << err_msg;

        scitoken_set_lifetime(m_token.get(), 60);

        m_audiences_array.push_back("https://demo.scitokens.org/");
        m_audiences_array.push_back(nullptr);

        const char *groups[3] = {nullptr, nullptr, nullptr};
        const char group0[] = "group0";
        const char group1[] = "group1";
        groups[0] = group0;
        groups[1] = group1;
        rv = scitoken_set_claim_string_list(m_token.get(), "groups", groups,
                                            &err_msg);
        ASSERT_TRUE(rv == 0) << err_msg;

        m_read_token.reset(scitoken_create(nullptr));
        ASSERT_TRUE(m_read_token.get() != nullptr);
    }

    using KeyPtr = std::unique_ptr<void, decltype(&scitoken_key_destroy)>;
    KeyPtr m_key{nullptr, scitoken_key_destroy};

    using TokenPtr = std::unique_ptr<void, decltype(&scitoken_destroy)>;
    TokenPtr m_token{nullptr, scitoken_destroy};

    std::vector<const char *> m_audiences_array;

    TokenPtr m_read_token{nullptr, scitoken_destroy};
};

TEST_F(SerializeTest, VerifyTest) {

    char *err_msg = nullptr;

    char *token_value = nullptr;
    auto rv = scitoken_serialize(m_token.get(), &token_value, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    std::unique_ptr<char, decltype(&free)> token_value_ptr(token_value, free);

    rv = scitoken_deserialize_v2(token_value, m_read_token.get(), nullptr,
                                 &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    char *value;
    rv = scitoken_get_claim_string(m_read_token.get(), "iss", &value, &err_msg);
    ASSERT_TRUE(value != nullptr);
    ASSERT_TRUE(rv == 0) << err_msg;
    std::unique_ptr<char, decltype(&free)> value_ptr(value, free);
    EXPECT_STREQ(value, "https://demo.scitokens.org/gtest");
    value_ptr.reset();

    rv = scitoken_get_claim_string(m_read_token.get(), "doesnotexist", &value,
                                   &err_msg);
    free(err_msg);
    EXPECT_FALSE(rv == 0);
}

TEST_F(SerializeTest, TestStringList) {
    char *err_msg = nullptr;

    char **value;
    auto rv = scitoken_get_claim_string_list(m_token.get(), "groups", &value,
                                             &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    ASSERT_TRUE(value != nullptr);

    ASSERT_TRUE(value[0] != nullptr);
    EXPECT_STREQ(value[0], "group0");

    ASSERT_TRUE(value[1] != nullptr);
    EXPECT_STREQ(value[1], "group1");

    EXPECT_TRUE(value[2] == nullptr);
    scitoken_free_string_list(value);
}

TEST_F(SerializeTest, VerifyWLCGTest) {

    char *err_msg = nullptr;

    char *token_value = nullptr;
    scitoken_set_serialize_profile(m_token.get(), SciTokenProfile::WLCG_1_0);
    auto rv = scitoken_serialize(m_token.get(), &token_value, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    std::unique_ptr<char, decltype(&free)> token_value_ptr(token_value, free);

    // Accepts any profile.
    rv = scitoken_deserialize_v2(token_value, m_read_token.get(), nullptr,
                                 &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    char *value;
    rv = scitoken_get_claim_string(m_read_token.get(), "wlcg.ver", &value,
                                   &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    ASSERT_TRUE(value != nullptr);
    std::unique_ptr<char, decltype(&free)> value_ptr(value, free);
    EXPECT_STREQ(value, "1.0");

    value_ptr.reset();
    rv = scitoken_get_claim_string(m_read_token.get(), "ver", &value, &err_msg);
    free(err_msg);
    err_msg = nullptr;
    EXPECT_FALSE(rv == 0);

    // Accepts only a WLCG token
    scitoken_set_deserialize_profile(m_read_token.get(),
                                     SciTokenProfile::WLCG_1_0);
    rv = scitoken_deserialize_v2(token_value, m_read_token.get(), nullptr,
                                 &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    // Accepts only SciToken 1.0; should fail.
    scitoken_set_deserialize_profile(m_read_token.get(),
                                     SciTokenProfile::SCITOKENS_1_0);
    rv = scitoken_deserialize_v2(token_value, m_read_token.get(), nullptr,
                                 &err_msg);
    free(err_msg);
    ASSERT_FALSE(rv == 0);
}

TEST_F(SerializeTest, FailVerifyToken) {
    char *err_msg = nullptr;

    std::unique_ptr<void, decltype(&scitoken_key_destroy)> mykey(
        scitoken_key_create("1", "ES256", ec_public_2, ec_private_2, &err_msg),
        scitoken_key_destroy);
    ASSERT_TRUE(mykey.get() != nullptr) << err_msg;

    std::unique_ptr<void, decltype(&scitoken_destroy)> mytoken(
        scitoken_create(mykey.get()), scitoken_destroy);
    ASSERT_TRUE(mytoken.get() != nullptr);

    auto rv = scitoken_set_claim_string(
        mytoken.get(), "iss", "https://demo.scitokens.org/gtest", &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    char *value;
    rv = scitoken_serialize(mytoken.get(), &value, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    EXPECT_TRUE(value != nullptr);
    std::unique_ptr<char, decltype(&free)> value_ptr(value, free);
    EXPECT_TRUE(strlen(value) > 50);

    // Should fail; we signed it with the wrong public key.
    rv = scitoken_deserialize_v2(value, m_read_token.get(), nullptr, &err_msg);
    free(err_msg);
    EXPECT_FALSE(rv == 0);
}

TEST_F(SerializeTest, VerifyATJWTTest) {

    char *err_msg = nullptr;

    // Serialize as at+jwt token.
    char *token_value = nullptr;
    scitoken_set_serialize_profile(m_token.get(), SciTokenProfile::AT_JWT);
    auto rv = scitoken_serialize(m_token.get(), &token_value, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    std::unique_ptr<char, decltype(&free)> token_value_ptr(token_value, free);

    // Accepts any profile.
    rv = scitoken_deserialize_v2(token_value, m_read_token.get(), nullptr,
                                 &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    // Accepts only an at+jwt token, should work with at+jwt token
    scitoken_set_deserialize_profile(m_read_token.get(),
                                     SciTokenProfile::AT_JWT);
    rv = scitoken_deserialize_v2(token_value, m_read_token.get(), nullptr,
                                 &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    // Accepts only SciToken 2.0; should fail
    scitoken_set_deserialize_profile(m_read_token.get(),
                                     SciTokenProfile::SCITOKENS_2_0);
    rv = scitoken_deserialize_v2(token_value, m_read_token.get(), nullptr,
                                 &err_msg);
    free(err_msg);
    ASSERT_FALSE(rv == 0);
}

TEST_F(SerializeTest, FailVerifyATJWTTest) {

    char *err_msg = nullptr;

    // Serialize as "compat" token.
    char *token_value = nullptr;
    scitoken_set_serialize_profile(m_token.get(), SciTokenProfile::COMPAT);
    auto rv = scitoken_serialize(m_token.get(), &token_value, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    std::unique_ptr<char, decltype(&free)> token_value_ptr(token_value, free);

    // Accepts any profile.
    rv = scitoken_deserialize_v2(token_value, m_read_token.get(), nullptr,
                                 &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    // Accepts only an at+jwt token, should fail with COMPAT token
    scitoken_set_deserialize_profile(m_read_token.get(),
                                     SciTokenProfile::AT_JWT);
    rv = scitoken_deserialize_v2(token_value, m_read_token.get(), nullptr,
                                 &err_msg);
    free(err_msg);
    ASSERT_FALSE(rv == 0);
}

TEST_F(SerializeTest, EnforcerTest) {
    /*
     * Test that the enforcer works and returns an err_msg
     */
    char *err_msg = nullptr;

    auto rv = scitoken_set_claim_string(
        m_token.get(), "aud", "https://demo.scitokens.org/", &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    auto enforcer = enforcer_create("https://demo.scitokens.org/gtest",
                                    &m_audiences_array[0], &err_msg);
    ASSERT_TRUE(enforcer != nullptr) << err_msg;

    Acl acl;
    acl.authz = "read";
    acl.resource = "/stuff";

    rv = scitoken_set_claim_string(m_token.get(), "scope", "read:/blah",
                                   &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    rv = scitoken_set_claim_string(m_token.get(), "ver", "scitoken:2.0",
                                   &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    char *token_value = nullptr;
    rv = scitoken_serialize(m_token.get(), &token_value, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    std::unique_ptr<char, decltype(&free)> token_value_ptr(token_value, free);

    rv = scitoken_deserialize_v2(token_value, m_read_token.get(), nullptr,
                                 &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    free(err_msg);

    rv = enforcer_test(enforcer, m_read_token.get(), &acl, &err_msg);
    ASSERT_STREQ(
        err_msg,
        "token verification failed: 'scope' claim verification failed.");
    ASSERT_TRUE(rv == -1) << err_msg;
    free(err_msg);
    enforcer_destroy(enforcer);
}

TEST_F(SerializeTest, EnforcerScopeTest) {
    char *err_msg = nullptr;

    auto rv = scitoken_set_claim_string(
        m_token.get(), "aud", "https://demo.scitokens.org/", &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    auto enforcer = enforcer_create("https://demo.scitokens.org/gtest",
                                    &m_audiences_array[0], &err_msg);
    ASSERT_TRUE(enforcer != nullptr) << err_msg;

    scitoken_set_serialize_profile(m_token.get(), SciTokenProfile::WLCG_1_0);

    rv = scitoken_set_claim_string(
        m_token.get(), "scope",
        "storage.modify:/ storage.read:/ openid offline_access", &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    char *token_value = nullptr;
    rv = scitoken_serialize(m_token.get(), &token_value, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    rv = scitoken_deserialize_v2(token_value, m_read_token.get(), nullptr,
                                 &err_msg);
    free(token_value);
    ASSERT_TRUE(rv == 0) << err_msg;

    Acl *acls;
    enforcer_generate_acls(enforcer, m_read_token.get(), &acls, &err_msg);
    ASSERT_TRUE(acls != nullptr) << err_msg;
    int idx = 0;
    bool found_read = false;
    bool found_write = false;
    while (acls[idx].resource && acls[idx++].authz) {
        auto resource = acls[idx - 1].resource;
        auto authz = acls[idx - 1].authz;
        if (strcmp(authz, "read") == 0) {
            found_read = true;
            ASSERT_STREQ(resource, "/");
        } else if (strcmp(authz, "write") == 0) {
            found_write = true;
            ASSERT_STREQ(resource, "/");
        }
    }
    enforcer_acl_free(acls);
    enforcer_destroy(enforcer);
    ASSERT_TRUE(found_read);
    ASSERT_TRUE(found_write);
}

TEST_F(SerializeTest, EnforcerScopeRespectsPathBoundaries) {
    char *err_msg = nullptr;

    auto rv = scitoken_set_claim_string(
        m_token.get(), "aud", "https://demo.scitokens.org/", &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    auto enforcer = enforcer_create("https://demo.scitokens.org/gtest",
                                    &m_audiences_array[0], &err_msg);
    ASSERT_TRUE(enforcer != nullptr) << err_msg;

    rv = scitoken_set_claim_string(m_token.get(), "scope", "read:/john",
                                   &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    rv = scitoken_set_claim_string(m_token.get(), "ver", "scitoken:2.0",
                                   &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    char *token_value = nullptr;
    rv = scitoken_serialize(m_token.get(), &token_value, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    std::unique_ptr<char, decltype(&free)> token_value_ptr(token_value, free);

    rv = scitoken_deserialize_v2(token_value, m_read_token.get(), nullptr,
                                 &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    free(err_msg);
    err_msg = nullptr;

    auto expect_access = [&](const char *resource, bool allowed) {
        Acl acl;
        acl.authz = "read";
        acl.resource = resource;

        int acl_rv =
            enforcer_test(enforcer, m_read_token.get(), &acl, &err_msg);
        if (allowed) {
            EXPECT_EQ(acl_rv, 0) << (err_msg ? err_msg : "unexpected denial");
            EXPECT_EQ(err_msg, nullptr);
        } else {
            EXPECT_EQ(acl_rv, -1);
            ASSERT_NE(err_msg, nullptr);
            EXPECT_STREQ(err_msg, "token verification failed: 'scope' claim "
                                  "verification failed.");
        }
        free(err_msg);
        err_msg = nullptr;
    };

    expect_access("/john", true);
    expect_access("/john/file", true);
    expect_access("/johnathan", false);
    expect_access("/johnny", false);

    enforcer_destroy(enforcer);
}

TEST_F(SerializeTest, EnforcerRootScopeAllowsNormalizedAbsolutePaths) {
    char *err_msg = nullptr;

    auto rv = scitoken_set_claim_string(
        m_token.get(), "aud", "https://demo.scitokens.org/", &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    auto enforcer = enforcer_create("https://demo.scitokens.org/gtest",
                                    &m_audiences_array[0], &err_msg);
    ASSERT_TRUE(enforcer != nullptr) << err_msg;

    rv = scitoken_set_claim_string(m_token.get(), "scope", "read:/", &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    rv = scitoken_set_claim_string(m_token.get(), "ver", "scitoken:2.0",
                                   &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    char *token_value = nullptr;
    rv = scitoken_serialize(m_token.get(), &token_value, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    std::unique_ptr<char, decltype(&free)> token_value_ptr(token_value, free);

    rv = scitoken_deserialize_v2(token_value, m_read_token.get(), nullptr,
                                 &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    free(err_msg);
    err_msg = nullptr;

    Acl acl;
    acl.authz = "read";
    acl.resource = "/users/alice/project/file.txt";

    rv = enforcer_test(enforcer, m_read_token.get(), &acl, &err_msg);
    EXPECT_EQ(rv, 0) << (err_msg ? err_msg : "unexpected denial");
    EXPECT_EQ(err_msg, nullptr);
    free(err_msg);

    enforcer_destroy(enforcer);
}

TEST_F(SerializeTest, EnforcerCompatWriteScopeRespectsPathBoundaries) {
    char *err_msg = nullptr;

    auto rv = scitoken_set_claim_string(
        m_token.get(), "aud", "https://demo.scitokens.org/", &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    auto enforcer = enforcer_create("https://demo.scitokens.org/gtest",
                                    &m_audiences_array[0], &err_msg);
    ASSERT_TRUE(enforcer != nullptr) << err_msg;

    scitoken_set_serialize_profile(m_token.get(), SciTokenProfile::WLCG_1_0);
    rv = scitoken_set_claim_string(m_token.get(), "scope",
                                   "compute.modify compute.create "
                                   "compute.cancel",
                                   &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    char *token_value = nullptr;
    rv = scitoken_serialize(m_token.get(), &token_value, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    std::unique_ptr<char, decltype(&free)> token_value_ptr(token_value, free);

    rv = scitoken_deserialize_v2(token_value, m_read_token.get(), nullptr,
                                 &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    free(err_msg);
    err_msg = nullptr;

    auto expect_access = [&](const char *resource, bool allowed) {
        Acl acl;
        acl.authz = "condor";
        acl.resource = resource;

        int acl_rv =
            enforcer_test(enforcer, m_read_token.get(), &acl, &err_msg);
        if (allowed) {
            EXPECT_EQ(acl_rv, 0) << (err_msg ? err_msg : "unexpected denial");
            EXPECT_EQ(err_msg, nullptr);
        } else {
            EXPECT_EQ(acl_rv, -1);
            ASSERT_NE(err_msg, nullptr);
            EXPECT_STREQ(err_msg, "token verification failed: 'scope' claim "
                                  "verification failed.");
        }
        free(err_msg);
        err_msg = nullptr;
    };

    expect_access("/WRITE", true);
    expect_access("/WRITE/job/123", true);
    expect_access("/WRITEUP", false);

    enforcer_destroy(enforcer);
}

TEST_F(SerializeTest, EnforcerRejectsTraversalInScopePaths) {
    char *err_msg = nullptr;

    auto rv = scitoken_set_claim_string(
        m_token.get(), "aud", "https://demo.scitokens.org/", &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    auto enforcer = enforcer_create("https://demo.scitokens.org/gtest",
                                    &m_audiences_array[0], &err_msg);
    ASSERT_TRUE(enforcer != nullptr) << err_msg;

    rv = scitoken_set_claim_string(m_token.get(), "ver", "scitoken:2.0",
                                   &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    auto expect_scope_access = [&](const char *scope, const char *resource,
                                   bool allowed) {
        int local_rv =
            scitoken_set_claim_string(m_token.get(), "scope", scope, &err_msg);
        ASSERT_TRUE(local_rv == 0) << err_msg;

        char *token_value = nullptr;
        local_rv = scitoken_serialize(m_token.get(), &token_value, &err_msg);
        ASSERT_TRUE(local_rv == 0) << err_msg;
        std::unique_ptr<char, decltype(&free)> token_value_ptr(token_value,
                                                               free);

        local_rv = scitoken_deserialize_v2(token_value, m_read_token.get(),
                                           nullptr, &err_msg);
        ASSERT_TRUE(local_rv == 0) << err_msg;
        free(err_msg);
        err_msg = nullptr;

        Acl acl;
        acl.authz = "read";
        acl.resource = resource;

        local_rv = enforcer_test(enforcer, m_read_token.get(), &acl, &err_msg);
        if (allowed) {
            EXPECT_EQ(local_rv, 0) << (err_msg ? err_msg : "unexpected denial");
            EXPECT_EQ(err_msg, nullptr);
        } else {
            EXPECT_EQ(local_rv, -1);
            ASSERT_NE(err_msg, nullptr);
            EXPECT_STREQ(err_msg, "token verification failed: 'scope' claim "
                                  "verification failed.");
        }
        free(err_msg);
        err_msg = nullptr;
    };

    expect_scope_access("read:/home/user1/..", "/home/user2", false);
    expect_scope_access("read:/anything/..", "/etc/passwd", false);
    expect_scope_access("read:/foo/%2e%2e/bar", "/bar", false);
    expect_scope_access("read:/foo/%2E%2e/bar", "/bar", false);
    expect_scope_access("read:/foo/%252e%252e/bar", "/bar", false);
    expect_scope_access("read:/home/user1/docs", "/home/user1/docs/file.txt",
                        true);

    enforcer_destroy(enforcer);
}

TEST_F(SerializeTest, EnforcerSafelyNormalizesRequestedPathTraversal) {
    char *err_msg = nullptr;

    auto rv = scitoken_set_claim_string(
        m_token.get(), "aud", "https://demo.scitokens.org/", &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    auto enforcer = enforcer_create("https://demo.scitokens.org/gtest",
                                    &m_audiences_array[0], &err_msg);
    ASSERT_TRUE(enforcer != nullptr) << err_msg;

    rv = scitoken_set_claim_string(m_token.get(), "scope", "read:/safe",
                                   &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    rv = scitoken_set_claim_string(m_token.get(), "ver", "scitoken:2.0",
                                   &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    char *token_value = nullptr;
    rv = scitoken_serialize(m_token.get(), &token_value, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    std::unique_ptr<char, decltype(&free)> token_value_ptr(token_value, free);

    rv = scitoken_deserialize_v2(token_value, m_read_token.get(), nullptr,
                                 &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    free(err_msg);
    err_msg = nullptr;

    Acl acl;
    acl.authz = "read";
    acl.resource = "/../../safe/file.txt";

    rv = enforcer_test(enforcer, m_read_token.get(), &acl, &err_msg);
    EXPECT_EQ(rv, 0) << (err_msg ? err_msg : "unexpected denial");
    EXPECT_EQ(err_msg, nullptr);
    free(err_msg);

    enforcer_destroy(enforcer);
}

} // namespace

TEST_F(SerializeTest, DeserializeAsyncTest) {
    char *err_msg = nullptr;

    // Serialize as "compat" token.
    char *token_value = nullptr;
    scitoken_set_serialize_profile(m_token.get(), SciTokenProfile::COMPAT);
    auto rv = scitoken_serialize(m_token.get(), &token_value, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    std::unique_ptr<char, decltype(&free)> token_value_ptr(token_value, free);

    SciToken scitoken;
    SciTokenStatus status;

    // Accepts any profile.
    rv = scitoken_deserialize_start(token_value, &scitoken, nullptr, &status,
                                    &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    // Accepts only an at+jwt token, should fail with COMPAT token
    while (rv == 0 && status) {
        rv = scitoken_deserialize_continue(&scitoken, &status, &err_msg);
        ASSERT_TRUE(rv == 0) << err_msg;
    }
    scitoken_destroy(scitoken);
}

TEST_F(SerializeTest, FailDeserializeAsyncTest) {
    char *err_msg = nullptr;

    std::unique_ptr<void, decltype(&scitoken_key_destroy)> mykey(
        scitoken_key_create("1", "ES256", ec_public_2, ec_private_2, &err_msg),
        scitoken_key_destroy);
    ASSERT_TRUE(mykey.get() != nullptr) << err_msg;

    std::unique_ptr<void, decltype(&scitoken_destroy)> mytoken(
        scitoken_create(mykey.get()), scitoken_destroy);
    ASSERT_TRUE(mytoken.get() != nullptr);

    auto rv = scitoken_set_claim_string(
        mytoken.get(), "iss", "https://demo.scitokens.org/gtest", &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    char *value;
    rv = scitoken_serialize(mytoken.get(), &value, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    EXPECT_TRUE(value != nullptr);
    std::unique_ptr<char, decltype(&free)> value_ptr(value, free);
    EXPECT_TRUE(strlen(value) > 50);

    char *token_value = nullptr;
    std::unique_ptr<char, decltype(&free)> token_value_ptr(token_value, free);

    SciToken scitoken;
    SciTokenStatus status;

    // Accepts any profile.
    rv = scitoken_deserialize_start(value, &scitoken, nullptr, &status,
                                    &err_msg);
    EXPECT_FALSE(rv == 0) << err_msg;
    free(err_msg);
    err_msg = nullptr;

    // Accepts only an at+jwt token, should fail with COMPAT token
    while (rv == 0 && status) {
        rv = scitoken_deserialize_continue(&scitoken, &status, &err_msg);
        EXPECT_FALSE(rv == 0) << err_msg;
        free(err_msg);
        err_msg = nullptr;
    }
}

TEST_F(SerializeTest, ExplicitTime) {
    char *err_msg = nullptr;

    scitoken_set_serialize_profile(m_token.get(), SciTokenProfile::WLCG_1_0);
    auto rv = scitoken_set_claim_string(m_token.get(), "scope",
                                        "storage.read:/", &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    char *token_value = nullptr;
    rv = scitoken_serialize(m_token.get(), &token_value, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    rv = scitoken_deserialize_v2(token_value, m_read_token.get(), nullptr,
                                 &err_msg);
    free(token_value);
    ASSERT_TRUE(rv == 0) << err_msg;

    auto enforcer = enforcer_create("https://demo.scitokens.org/gtest",
                                    &m_audiences_array[0], &err_msg);
    ASSERT_TRUE(enforcer != nullptr) << err_msg;
    Acl *acls;
    rv = enforcer_generate_acls(enforcer, m_read_token.get(), &acls, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    ASSERT_TRUE(acls != nullptr);
    enforcer_acl_free(acls);

    enforcer_set_time(enforcer, time(NULL), &err_msg);
    rv = enforcer_generate_acls(enforcer, m_read_token.get(), &acls, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    enforcer_set_time(enforcer, time(NULL) + 100, &err_msg);
    enforcer_acl_free(acls);
    rv = enforcer_generate_acls(enforcer, m_read_token.get(), &acls, &err_msg);
    free(err_msg);
    err_msg = nullptr;
    ASSERT_FALSE(rv == 0);

    enforcer_set_time(enforcer, time(NULL) - 100, &err_msg);
    rv = enforcer_generate_acls(enforcer, m_read_token.get(), &acls, &err_msg);
    ASSERT_FALSE(rv == 0);
    free(err_msg);

    enforcer_destroy(enforcer);
}

// Without enforcer_set_time, an Enforcer checks exp/nbf/iat against the time
// of each call, not the time it was created.
TEST_F(SerializeTest, EnforcerUsesCurrentTime) {
    char *err_msg = nullptr;

    auto enforcer = enforcer_create("https://demo.scitokens.org/gtest",
                                    &m_audiences_array[0], &err_msg);
    ASSERT_TRUE(enforcer != nullptr) << err_msg;
    std::unique_ptr<void, decltype(&enforcer_destroy)> enforcer_ptr(
        enforcer, enforcer_destroy);

    // The token's iat and nbf are now later than the Enforcer's creation.
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));

    scitoken_set_serialize_profile(m_token.get(), SciTokenProfile::WLCG_1_0);
    auto rv = scitoken_set_claim_string(m_token.get(), "scope",
                                        "storage.read:/", &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    scitoken_set_lifetime(m_token.get(), 2);

    char *token_value = nullptr;
    rv = scitoken_serialize(m_token.get(), &token_value, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    rv = scitoken_deserialize_v2(token_value, m_read_token.get(), nullptr,
                                 &err_msg);
    free(token_value);
    ASSERT_TRUE(rv == 0) << err_msg;

    Acl *acls = nullptr;
    rv = enforcer_generate_acls(enforcer, m_read_token.get(), &acls, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    ASSERT_TRUE(acls != nullptr);
    enforcer_acl_free(acls);

    // Let the token expire; the same Enforcer must now reject it.
    std::this_thread::sleep_for(std::chrono::seconds(3));
    acls = nullptr;
    rv = enforcer_generate_acls(enforcer, m_read_token.get(), &acls, &err_msg);
    ASSERT_FALSE(rv == 0);
    ASSERT_TRUE(err_msg != nullptr);
    EXPECT_NE(std::string(err_msg).find("expired"), std::string::npos)
        << err_msg;
    free(err_msg);
}

TEST_F(SerializeTest, GetExpirationErrorHandling) {
    char *err_msg = nullptr;

    // Test NULL token handling
    long long expiry;
    auto rv = scitoken_get_expiration(nullptr, &expiry, &err_msg);
    ASSERT_FALSE(rv == 0);
    ASSERT_TRUE(err_msg != nullptr);
    EXPECT_STREQ(err_msg, "Token cannot be NULL");
    free(err_msg);
    err_msg = nullptr;

    // Test NULL expiry parameter handling
    rv = scitoken_get_expiration(m_token.get(), nullptr, &err_msg);
    ASSERT_FALSE(rv == 0);
    ASSERT_TRUE(err_msg != nullptr);
    EXPECT_STREQ(err_msg, "Expiry output parameter cannot be NULL");
    free(err_msg);
    err_msg = nullptr;

    // Test normal operation works
    char *token_value = nullptr;
    rv = scitoken_serialize(m_token.get(), &token_value, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    rv = scitoken_deserialize_v2(token_value, m_read_token.get(), nullptr,
                                 &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    rv = scitoken_get_expiration(m_read_token.get(), &expiry, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    ASSERT_TRUE(expiry > 0);

    free(token_value);
}

class SerializeNoKidTest : public ::testing::Test {
  protected:
    void SetUp() override {
        char *err_msg = nullptr;
        m_key = KeyPtr(scitoken_key_create("none", "ES256", ec_public,
                                           ec_private, &err_msg),
                       scitoken_key_destroy);
        ASSERT_TRUE(m_key.get() != nullptr) << err_msg;

        m_token = TokenPtr(scitoken_create(m_key.get()), scitoken_destroy);
        ASSERT_TRUE(m_token.get() != nullptr);

        auto rv = scitoken_set_claim_string(
            m_token.get(), "iss", "https://demo.scitokens.org/gtest", &err_msg);
        ASSERT_TRUE(rv == 0) << err_msg;

        rv = scitoken_store_public_ec_key("https://demo.scitokens.org/gtest",
                                          "1", ec_public, &err_msg);
        ASSERT_TRUE(rv == 0) << err_msg;

        scitoken_set_lifetime(m_token.get(), 60);

        m_audiences_array.push_back("https://demo.scitokens.org/");
        m_audiences_array.push_back(nullptr);

        const char *groups[3] = {nullptr, nullptr, nullptr};
        const char group0[] = "group0";
        const char group1[] = "group1";
        groups[0] = group0;
        groups[1] = group1;
        rv = scitoken_set_claim_string_list(m_token.get(), "groups", groups,
                                            &err_msg);
        ASSERT_TRUE(rv == 0) << err_msg;

        m_read_token.reset(scitoken_create(nullptr));
        ASSERT_TRUE(m_read_token.get() != nullptr);
    }

    using KeyPtr = std::unique_ptr<void, decltype(&scitoken_key_destroy)>;
    KeyPtr m_key{nullptr, scitoken_key_destroy};

    using TokenPtr = std::unique_ptr<void, decltype(&scitoken_destroy)>;
    TokenPtr m_token{nullptr, scitoken_destroy};

    std::vector<const char *> m_audiences_array;

    TokenPtr m_read_token{nullptr, scitoken_destroy};
};

TEST_F(SerializeNoKidTest, VerifyATJWTTest) {

    char *err_msg = nullptr;

    // Serialize as at+jwt token.
    char *token_value = nullptr;
    scitoken_set_serialize_profile(m_token.get(), SciTokenProfile::AT_JWT);
    auto rv = scitoken_serialize(m_token.get(), &token_value, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    std::unique_ptr<char, decltype(&free)> token_value_ptr(token_value, free);

    // Accepts any profile.
    rv = scitoken_deserialize_v2(token_value, m_read_token.get(), nullptr,
                                 &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    // Accepts only an at+jwt token, should work with at+jwt token
    scitoken_set_deserialize_profile(m_read_token.get(),
                                     SciTokenProfile::AT_JWT);
    rv = scitoken_deserialize_v2(token_value, m_read_token.get(), nullptr,
                                 &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    // Accepts only SciToken 2.0; should fail
    scitoken_set_deserialize_profile(m_read_token.get(),
                                     SciTokenProfile::SCITOKENS_2_0);
    rv = scitoken_deserialize_v2(token_value, m_read_token.get(), nullptr,
                                 &err_msg);
    free(err_msg);
    ASSERT_FALSE(rv == 0);
}

class KeycacheTest : public ::testing::Test {
  protected:
    std::string demo_scitokens_url = "https://demo.scitokens.org";

    static int64_t get_next_update_from_metadata(const std::string &metadata) {
        picojson::value root;
        std::string err = picojson::parse(root, metadata);
        if (!err.empty() || !root.is<picojson::object>()) {
            return -1;
        }
        auto &root_obj = root.get<picojson::object>();
        auto nu_it = root_obj.find("next_update");
        if (nu_it != root_obj.end() && nu_it->second.is<int64_t>()) {
            return nu_it->second.get<int64_t>();
        }
        return -1;
    }

    // Check that a JWKS fetched from the live demo.scitokens.org server
    // contains every key in `expected` with identical key material.  The
    // live server may publish additional keys (e.g. new algorithms), so extra
    // entries in `actual` are tolerated.
    static ::testing::AssertionResult
    JwksContainsKeys(const std::string &expected, const std::string &actual) {
        picojson::value expected_val, actual_val;
        std::string err = picojson::parse(expected_val, expected);
        if (!err.empty()) {
            return ::testing::AssertionFailure()
                   << "Failed to parse expected JWKS: " << err;
        }
        err = picojson::parse(actual_val, actual);
        if (!err.empty()) {
            return ::testing::AssertionFailure()
                   << "Failed to parse actual JWKS: " << err << "\n"
                   << actual;
        }
        if (!actual_val.is<picojson::object>() ||
            !actual_val.contains("keys") ||
            !actual_val.get("keys").is<picojson::array>()) {
            return ::testing::AssertionFailure()
                   << "Actual JWKS has no 'keys' array:\n"
                   << actual;
        }
        const auto &actual_keys = actual_val.get("keys").get<picojson::array>();
        const auto &expected_keys =
            expected_val.get("keys").get<picojson::array>();
        for (const auto &expected_key : expected_keys) {
            const auto &kid = expected_key.get("kid").to_str();
            const picojson::value *match = nullptr;
            for (const auto &actual_key : actual_keys) {
                if (actual_key.is<picojson::object>() &&
                    actual_key.contains("kid") &&
                    actual_key.get("kid").to_str() == kid) {
                    match = &actual_key;
                    break;
                }
            }
            if (!match) {
                return ::testing::AssertionFailure()
                       << "Key '" << kid << "' missing from JWKS:\n"
                       << actual;
            }
            if (!(*match == expected_key)) {
                return ::testing::AssertionFailure()
                       << "Key '" << kid
                       << "' differs.\nExpected: " << expected_key.serialize()
                       << "\nActual:   " << match->serialize();
            }
        }
        return ::testing::AssertionSuccess();
    }

    // Several tests change the keycache intervals; restore them so a later
    // test (e.g. LoadJwksTest after RefreshExpiredTest) doesn't run with an
    // expiration interval of 0 and see its cached keys expire mid-test.
    int original_update_interval = 0;
    int original_expiration_interval = 0;

    void SetUp() override {
        char *err_msg = nullptr;
        original_update_interval =
            scitoken_config_get_int("keycache.update_interval_s", &err_msg);
        original_expiration_interval =
            scitoken_config_get_int("keycache.expiration_interval_s", &err_msg);
        auto rv = keycache_set_jwks(demo_scitokens_url.c_str(),
                                    demo_scitokens.c_str(), &err_msg);
        ASSERT_TRUE(rv == 0) << err_msg;
    }

    void TearDown() override {
        char *err_msg = nullptr;
        scitoken_config_set_int("keycache.update_interval_s",
                                original_update_interval, &err_msg);
        scitoken_config_set_int("keycache.expiration_interval_s",
                                original_expiration_interval, &err_msg);
    }

    // Reference copy of the RS256 and ES256 keys at
    // https://demo.scitokens.org/oauth2/certs; may need to be updated
    // periodically.  The live server may publish additional keys, so tests
    // that fetch from it use JwksContainsKeys() rather than exact equality.
    std::string demo_scitokens =
        "{\"keys\":[{\"alg\":\"RS256\",\"e\":\"AQAB\",\"kid\":\"key-rs256\","
        "\"kty\":\"RSA\",\"n\":\"uGDGTLXnqh3mfopjys6sFUBvFl3F4Qt6NEYphq_u_"
        "aBhtN1X9NEyb78uB_"
        "I1KjciJNGLIQU0ECsJiFx6qV1hR9xE1dPyrS3bU92AVtnBrvzUtTU-aUZAmZQiuAC_rC0-"
        "z_"
        "TOQr6qJkkUgZtxR9n9op55ZBpRfZD5dzhkW4Dm146vfTKt0D4cIMoMNJS5xQx9nibeB4E8"
        "hryZDW_"
        "fPeD0XZDcpByNyP0jFDYkxdUtQFvyRpz4WMZ4ejUfvW3gf4LRAfGZJtMnsZ7ZW4RfoQbhi"
        "XKMfWeBEjQDiXh0r-KuZLykxhYJtpf7fTnPna753IzMgRMmW3F69iQn2LQN3LoSMw==\","
        "\"use\":\"sig\"},{\"alg\":\"ES256\",\"kid\":\"key-es256\",\"kty\":"
        "\"EC\",\"use\":\"sig\",\"x\":"
        "\"ncSCrGTBTXXOhNiAOTwNdPjwRz1hVY4saDNiHQK9Bh4=\",\"y\":"
        "\"sCsFXvx7FAAklwq3CzRCBcghqZOFPB2dKUayS6LY_Lo=\"}]}";
    std::string demo_scitokens2 =
        "{\"keys\":[{\"alg\":\"ES256\",\"kid\":\"key-es256\",\"kty\":\"EC\","
        "\"use\":\"sig\",\"x\":\"ncSCrGTBTXXOhNiAOTwNdPjwRz1hVY4saDNiHQK9Bh4="
        "\",\"y\":\"sCsFXvx7FAAklwq3CzRCBcghqZOFPB2dKUayS6LY_Lo=\"}]}";
};

namespace {

class EnvGuard {
  public:
    EnvGuard(const std::string &name, const std::string &value) : m_name(name) {
        const char *prev = std::getenv(name.c_str());
        if (prev) {
            m_prev = prev;
            m_had_prev = true;
        }
        setenv(name.c_str(), value.c_str(), 1);
    }

    ~EnvGuard() {
        if (m_had_prev) {
            setenv(m_name.c_str(), m_prev.c_str(), 1);
        } else {
            unsetenv(m_name.c_str());
        }
    }

  private:
    std::string m_name;
    std::string m_prev;
    bool m_had_prev{false};
};

class ConfigStringGuard {
  public:
    ConfigStringGuard(const std::string &key, const std::string &value)
        : m_key(key) {
        char *prev = nullptr;
        char *err = nullptr;
        if (scitoken_config_get_str(key.c_str(), &prev, &err) == 0 && prev) {
            m_prev = prev;
            m_had_prev = true;
            free(prev);
        }
        if (err) {
            free(err);
        }

        char *err2 = nullptr;
        scitoken_config_set_str(key.c_str(), value.c_str(), &err2);
        if (err2) {
            free(err2);
        }
    }

    ~ConfigStringGuard() {
        char *err = nullptr;
        if (m_had_prev) {
            scitoken_config_set_str(m_key.c_str(), m_prev.c_str(), &err);
        } else {
            scitoken_config_set_str(m_key.c_str(), "", &err);
        }
        if (err) {
            free(err);
        }
    }

  private:
    std::string m_key;
    std::string m_prev;
    bool m_had_prev{false};
};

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

std::string make_cache_object(const std::string &issuer,
                              const std::string &jwks, int64_t expiration,
                              int64_t next_update = -1) {
    std::ostringstream ss;
    ss << "{\n  \"" << issuer << "\": {\n    \"expiration\": " << expiration;
    if (next_update >= 0) {
        ss << ",\n    \"next_update\": " << next_update;
    }
    ss << ",\n    \"jwks\": " << jwks << "\n  }\n}";
    return ss.str();
}

std::string get_first_kid(const std::string &jwks) {
    picojson::value root;
    std::string err = picojson::parse(root, jwks);
    if (!err.empty()) {
        return "";
    }
    if (!root.is<picojson::object>()) {
        return "";
    }
    auto &obj = root.get<picojson::object>();
    auto keys_it = obj.find("keys");
    if (keys_it == obj.end() || !keys_it->second.is<picojson::array>()) {
        return "";
    }
    auto &arr = keys_it->second.get<picojson::array>();
    if (arr.empty() || !arr[0].is<picojson::object>()) {
        return "";
    }
    auto kid_it = arr[0].get<picojson::object>().find("kid");
    if (kid_it == arr[0].get<picojson::object>().end() ||
        !kid_it->second.is<std::string>()) {
        return "";
    }
    return kid_it->second.get<std::string>();
}

void write_file(const std::string &path, const std::string &content) {
    std::ofstream ofs(path);
    ofs << content;
}

// Load the JWKS for an issuer and return its first key ID, or the error.
std::string load_first_kid(const std::string &issuer) {
    char *err_msg = nullptr;
    char *jwks = nullptr;
    int rv = keycache_load_jwks(issuer.c_str(), &jwks, &err_msg);
    std::unique_ptr<char, decltype(&free)> err_ptr(err_msg, free);
    std::unique_ptr<char, decltype(&free)> jwks_ptr(jwks, free);
    if (rv != 0) {
        return std::string("error: ") + (err_msg ? err_msg : "");
    }
    return get_first_kid(jwks);
}

// Get the JWKS holding a single PEM-encoded public EC key.
std::string make_ec_jwks(const std::string &kid, const char *public_pem) {
    const char *issuer = "https://make-ec-jwks.example";
    char *err_msg = nullptr;
    char *jwks = nullptr;
    if (scitoken_store_public_ec_key(issuer, kid.c_str(), public_pem,
                                     &err_msg) != 0 ||
        keycache_get_cached_jwks(issuer, &jwks, &err_msg) != 0) {
        free(err_msg);
        return "";
    }
    std::string result(jwks);
    free(jwks);
    return result;
}

// Sign a token with the given key and verify it.  Returns an empty string if
// the token is accepted and the error message otherwise.
std::string verify_ec_token(const std::string &issuer, const std::string &kid,
                            const char *public_pem, const char *private_pem) {
    char *err_msg = nullptr;
    std::unique_ptr<void, decltype(&scitoken_key_destroy)> key(
        scitoken_key_create(kid.c_str(), "ES256", public_pem, private_pem,
                            &err_msg),
        scitoken_key_destroy);
    std::unique_ptr<void, decltype(&scitoken_destroy)> token(
        scitoken_create(key.get()), scitoken_destroy);
    char *value = nullptr;
    if (!token ||
        scitoken_set_claim_string(token.get(), "iss", issuer.c_str(),
                                  &err_msg) != 0 ||
        scitoken_serialize(token.get(), &value, &err_msg) != 0) {
        free(err_msg);
        return "failed to create token";
    }
    std::unique_ptr<char, decltype(&free)> value_ptr(value, free);

    SciToken result = nullptr;
    int rv = scitoken_deserialize(value, &result, nullptr, &err_msg);
    std::unique_ptr<char, decltype(&free)> err_ptr(err_msg, free);
    if (rv != 0) {
        return err_msg && *err_msg ? err_msg : "unknown error";
    }
    scitoken_destroy(result);
    return "";
}

// Return a per-issuer monitoring counter, or -1 if it is not present.
int64_t get_issuer_counter(const std::string &issuer, const std::string &name) {
    char *err_msg = nullptr;
    char *json = nullptr;
    int rv = scitoken_get_monitoring_json(&json, &err_msg);
    std::unique_ptr<char, decltype(&free)> err_ptr(err_msg, free);
    std::unique_ptr<char, decltype(&free)> json_ptr(json, free);
    picojson::value root;
    if (rv != 0 || !picojson::parse(root, std::string(json)).empty()) {
        return -1;
    }
    const auto &stats = root.get("issuers").get(issuer);
    if (!stats.is<picojson::object>() || !stats.contains(name)) {
        return -1;
    }
    return static_cast<int64_t>(stats.get(name).get<double>());
}

} // namespace

TEST_F(KeycacheTest, RefreshTest) {
    char *err_msg = nullptr;
    auto rv = keycache_refresh_jwks(demo_scitokens_url.c_str(), &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    char *output_jwks;
    rv = keycache_get_cached_jwks(demo_scitokens_url.c_str(), &output_jwks,
                                  &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    ASSERT_TRUE(output_jwks != nullptr);
    std::string output_jwks_str(output_jwks);
    free(output_jwks);

    EXPECT_TRUE(JwksContainsKeys(demo_scitokens, output_jwks_str));
}

TEST_F(KeycacheTest, RefreshInvalid) {
    char *err_msg = nullptr, *jwks;
    auto rv =
        keycache_refresh_jwks("https://demo.scitokens.org/invalid", &err_msg);
    ASSERT_FALSE(rv == 0);
    free(err_msg);

    rv = keycache_get_cached_jwks("https://demo.scitokens.org/invalid", &jwks,
                                  &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    ASSERT_TRUE(jwks != nullptr);
    std::string jwks_str(jwks);
    free(jwks);

    EXPECT_EQ(jwks_str, "{\"keys\": []}");
}

TEST_F(KeycacheTest, GetInvalid) {
    char *err_msg = nullptr, *jwks;
    auto rv = keycache_get_cached_jwks("https://demo.scitokens.org/unknown",
                                       &jwks, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    ASSERT_TRUE(jwks != nullptr);
    std::string jwks_str(jwks);
    free(jwks);
}

TEST_F(KeycacheTest, GetTest) {
    char *err_msg = nullptr, *jwks;
    auto rv =
        keycache_get_cached_jwks(demo_scitokens_url.c_str(), &jwks, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    ASSERT_TRUE(jwks != nullptr);
    std::string jwks_str(jwks);
    free(jwks);

    EXPECT_EQ(demo_scitokens, jwks_str);
}

TEST_F(KeycacheTest, SetGetTest) {
    char *err_msg = nullptr;
    auto rv = keycache_set_jwks(demo_scitokens_url.c_str(),
                                demo_scitokens2.c_str(), &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    char *jwks;
    rv = keycache_get_cached_jwks(demo_scitokens_url.c_str(), &jwks, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    ASSERT_TRUE(jwks != nullptr);
    std::string jwks_str(jwks);
    free(jwks);

    EXPECT_EQ(demo_scitokens2, jwks_str);
}

TEST_F(KeycacheTest, SetGetConfiguredCacheHome) {
    // Create a secure temporary directory for the cache
    SecureTempDir temp_cache("cache_home_test_");
    ASSERT_TRUE(temp_cache.valid()) << "Failed to create temp directory";

    char *err_msg = nullptr;
    std::string key = "keycache.cache_home";

    auto rv = scitoken_config_set_str(key.c_str(), temp_cache.path().c_str(),
                                      &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    // Set the jwks at the new cache home
    rv = keycache_set_jwks(demo_scitokens_url.c_str(), demo_scitokens2.c_str(),
                           &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    // Fetch the cached jwks from the new cache home
    char *jwks;
    rv = keycache_get_cached_jwks(demo_scitokens_url.c_str(), &jwks, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    ASSERT_TRUE(jwks != nullptr);
    std::string jwks_str(jwks);
    free(jwks);

    EXPECT_EQ(demo_scitokens2, jwks_str);

    // Check that cache home is still what was set
    char *output;
    rv = scitoken_config_get_str(key.c_str(), &output, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    EXPECT_STREQ(output, temp_cache.path().c_str());
    free(output);

    // Reset cache home to whatever it was before by setting empty config
    rv = scitoken_config_set_str(key.c_str(), "", &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    // temp_cache destructor will clean up the directory
}

TEST_F(KeycacheTest, GetKeycacheLocation) {
    SecureTempDir temp_cache("cache_location_test_");
    ASSERT_TRUE(temp_cache.valid()) << "Failed to create temp directory";

    char *err_msg = nullptr;
    auto rv = scitoken_config_set_str("keycache.cache_home",
                                      temp_cache.path().c_str(), &err_msg);
    ASSERT_EQ(rv, 0) << (err_msg ? err_msg : "");
    if (err_msg) {
        free(err_msg);
        err_msg = nullptr;
    }

    char *cache_file = nullptr;
    int using_in_memory_fallback = -1;
    rv =
        keycache_get_location(&cache_file, &using_in_memory_fallback, &err_msg);
    ASSERT_EQ(rv, 0) << (err_msg ? err_msg : "");
    ASSERT_TRUE(cache_file != nullptr);
    EXPECT_EQ(using_in_memory_fallback, 0);

    std::string expected_cache_file =
        temp_cache.path() + "/scitokens/scitokens_cpp.sqllite";
    EXPECT_EQ(std::string(cache_file), expected_cache_file);
    free(cache_file);
    if (err_msg) {
        free(err_msg);
        err_msg = nullptr;
    }

    rv = scitoken_config_set_str("keycache.cache_home", "", &err_msg);
    ASSERT_EQ(rv, 0) << (err_msg ? err_msg : "");
    if (err_msg) {
        free(err_msg);
    }
}

TEST_F(KeycacheTest, InvalidConfigKeyTest) {
    char *err_msg = nullptr;
    int new_update_interval = 400;
    std::string key = "invalid key";
    auto rv =
        scitoken_config_set_int(key.c_str(), new_update_interval, &err_msg);
    free(err_msg);
    err_msg = nullptr;
    ASSERT_FALSE(rv == 0);

    const char *key2 = nullptr;
    rv = scitoken_config_set_int(key2, new_update_interval, &err_msg);
    free(err_msg);
    ASSERT_FALSE(rv == 0);
}

TEST_F(KeycacheTest, SetGetUpdateTest) {
    char *err_msg = nullptr;
    int new_update_interval = 400;
    std::string key = "keycache.update_interval_s";
    auto rv =
        scitoken_config_set_int(key.c_str(), new_update_interval, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    rv = scitoken_config_get_int(key.c_str(), &err_msg);
    EXPECT_EQ(rv, new_update_interval) << err_msg;
}

TEST_F(KeycacheTest, SetGetExpirationTest) {
    char *err_msg = nullptr;
    int new_expiration_interval = 2 * 24 * 3600;
    std::string key = "keycache.expiration_interval_s";
    auto rv =
        scitoken_config_set_int(key.c_str(), new_expiration_interval, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    rv = scitoken_config_get_int(key.c_str(), &err_msg);
    EXPECT_EQ(rv, new_expiration_interval) << err_msg;
}

TEST_F(KeycacheTest, SetInvalidUpdateTest) {
    char *err_msg = nullptr;
    int new_update_interval = -1;
    std::string key = "keycache.update_interval_s";
    auto rv =
        scitoken_config_set_int(key.c_str(), new_update_interval, &err_msg);
    free(err_msg);
    ASSERT_FALSE(rv == 0);
}

TEST_F(KeycacheTest, SetInvalidExpirationTest) {
    char *err_msg = nullptr;
    int new_expiration_interval = -2 * 24 * 3600;
    std::string key = "keycache.expiration_interval_s";
    auto rv =
        scitoken_config_set_int(key.c_str(), new_expiration_interval, &err_msg);
    free(err_msg);
    ASSERT_FALSE(rv == 0);
}

TEST_F(KeycacheTest, RefreshExpiredTest) {
    char *err_msg = nullptr, *jwks;
    int new_expiration_interval = 0;
    std::string key = "keycache.expiration_interval_s";
    auto rv =
        scitoken_config_set_int(key.c_str(), new_expiration_interval, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    rv = keycache_refresh_jwks(demo_scitokens_url.c_str(), &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    sleep(1);

    rv = keycache_get_cached_jwks(demo_scitokens_url.c_str(), &jwks, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    ASSERT_TRUE(jwks != nullptr);
    std::string jwks_str(jwks);
    free(jwks);

    EXPECT_EQ(jwks_str, "{\"keys\": []}");
}

TEST_F(KeycacheTest, NegativeCacheTest) {
    // This test verifies that failed issuer lookups are cached as negative
    // entries and that subsequent attempts fail quickly with the right counter
    char *err_msg = nullptr;

    // Reset monitoring stats for clean baseline
    scitoken_reset_monitoring_stats(&err_msg);
    if (err_msg) {
        free(err_msg);
        err_msg = nullptr;
    }

    // Create a token with an issuer that will fail to lookup
    std::unique_ptr<void, decltype(&scitoken_key_destroy)> mykey(
        scitoken_key_create("1", "ES256", ec_public, ec_private, &err_msg),
        scitoken_key_destroy);
    ASSERT_TRUE(mykey.get() != nullptr) << err_msg;

    std::unique_ptr<void, decltype(&scitoken_destroy)> mytoken(
        scitoken_create(mykey.get()), scitoken_destroy);
    ASSERT_TRUE(mytoken.get() != nullptr);

    // Use a unique issuer that doesn't exist (will fail to fetch keys)
    // Include timestamp to avoid interference from previous test runs
    std::string invalid_issuer = "https://invalid-issuer-negative-cache-" +
                                 std::to_string(std::time(nullptr)) +
                                 ".example.com";
    auto rv = scitoken_set_claim_string(mytoken.get(), "iss",
                                        invalid_issuer.c_str(), &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    char *token_value = nullptr;
    rv = scitoken_serialize(mytoken.get(), &token_value, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    std::unique_ptr<char, decltype(&free)> token_value_ptr(token_value, free);

    // First attempt should fail to fetch keys (DNS failure or connection
    // refused). This is a cache MISS (creates negative cache entry).
    std::unique_ptr<void, decltype(&scitoken_destroy)> read_token(
        scitoken_create(nullptr), scitoken_destroy);
    ASSERT_TRUE(read_token.get() != nullptr);

    rv = scitoken_deserialize_v2(token_value, read_token.get(), nullptr,
                                 &err_msg);
    ASSERT_FALSE(rv == 0); // Should fail
    if (err_msg) {
        free(err_msg);
        err_msg = nullptr;
    }

    // Check that a negative cache entry was created (returns empty keys)
    char *jwks;
    rv = keycache_get_cached_jwks(invalid_issuer.c_str(), &jwks, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    ASSERT_TRUE(jwks != nullptr);
    std::string jwks_str(jwks);
    free(jwks);

    // Should return empty keys array (negative cache)
    EXPECT_EQ(jwks_str, "{\"keys\": []}");

    // Second attempt should fail quickly using negative cache
    rv = scitoken_deserialize_v2(token_value, read_token.get(), nullptr,
                                 &err_msg);
    ASSERT_FALSE(rv == 0); // Should still fail
    ASSERT_TRUE(err_msg != nullptr);
    std::string error_msg(err_msg);
    free(err_msg);
    err_msg = nullptr;

    // Error message should indicate it's from negative cache
    EXPECT_NE(error_msg.find("negative cache"), std::string::npos)
        << "Error message should mention negative cache: " << error_msg;

    // Third attempt to verify counter increments correctly
    rv = scitoken_deserialize_v2(token_value, read_token.get(), nullptr,
                                 &err_msg);
    ASSERT_FALSE(rv == 0);
    if (err_msg) {
        free(err_msg);
        err_msg = nullptr;
    }

    // Get monitoring stats and verify negative_cache_hits counter
    char *json_out = nullptr;
    rv = scitoken_get_monitoring_json(&json_out, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    ASSERT_TRUE(json_out != nullptr);
    std::string json_str(json_out);
    free(json_out);

    // Parse JSON and check negative_cache_hits
    // Only the second and third attempts should hit the negative cache:
    // - First attempt: creates negative cache (cache miss, not hit)
    // - Second and third attempts: hit existing negative cache
    EXPECT_NE(json_str.find("\"negative_cache_hits\""), std::string::npos)
        << "JSON should contain negative_cache_hits field";

    // Verify 2 negative cache hits (attempts 2 and 3 only)
    EXPECT_NE(json_str.find("\"negative_cache_hits\":2"), std::string::npos)
        << "Should have 2 negative cache hits. JSON: " << json_str;
}

TEST_F(KeycacheTest, DirectoryCacheLookup) {
    SecureTempDir cache_dir("jwks_cache_dir_");
    ASSERT_TRUE(cache_dir.valid());

    std::string issuer = "https://directory.example";
    auto hash = issuer_hash(issuer);
    std::string cache_path = cache_dir.path() + "/" + hash;
    EXPECT_EQ(hash.size(), 64u);

    auto now = static_cast<int64_t>(time(nullptr));
    std::string jwks_payload = "{\"keys\":[{\"kid\":\"dir\",\"kty\":\"RSA\"}]}";
    auto cache_obj =
        make_cache_object(issuer, jwks_payload, now + 3600, now + 100);
    write_file(cache_path, cache_obj);

    EnvGuard env_dir("JWKS_CACHE_DIR", cache_dir.path());
    ConfigStringGuard cache_home_guard("keycache.cache_home",
                                       cache_dir.path() + "/sqlite_home");

    char *err_msg = nullptr;
    char *jwks = nullptr;
    auto rv = keycache_load_jwks(issuer.c_str(), &jwks, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    ASSERT_TRUE(jwks != nullptr);
    std::string jwks_str(jwks);
    free(jwks);
    if (err_msg)
        free(err_msg);

    EXPECT_EQ(get_first_kid(jwks_str), "dir");
}

TEST_F(KeycacheTest, CacheFileMergesObjects) {
    SecureTempDir cache_dir("jwks_cache_file_");
    ASSERT_TRUE(cache_dir.valid());
    std::string cache_file = cache_dir.path() + "/cache.json";

    std::string issuer = "https://file.example";
    auto now = static_cast<int64_t>(time(nullptr));
    std::string jwks_one = "{\"keys\":[{\"kid\":\"one\",\"kty\":\"EC\"}]}";
    std::string jwks_two = "{\"keys\":[{\"kid\":\"two\",\"kty\":\"EC\"}]}";

    auto obj_one = make_cache_object(issuer, jwks_one, now + 1000, now - 10);
    auto obj_two = make_cache_object(issuer, jwks_two, now + 2000, now - 20);
    write_file(cache_file, obj_one + "\n" + obj_two);

    EnvGuard env_file("JWKS_CACHE_FILE", cache_file);
    EnvGuard env_dir("JWKS_CACHE_DIR", "");
    ConfigStringGuard cache_home_guard("keycache.cache_home",
                                       cache_dir.path() + "/sqlite_home");

    char *err_msg = nullptr;
    char *jwks = nullptr;
    auto rv = keycache_load_jwks(issuer.c_str(), &jwks, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    ASSERT_TRUE(jwks != nullptr);
    std::string jwks_str(jwks);
    free(jwks);
    if (err_msg)
        free(err_msg);

    EXPECT_EQ(get_first_kid(jwks_str), "two");
}

TEST_F(KeycacheTest, CacheFileStopsAtNonWhitespaceOutsideObject) {
    SecureTempDir cache_dir("jwks_cache_stop_");
    ASSERT_TRUE(cache_dir.valid());
    std::string cache_file = cache_dir.path() + "/cache.json";

    std::string issuer = "https://file-stop.example";
    auto now = static_cast<int64_t>(time(nullptr));
    std::string jwks_one = "{\"keys\":[{\"kid\":\"one\",\"kty\":\"EC\"}]}";
    std::string jwks_two = "{\"keys\":[{\"kid\":\"two\",\"kty\":\"EC\"}]}";
    auto obj_one = make_cache_object(issuer, jwks_one, now + 1000);
    auto obj_two = make_cache_object(issuer, jwks_two, now + 2000);
    write_file(cache_file, obj_one + "\nnot-json\n" + obj_two);

    EnvGuard env_file("JWKS_CACHE_FILE", cache_file);
    EnvGuard env_dir("JWKS_CACHE_DIR", "");
    ConfigStringGuard cache_home_guard("keycache.cache_home",
                                       cache_dir.path() + "/sqlite_home");

    char *err_msg = nullptr;
    char *jwks = nullptr;
    auto rv = keycache_load_jwks(issuer.c_str(), &jwks, &err_msg);
    ASSERT_EQ(rv, 0) << err_msg;
    ASSERT_NE(jwks, nullptr);
    std::string jwks_str(jwks);
    free(jwks);
    if (err_msg) {
        free(err_msg);
    }

    EXPECT_EQ(get_first_kid(jwks_str), "one");
}

TEST_F(KeycacheTest, SystemCacheBeatsDatabase) {
    SecureTempDir cache_dir("jwks_cache_priority_");
    ASSERT_TRUE(cache_dir.valid());
    std::string cache_file = cache_dir.path() + "/cache.json";

    std::string issuer = "https://priority.example";
    auto now = static_cast<int64_t>(time(nullptr));
    std::string db_jwks = "{\"keys\":[{\"kid\":\"db\",\"kty\":\"RSA\"}]}";
    std::string sys_jwks = "{\"keys\":[{\"kid\":\"sys\",\"kty\":\"RSA\"}]}";

    ConfigStringGuard cache_home_guard("keycache.cache_home",
                                       cache_dir.path() + "/sqlite_home");

    char *err_msg = nullptr;
    auto rv = keycache_set_jwks(issuer.c_str(), db_jwks.c_str(), &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    if (err_msg)
        free(err_msg);

    auto obj = make_cache_object(issuer, sys_jwks, now + 3600, now + 100);
    write_file(cache_file, obj);
    EnvGuard env_file("JWKS_CACHE_FILE", cache_file);
    EnvGuard env_dir("JWKS_CACHE_DIR", "");

    char *jwks = nullptr;
    rv = keycache_load_jwks(issuer.c_str(), &jwks, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    ASSERT_TRUE(jwks != nullptr);
    std::string jwks_str(jwks);
    free(jwks);
    if (err_msg)
        free(err_msg);

    EXPECT_EQ(get_first_kid(jwks_str), "sys");
}

TEST_F(KeycacheTest, ExpiredSystemCacheIgnored) {
    SecureTempDir cache_dir("jwks_cache_expired_");
    ASSERT_TRUE(cache_dir.valid());
    std::string cache_file = cache_dir.path() + "/cache.json";

    std::string issuer = "https://expired.example";
    auto now = static_cast<int64_t>(time(nullptr));
    std::string jwks_payload = "{\"keys\":[{\"kid\":\"old\",\"kty\":\"RSA\"}]}";
    auto obj = make_cache_object(issuer, jwks_payload, now - 10, now - 20);
    write_file(cache_file, obj);

    ConfigStringGuard cache_home_guard("keycache.cache_home",
                                       cache_dir.path() + "/sqlite_home");

    char *err_msg = nullptr;
    std::string db_jwks = "{\"keys\":[{\"kid\":\"db\",\"kty\":\"RSA\"}]}";
    auto rv = keycache_set_jwks(issuer.c_str(), db_jwks.c_str(), &err_msg);
    ASSERT_EQ(rv, 0) << err_msg;
    if (err_msg) {
        free(err_msg);
        err_msg = nullptr;
    }

    EnvGuard env_file("JWKS_CACHE_FILE", cache_file);
    EnvGuard env_dir("JWKS_CACHE_DIR", "");
    char *jwks = nullptr;
    rv = keycache_load_jwks(issuer.c_str(), &jwks, &err_msg);
    ASSERT_EQ(rv, 0) << err_msg;
    ASSERT_NE(jwks, nullptr);
    std::string jwks_str(jwks);
    free(jwks);
    if (err_msg)
        free(err_msg);

    EXPECT_EQ(get_first_kid(jwks_str), "db");
    // The keycache had the keys, so no web fallback was required.
    EXPECT_LE(get_issuer_counter(issuer, "system_cache_expired"), 0);
}

TEST_F(KeycacheTest, SystemCacheIgnoresNextUpdateExtension) {
    SecureTempDir cache_dir("jwks_cache_next_update_");
    ASSERT_TRUE(cache_dir.valid());
    std::string cache_file = cache_dir.path() + "/cache.json";

    std::string issuer = "https://next-update.example";
    auto now = static_cast<int64_t>(time(nullptr));
    std::string jwks_payload =
        "{\"keys\":[{\"kid\":\"valid\",\"kty\":\"RSA\"}]}";
    auto obj = make_cache_object(issuer, jwks_payload, now + 3600, now - 20);
    write_file(cache_file, obj);

    EnvGuard env_file("JWKS_CACHE_FILE", cache_file);
    EnvGuard env_dir("JWKS_CACHE_DIR", "");
    ConfigStringGuard cache_home_guard("keycache.cache_home",
                                       cache_dir.path() + "/sqlite_home");

    char *err_msg = nullptr;
    char *jwks = nullptr;
    auto rv = keycache_load_jwks(issuer.c_str(), &jwks, &err_msg);
    ASSERT_EQ(rv, 0) << err_msg;
    ASSERT_NE(jwks, nullptr);
    std::string jwks_str(jwks);
    free(jwks);
    if (err_msg) {
        free(err_msg);
    }

    EXPECT_EQ(get_first_kid(jwks_str), "valid");
}

TEST_F(KeycacheTest, MalformedCacheFileFallsBackToKeycache) {
    SecureTempDir cache_dir("jwks_cache_malformed_");
    ASSERT_TRUE(cache_dir.valid());
    std::string cache_file = cache_dir.path() + "/cache.json";
    EnvGuard env_file("JWKS_CACHE_FILE", cache_file);
    EnvGuard env_dir("JWKS_CACHE_DIR", "");
    ConfigStringGuard cache_home_guard("keycache.cache_home",
                                       cache_dir.path() + "/sqlite_home");

    std::string issuer = "https://malformed.example";
    std::string other = "https://other.example";
    auto now = static_cast<int64_t>(time(nullptr));
    std::string db_jwks = "{\"keys\":[{\"kid\":\"db\",\"kty\":\"RSA\"}]}";
    std::string sys_jwks = "{\"keys\":[{\"kid\":\"sys\",\"kty\":\"RSA\"}]}";
    auto valid = make_cache_object(issuer, sys_jwks, now + 3600);

    char *err_msg = nullptr;
    ASSERT_EQ(keycache_set_jwks(issuer.c_str(), db_jwks.c_str(), &err_msg), 0)
        << err_msg;

    const std::vector<std::pair<std::string, std::string>> cases = {
        {"truncated object", valid + "\n{\"" + other + "\": {"},
        {"syntax error", "{\"" + other + "\": tru}\n" + valid},
        {"out-of-range number",
         "{\"" + other + "\": {\"expiration\": 1e999, \"jwks\": " + sys_jwks +
             "}}\n" + valid},
        {"entry is not an object", "{\"" + issuer + "\": []}"},
        {"entry has no expiration",
         "{\"" + issuer + "\": {\"jwks\": " + sys_jwks + "}}"},
    };
    for (const auto &test_case : cases) {
        SCOPED_TRACE(test_case.first);
        write_file(cache_file, test_case.second);
        scitoken_reset_monitoring_stats(&err_msg);
        EXPECT_EQ(load_first_kid(issuer), "db");
        EXPECT_EQ(get_issuer_counter(issuer, "system_cache_parse_errors"), 1);
        EXPECT_EQ(get_issuer_counter(issuer, "system_cache_hits"), 0);
    }
}

TEST_F(KeycacheTest, MalformedCacheFileContinuesToNextLocation) {
    SecureTempDir cache_dir("jwks_cache_next_location_");
    ASSERT_TRUE(cache_dir.valid());
    std::string cache_file = cache_dir.path() + "/cache.json";
    EnvGuard env_dir("JWKS_CACHE_DIR", cache_dir.path());
    EnvGuard env_file("JWKS_CACHE_FILE", cache_file);
    ConfigStringGuard cache_home_guard("keycache.cache_home",
                                       cache_dir.path() + "/sqlite_home");

    std::string issuer = "https://next-location.example";
    auto now = static_cast<int64_t>(time(nullptr));
    std::string sys_jwks = "{\"keys\":[{\"kid\":\"sys\",\"kty\":\"RSA\"}]}";
    write_file(cache_dir.path() + "/" + issuer_hash(issuer), "{\"");
    write_file(cache_file, make_cache_object(issuer, sys_jwks, now + 3600));

    EXPECT_EQ(load_first_kid(issuer), "sys");
}

TEST_F(KeycacheTest, CacheFileFarFutureExpiration) {
    SecureTempDir cache_dir("jwks_cache_far_future_");
    ASSERT_TRUE(cache_dir.valid());
    std::string cache_file = cache_dir.path() + "/cache.json";
    EnvGuard env_file("JWKS_CACHE_FILE", cache_file);
    EnvGuard env_dir("JWKS_CACHE_DIR", "");
    ConfigStringGuard cache_home_guard("keycache.cache_home",
                                       cache_dir.path() + "/sqlite_home");

    // Larger than an int64_t, but still a valid JSON number.
    std::string issuer = "https://far-future.example";
    write_file(cache_file, "{\"" + issuer +
                               "\": {\"expiration\": 1e300, \"jwks\": "
                               "{\"keys\":[{\"kid\":\"sys\"}]}}}");

    EXPECT_EQ(load_first_kid(issuer), "sys");
}

// A key published after the system cache was written must be found in the
// keycache, while keys the system cache does have are still served from it.
TEST_F(KeycacheTest, SystemCacheMissingKeyIdFallsBackToKeycache) {
    SecureTempDir cache_dir("jwks_cache_rotation_");
    ASSERT_TRUE(cache_dir.valid());
    std::string cache_file = cache_dir.path() + "/cache.json";
    EnvGuard env_file("JWKS_CACHE_FILE", cache_file);
    EnvGuard env_dir("JWKS_CACHE_DIR", "");
    ConfigStringGuard cache_home_guard("keycache.cache_home",
                                       cache_dir.path() + "/sqlite_home");

    std::string issuer = "https://rotation.example";
    auto now = static_cast<int64_t>(time(nullptr));
    auto old_jwks = make_ec_jwks("old", ec_public);
    ASSERT_FALSE(old_jwks.empty());
    write_file(cache_file, make_cache_object(issuer, old_jwks, now + 3600));

    char *err_msg = nullptr;
    ASSERT_EQ(scitoken_store_public_ec_key(issuer.c_str(), "new", ec_public_2,
                                           &err_msg),
              0)
        << err_msg;

    scitoken_reset_monitoring_stats(&err_msg);
    EXPECT_EQ(verify_ec_token(issuer, "old", ec_public, ec_private), "");
    EXPECT_EQ(get_issuer_counter(issuer, "system_cache_hits"), 1);
    EXPECT_EQ(verify_ec_token(issuer, "new", ec_public_2, ec_private_2), "");
    EXPECT_EQ(get_issuer_counter(issuer, "system_cache_hits"), 1);

    // A key ID that nobody has published is still rejected.
    EXPECT_EQ(verify_ec_token(issuer, "bogus", ec_public, ec_private),
              "Key ID is not published by the issuer.");

    // An entry without any keys does not hide the keycache either.
    write_file(cache_file,
               make_cache_object(issuer, "{\"keys\":[]}", now + 3600));
    EXPECT_EQ(verify_ec_token(issuer, "new", ec_public_2, ec_private_2), "");
    EXPECT_EQ(load_first_kid(issuer), "new");
}

TEST_F(KeycacheTest, SystemCacheMetadata) {
    SecureTempDir cache_dir("jwks_cache_metadata_");
    ASSERT_TRUE(cache_dir.valid());
    std::string cache_file = cache_dir.path() + "/cache.json";
    EnvGuard env_file("JWKS_CACHE_FILE", cache_file);
    EnvGuard env_dir("JWKS_CACHE_DIR", "");
    ConfigStringGuard cache_home_guard("keycache.cache_home",
                                       cache_dir.path() + "/sqlite_home");

    std::string issuer = "https://metadata.example";
    auto expiration = static_cast<int64_t>(time(nullptr)) + 3600;
    write_file(cache_file,
               make_cache_object(issuer, "{\"keys\":[{\"kid\":\"sys\"}]}",
                                 expiration));

    char *err_msg = nullptr;
    char *metadata = nullptr;
    ASSERT_EQ(keycache_get_jwks_metadata(issuer.c_str(), &metadata, &err_msg),
              0)
        << err_msg;
    std::unique_ptr<char, decltype(&free)> metadata_ptr(metadata, free);
    picojson::value root;
    ASSERT_EQ(picojson::parse(root, std::string(metadata)), "");
    EXPECT_EQ(root.get("expires").get<double>(), expiration);
    EXPECT_EQ(root.get("next_update").get<double>(), expiration);
}

TEST_F(KeycacheTest, LoadJwksTest) {
    // Test load API - should return cached JWKS without triggering refresh
    char *err_msg = nullptr;
    char *jwks = nullptr;

    // Capture metadata before load to ensure no refresh changes it
    char *metadata_before = nullptr;
    auto rv = keycache_get_jwks_metadata(demo_scitokens_url.c_str(),
                                         &metadata_before, &err_msg);
    ASSERT_EQ(rv, 0) << (err_msg ? err_msg : "");
    ASSERT_TRUE(metadata_before != nullptr);
    int64_t next_update_before =
        get_next_update_from_metadata(std::string(metadata_before));
    free(metadata_before);
    if (err_msg) {
        free(err_msg);
        err_msg = nullptr;
    }

    // Load JWKS - should return cached version from SetUp()
    rv = keycache_load_jwks(demo_scitokens_url.c_str(), &jwks, &err_msg);
    ASSERT_TRUE(rv == 0) << (err_msg ? err_msg : "unknown error");
    ASSERT_TRUE(jwks != nullptr);
    std::string jwks_str(jwks);
    free(jwks);
    if (err_msg)
        free(err_msg);

    EXPECT_EQ(demo_scitokens, jwks_str);

    // Metadata should be unchanged (no refresh triggered)
    char *metadata_after = nullptr;
    rv = keycache_get_jwks_metadata(demo_scitokens_url.c_str(), &metadata_after,
                                    &err_msg);
    ASSERT_EQ(rv, 0) << (err_msg ? err_msg : "");
    ASSERT_TRUE(metadata_after != nullptr);
    int64_t next_update_after =
        get_next_update_from_metadata(std::string(metadata_after));
    free(metadata_after);
    if (err_msg)
        free(err_msg);

    EXPECT_EQ(next_update_before, next_update_after);
}

TEST_F(KeycacheTest, LoadJwksMissingTest) {
    // Test load API with missing issuer - should attempt refresh
    char *err_msg = nullptr;
    char *jwks = nullptr;

    // Try to load a non-existent issuer - will fail to refresh
    auto rv = keycache_load_jwks("https://demo.scitokens.org/nonexistent",
                                 &jwks, &err_msg);
    ASSERT_FALSE(rv == 0); // Should fail since issuer doesn't exist
    if (err_msg)
        free(err_msg);
}

TEST_F(KeycacheTest, LoadJwksTriggersRefreshWhenStale) {
    // Force next_update in the past so load_jwks triggers a refresh
    char *err_msg = nullptr;

    // Reset monitoring to capture only this test's activity
    scitoken_reset_monitoring_stats(&err_msg);
    if (err_msg) {
        free(err_msg);
        err_msg = nullptr;
    }

    // Save and override update interval so next_update is "now"
    int original_update_interval =
        scitoken_config_get_int("keycache.update_interval_s", &err_msg);
    if (err_msg) {
        free(err_msg);
        err_msg = nullptr;
    }

    auto rv =
        scitoken_config_set_int("keycache.update_interval_s", 0, &err_msg);
    ASSERT_EQ(rv, 0) << (err_msg ? err_msg : "");
    if (err_msg) {
        free(err_msg);
        err_msg = nullptr;
    }

    // Re-set JWKS so the stored next_update uses the new interval (now)
    rv = keycache_set_jwks(demo_scitokens_url.c_str(), demo_scitokens.c_str(),
                           &err_msg);
    ASSERT_EQ(rv, 0) << (err_msg ? err_msg : "");
    if (err_msg) {
        free(err_msg);
        err_msg = nullptr;
    }

    // Capture metadata before load to confirm next_update advances
    char *metadata_before = nullptr;
    rv = keycache_get_jwks_metadata(demo_scitokens_url.c_str(),
                                    &metadata_before, &err_msg);
    ASSERT_EQ(rv, 0) << (err_msg ? err_msg : "");
    ASSERT_TRUE(metadata_before != nullptr);
    int64_t next_update_before =
        get_next_update_from_metadata(std::string(metadata_before));
    free(metadata_before);
    if (err_msg) {
        free(err_msg);
        err_msg = nullptr;
    }

    // Ensure current time passes the stored next_update
    std::this_thread::sleep_for(std::chrono::seconds(1));

    // Load JWKS - should detect stale entry and trigger refresh
    char *jwks = nullptr;
    rv = keycache_load_jwks(demo_scitokens_url.c_str(), &jwks, &err_msg);
    ASSERT_EQ(rv, 0) << (err_msg ? err_msg : "");
    ASSERT_TRUE(jwks != nullptr);
    std::string jwks_str(jwks);
    free(jwks);
    if (err_msg) {
        free(err_msg);
        err_msg = nullptr;
    }

    // The refreshed JWKS comes from the live server, which may publish
    // additional keys beyond those in demo_scitokens.
    EXPECT_TRUE(JwksContainsKeys(demo_scitokens, jwks_str));

    // Verify next_update moved forward (refresh occurred)
    char *metadata_after = nullptr;
    rv = keycache_get_jwks_metadata(demo_scitokens_url.c_str(), &metadata_after,
                                    &err_msg);
    ASSERT_EQ(rv, 0) << (err_msg ? err_msg : "");
    ASSERT_TRUE(metadata_after != nullptr);
    int64_t next_update_after =
        get_next_update_from_metadata(std::string(metadata_after));
    free(metadata_after);
    if (err_msg) {
        free(err_msg);
        err_msg = nullptr;
    }

    EXPECT_GT(next_update_after, next_update_before);

    // Restore original update interval
    rv = scitoken_config_set_int("keycache.update_interval_s",
                                 original_update_interval, &err_msg);
    ASSERT_EQ(rv, 0) << (err_msg ? err_msg : "");
    if (err_msg)
        free(err_msg);
}

TEST_F(KeycacheTest, GetMetadataTest) {
    // Test metadata API - should return expires and next_update
    char *err_msg = nullptr;
    char *metadata = nullptr;

    // Get metadata for cached issuer
    auto rv = keycache_get_jwks_metadata(demo_scitokens_url.c_str(), &metadata,
                                         &err_msg);
    ASSERT_TRUE(rv == 0) << (err_msg ? err_msg : "unknown error");
    ASSERT_TRUE(metadata != nullptr);
    std::string metadata_str(metadata);
    free(metadata);
    if (err_msg)
        free(err_msg);

    // Verify JSON structure - should have expires and next_update fields
    EXPECT_NE(metadata_str.find("\"expires\":"), std::string::npos);
    EXPECT_NE(metadata_str.find("\"next_update\":"), std::string::npos);
}

TEST_F(KeycacheTest, GetMetadataMissingTest) {
    // Test metadata API with missing issuer
    char *err_msg = nullptr;
    char *metadata = nullptr;

    // Try to get metadata for non-existent issuer
    auto rv = keycache_get_jwks_metadata("https://demo.scitokens.org/unknown",
                                         &metadata, &err_msg);
    ASSERT_FALSE(rv == 0); // Should fail
    if (err_msg)
        free(err_msg);
}

TEST_F(KeycacheTest, DeleteJwksTest) {
    // Test delete API
    char *err_msg = nullptr;

    // First verify the issuer is in cache
    char *jwks = nullptr;
    auto rv =
        keycache_get_cached_jwks(demo_scitokens_url.c_str(), &jwks, &err_msg);
    ASSERT_TRUE(rv == 0) << (err_msg ? err_msg : "unknown error");
    ASSERT_TRUE(jwks != nullptr);
    free(jwks);
    if (err_msg) {
        free(err_msg);
        err_msg = nullptr;
    }

    // Delete the entry
    rv = keycache_delete_jwks(demo_scitokens_url.c_str(), &err_msg);
    ASSERT_TRUE(rv == 0) << (err_msg ? err_msg : "unknown error");
    if (err_msg) {
        free(err_msg);
        err_msg = nullptr;
    }

    // Verify it's gone - get_cached_jwks should return empty keys
    rv = keycache_get_cached_jwks(demo_scitokens_url.c_str(), &jwks, &err_msg);
    ASSERT_TRUE(rv == 0) << (err_msg ? err_msg : "unknown error");
    ASSERT_TRUE(jwks != nullptr);
    std::string jwks_str(jwks);
    free(jwks);
    if (err_msg)
        free(err_msg);

    EXPECT_EQ(jwks_str, "{\"keys\": []}");
}

TEST_F(KeycacheTest, DeleteJwksNonExistentTest) {
    // Test delete API with non-existent issuer - should not fail
    char *err_msg = nullptr;

    auto rv = keycache_delete_jwks("https://demo.scitokens.org/never-existed",
                                   &err_msg);
    ASSERT_TRUE(rv == 0)
        << (err_msg ? err_msg : "unknown error"); // Should succeed (idempotent)
    if (err_msg)
        free(err_msg);
}

class IssuerSecurityTest : public ::testing::Test {
  protected:
    void SetUp() override {
        char *err_msg = nullptr;
        m_key = KeyPtr(
            scitoken_key_create("1", "ES256", ec_public, ec_private, &err_msg),
            scitoken_key_destroy);
        ASSERT_TRUE(m_key.get() != nullptr) << err_msg;

        m_token = TokenPtr(scitoken_create(m_key.get()), scitoken_destroy);
        ASSERT_TRUE(m_token.get() != nullptr);

        // Store public key for verification
        auto rv = scitoken_store_public_ec_key(
            "https://demo.scitokens.org/gtest", "1", ec_public, &err_msg);
        ASSERT_TRUE(rv == 0) << err_msg;

        scitoken_set_lifetime(m_token.get(), 60);

        m_read_token.reset(scitoken_create(nullptr));
        ASSERT_TRUE(m_read_token.get() != nullptr);
    }

    using KeyPtr = std::unique_ptr<void, decltype(&scitoken_key_destroy)>;
    KeyPtr m_key{nullptr, scitoken_key_destroy};

    using TokenPtr = std::unique_ptr<void, decltype(&scitoken_destroy)>;
    TokenPtr m_token{nullptr, scitoken_destroy};

    TokenPtr m_read_token{nullptr, scitoken_destroy};
};

TEST_F(IssuerSecurityTest, LongIssuerTruncation) {
    char *err_msg = nullptr;

    // Create a very long issuer (1000 characters)
    std::string very_long_issuer(1000, 'A');
    auto rv = scitoken_set_claim_string(m_token.get(), "iss",
                                        very_long_issuer.c_str(), &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    char *token_value = nullptr;
    rv = scitoken_serialize(m_token.get(), &token_value, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    std::unique_ptr<char, decltype(&free)> token_value_ptr(token_value, free);

    // Try to verify with a restricted issuer list to trigger error
    const char *allowed_issuers[] = {"https://good.issuer.com", nullptr};
    rv = scitoken_deserialize_v2(token_value, m_read_token.get(),
                                 allowed_issuers, &err_msg);

    // Should fail
    ASSERT_FALSE(rv == 0);
    ASSERT_TRUE(err_msg != nullptr);
    std::string error_message(err_msg);
    std::unique_ptr<char, decltype(&free)> err_msg_ptr(err_msg, free);
    // Error message should be reasonable length (< 400 chars)
    EXPECT_LT(error_message.length(), 400);
    // Should contain expected error text
    EXPECT_NE(error_message.find("is not in list of allowed issuers"),
              std::string::npos);

    // Should contain truncated issuer with ellipsis
    EXPECT_NE(error_message.find("..."), std::string::npos);
}

TEST_F(IssuerSecurityTest, SpecialCharacterIssuer) {
    char *err_msg = nullptr;

    // Create an issuer with special characters and control chars
    std::string special_issuer = "https://bad.com/\"\n\t\r\x01\x1f";
    auto rv = scitoken_set_claim_string(m_token.get(), "iss",
                                        special_issuer.c_str(), &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    char *token_value = nullptr;
    rv = scitoken_serialize(m_token.get(), &token_value, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    std::unique_ptr<char, decltype(&free)> token_value_ptr(token_value, free);

    // Try to verify with a restricted issuer list to trigger error
    const char *allowed_issuers[] = {"https://good.issuer.com", nullptr};
    rv = scitoken_deserialize_v2(token_value, m_read_token.get(),
                                 allowed_issuers, &err_msg);

    // Should fail
    ASSERT_FALSE(rv == 0);
    ASSERT_TRUE(err_msg != nullptr);
    std::string error_message(err_msg);
    std::unique_ptr<char, decltype(&free)> err_msg_ptr(err_msg, free);
    // Error message should be reasonable length
    EXPECT_LT(error_message.length(), 300);
    // Should contain expected error text
    EXPECT_NE(error_message.find("is not in list of allowed issuers"),
              std::string::npos);

    // Should contain properly escaped JSON (with quotes)
    EXPECT_NE(error_message.find("\""), std::string::npos);
}

// Test suite for environment variable configuration
class EnvConfigTest : public ::testing::Test {
  protected:
    void SetUp() override {
        // Save original config values
        char *err_msg = nullptr;
        original_update_interval =
            scitoken_config_get_int("keycache.update_interval_s", &err_msg);
        original_expiry_interval =
            scitoken_config_get_int("keycache.expiration_interval_s", &err_msg);

        char *cache_home = nullptr;
        scitoken_config_get_str("keycache.cache_home", &cache_home, &err_msg);
        if (cache_home) {
            original_cache_home = cache_home;
            free(cache_home);
        }

        char *ca_file = nullptr;
        scitoken_config_get_str("tls.ca_file", &ca_file, &err_msg);
        if (ca_file) {
            original_ca_file = ca_file;
            free(ca_file);
        }
    }

    void TearDown() override {
        // Restore original config values
        char *err_msg = nullptr;
        scitoken_config_set_int("keycache.update_interval_s",
                                original_update_interval, &err_msg);
        scitoken_config_set_int("keycache.expiration_interval_s",
                                original_expiry_interval, &err_msg);
        scitoken_config_set_str("keycache.cache_home",
                                original_cache_home.c_str(), &err_msg);
        scitoken_config_set_str("tls.ca_file", original_ca_file.c_str(),
                                &err_msg);
    }

    int original_update_interval = 600;
    int original_expiry_interval = 4 * 24 * 3600;
    std::string original_cache_home;
    std::string original_ca_file;
};

TEST_F(EnvConfigTest, IntConfigFromEnv) {
    // Note: This test verifies that the environment variable was read at
    // library load time We can't test setting environment variables after
    // library load in the same process This test would need to be run with
    // environment variables set before starting the test

    // Test that we can manually set and get config values
    char *err_msg = nullptr;
    int test_value = 1234;
    auto rv = scitoken_config_set_int("keycache.update_interval_s", test_value,
                                      &err_msg);
    ASSERT_EQ(rv, 0) << (err_msg ? err_msg : "");

    int retrieved =
        scitoken_config_get_int("keycache.update_interval_s", &err_msg);
    EXPECT_EQ(retrieved, test_value) << (err_msg ? err_msg : "");

    if (err_msg)
        free(err_msg);
}

TEST_F(EnvConfigTest, StringConfigFromEnv) {
    // Test that we can manually set and get string config values
    // Use a secure temp directory instead of hardcoded /tmp path
    SecureTempDir temp_cache("env_config_test_");
    ASSERT_TRUE(temp_cache.valid()) << "Failed to create temp directory";

    char *err_msg = nullptr;
    auto rv = scitoken_config_set_str("keycache.cache_home",
                                      temp_cache.path().c_str(), &err_msg);
    ASSERT_EQ(rv, 0) << (err_msg ? err_msg : "");

    char *output = nullptr;
    rv = scitoken_config_get_str("keycache.cache_home", &output, &err_msg);
    ASSERT_EQ(rv, 0) << (err_msg ? err_msg : "");
    ASSERT_TRUE(output != nullptr);
    EXPECT_STREQ(output, temp_cache.path().c_str());

    free(output);
    if (err_msg)
        free(err_msg);

    // temp_cache destructor will clean up the directory
}

// Test for thundering herd prevention with per-issuer locks
TEST_F(IssuerSecurityTest, ThunderingHerdPrevention) {
    char *err_msg = nullptr;

    // Create tokens for a new issuer and pre-populate the cache
    std::string test_issuer = "https://thundering-herd-test.example.org/gtest";

    auto rv = scitoken_set_claim_string(m_token.get(), "iss",
                                        test_issuer.c_str(), &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    // Store public key for this issuer in the cache
    rv = scitoken_store_public_ec_key(test_issuer.c_str(), "1", ec_public,
                                      &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    char *token_value = nullptr;
    rv = scitoken_serialize(m_token.get(), &token_value, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    std::unique_ptr<char, decltype(&free)> token_value_ptr(token_value, free);

    // Successfully deserialize - the per-issuer lock should prevent thundering
    // herd Since we pre-populated the cache, this should succeed without
    // network access
    rv = scitoken_deserialize_v2(token_value, m_read_token.get(), nullptr,
                                 &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;

    // Verify the issuer claim
    char *value;
    rv = scitoken_get_claim_string(m_read_token.get(), "iss", &value, &err_msg);
    ASSERT_TRUE(rv == 0) << err_msg;
    ASSERT_TRUE(value != nullptr);
    std::unique_ptr<char, decltype(&free)> value_ptr(value, free);
    EXPECT_STREQ(value, test_issuer.c_str());
}

// The outcome of validating a token must depend only on that token and on the
// handle's configuration, never on other tokens the same Enforcer handled
// before it.  Tokens are signed by hand here so each test controls the 'typ'
// header and the presence of 'nbf' and 'ver'.
namespace {
// Namespace-scope rather than static members: they are bound to references
// (e.g. by std::pair's constructor), which before C++17 would require an
// out-of-class definition for a static constexpr member.
constexpr const char *kIssuer = "https://demo.scitokens.org/gtest";
constexpr const char *kOtherIssuer = "https://demo.scitokens.org/gtest-other";
constexpr const char *kAudience = "https://demo.scitokens.org/";
} // namespace

class PerOperationStateTest : public ::testing::Test {
  protected:
    using AclVec = std::vector<std::pair<std::string, std::string>>;
    using TokenPtr = std::unique_ptr<void, decltype(&scitoken_destroy)>;
    using EnforcerPtr = std::unique_ptr<void, decltype(&enforcer_destroy)>;

    void SetUp() override {
        char *err_msg = nullptr;
        ASSERT_EQ(
            scitoken_store_public_ec_key(kIssuer, "1", ec_public, &err_msg), 0)
            << err_msg;
        ASSERT_EQ(scitoken_store_public_ec_key(kOtherIssuer, "1", ec_public_2,
                                               &err_msg),
                  0)
            << err_msg;
        m_enf = new_enforcer();
        ASSERT_TRUE(m_enf.get() != nullptr);
    }

    static EnforcerPtr new_enforcer() {
        const char *audiences[] = {kAudience, nullptr};
        char *err_msg = nullptr;
        EnforcerPtr enf(enforcer_create(kIssuer, audiences, &err_msg),
                        enforcer_destroy);
        free(err_msg);
        return enf;
    }

    static std::string
    sign(const std::string &issuer,
         const std::vector<std::pair<std::string, std::string>> &claims,
         const std::string &typ = "", bool with_nbf = true) {
        const bool other = issuer == kOtherIssuer;
        auto now = std::chrono::system_clock::now();
        auto builder = jwt::create()
                           .set_key_id("1")
                           .set_issuer(issuer)
                           .set_issued_at(now)
                           .set_expires_at(now + std::chrono::minutes(5));
        if (with_nbf) {
            builder.set_not_before(now);
        }
        if (!typ.empty()) {
            builder.set_type(typ);
        }
        for (const auto &claim : claims) {
            builder.set_payload_claim(claim.first, jwt::claim(claim.second));
        }
        return builder.sign(
            jwt::algorithm::es256(other ? ec_public_2 : ec_public,
                                  other ? ec_private_2 : ec_private));
    }

    // Deserialize (and thereby verify) a token with a fresh SciToken handle.
    static TokenPtr load(const std::string &serialized) {
        TokenPtr token(scitoken_create(nullptr), scitoken_destroy);
        char *err_msg = nullptr;
        if (scitoken_deserialize_v2(serialized.c_str(), token.get(), nullptr,
                                    &err_msg) != 0) {
            ADD_FAILURE() << "deserialize failed: "
                          << (err_msg ? err_msg : "(no message)");
            token.reset();
        }
        free(err_msg);
        return token;
    }

    static AclVec to_vec(Acl *acls) {
        AclVec result;
        for (int idx = 0; acls && acls[idx].authz && acls[idx].resource;
             idx++) {
            result.emplace_back(acls[idx].authz, acls[idx].resource);
        }
        if (acls) {
            enforcer_acl_free(acls);
        }
        return result;
    }

    // enforcer_generate_acls; returns 0 on success, otherwise sets `err`.
    static int generate(void *enf, const TokenPtr &token, AclVec &acls,
                        std::string &err) {
        Acl *raw = nullptr;
        char *err_msg = nullptr;
        int rv = enforcer_generate_acls(enf, token.get(), &raw, &err_msg);
        acls = rv == 0 ? to_vec(raw) : AclVec{};
        err = err_msg ? err_msg : "";
        free(err_msg);
        return rv;
    }

    // enforcer_generate_acls_start, which must complete immediately because
    // the issuer's keys are cached and fresh.
    static int generate_async(void *enf, const TokenPtr &token, AclVec &acls,
                              std::string &err) {
        Acl *raw = nullptr;
        char *err_msg = nullptr;
        SciTokenStatus status = nullptr;
        int rv = enforcer_generate_acls_start(enf, token.get(), &status, &raw,
                                              &err_msg);
        EXPECT_EQ(status, nullptr) << "operation unexpectedly pending";
        acls = rv == 0 ? to_vec(raw) : AclVec{};
        err = err_msg ? err_msg : "";
        free(err_msg);
        return rv;
    }

    EnforcerPtr m_enf{nullptr, enforcer_destroy};
};

// A legacy (SciTokens 1.0, no 'ver') token carrying a claim that nothing
// verifies must be rejected, even after the Enforcer saw an at+jwt token.
TEST_F(PerOperationStateTest, AtJwtFromOtherIssuerDoesNotRelaxLegacyToken) {
    auto legacy = load(sign(kIssuer, {{"aud", kAudience},
                                      {"scope", "read:/public"},
                                      {"unverified", "value"}}));
    auto other_at_jwt =
        load(sign(kOtherIssuer,
                  {{"aud", kAudience}, {"scope", "write:/secret"}}, "at+jwt"));
    ASSERT_TRUE(legacy && other_at_jwt);

    AclVec acls;
    std::string err;

    // Baseline: a fresh Enforcer rejects the legacy token.
    auto fresh = new_enforcer();
    ASSERT_NE(generate(fresh.get(), legacy, acls, err), 0);
    EXPECT_NE(err.find("'unverified' claim verification is mandatory"),
              std::string::npos)
        << err;

    // The at+jwt token is rejected because of its issuer ...
    ASSERT_NE(generate(m_enf.get(), other_at_jwt, acls, err), 0);
    EXPECT_NE(err.find("not in list of allowed issuers"), std::string::npos)
        << err;

    // ... and must not change how the next token is checked.
    EXPECT_NE(generate(m_enf.get(), legacy, acls, err), 0)
        << "legacy token accepted with ACLs of size " << acls.size();
    EXPECT_NE(err.find("'unverified' claim verification is mandatory"),
              std::string::npos)
        << err;
    EXPECT_NE(generate_async(m_enf.get(), legacy, acls, err), 0);
}

// Same as above, but the at+jwt token is from the Enforcer's own issuer and is
// accepted.
TEST_F(PerOperationStateTest, AcceptedAtJwtDoesNotRelaxLegacyToken) {
    auto legacy = load(sign(kIssuer, {{"aud", kAudience},
                                      {"scope", "read:/public"},
                                      {"unverified", "value"}}));
    auto at_jwt = load(sign(
        kIssuer, {{"aud", kAudience}, {"scope", "read:/atjwt"}}, "at+jwt"));
    ASSERT_TRUE(legacy && at_jwt);

    AclVec acls;
    std::string err;
    ASSERT_EQ(generate(m_enf.get(), at_jwt, acls, err), 0) << err;
    EXPECT_EQ(acls, (AclVec{{"read", "/atjwt"}}));

    EXPECT_NE(generate(m_enf.get(), legacy, acls, err), 0)
        << "legacy token accepted with ACLs of size " << acls.size();

    // And the at+jwt token is still treated as at+jwt afterwards.
    ASSERT_EQ(generate(m_enf.get(), at_jwt, acls, err), 0) << err;
    EXPECT_EQ(acls, (AclVec{{"read", "/atjwt"}}));
}

// A token without 'nbf' gets the same result on the first and later calls on
// one Enforcer, whatever profile the previous token had.
TEST_F(PerOperationStateTest, TokenWithoutNbfSameResultOnReuse) {
    auto no_nbf = load(sign(
        kIssuer,
        {{"aud", kAudience}, {"scope", "read:/data"}, {"ver", "scitoken:2.0"}},
        "", false));
    auto legacy_no_nbf = load(sign(
        kIssuer, {{"aud", kAudience}, {"scope", "read:/legacy"}}, "", false));
    auto with_nbf = load(sign(kIssuer, {{"aud", kAudience},
                                        {"scope", "read:/other"},
                                        {"ver", "scitoken:2.0"}}));
    ASSERT_TRUE(no_nbf && legacy_no_nbf && with_nbf);

    AclVec first, again;
    std::string err;
    ASSERT_EQ(generate(m_enf.get(), no_nbf, first, err), 0) << err;
    EXPECT_EQ(first, (AclVec{{"read", "/data"}}));

    EXPECT_EQ(generate(m_enf.get(), no_nbf, again, err), 0) << err;
    EXPECT_EQ(again, first);

    ASSERT_EQ(generate(m_enf.get(), with_nbf, again, err), 0) << err;
    EXPECT_EQ(generate(m_enf.get(), no_nbf, again, err), 0) << err;
    EXPECT_EQ(again, first);

    EXPECT_EQ(generate(m_enf.get(), legacy_no_nbf, again, err), 0) << err;
    EXPECT_EQ(again, (AclVec{{"read", "/legacy"}}));
    EXPECT_EQ(generate(m_enf.get(), legacy_no_nbf, again, err), 0) << err;
    EXPECT_EQ(again, (AclVec{{"read", "/legacy"}}));
}

// ACLs from one call never appear in the next call's result, including when
// the earlier call failed part-way through the scope list.
TEST_F(PerOperationStateTest, AclsDoNotCarryOverBetweenCalls) {
    auto secret = load(sign(kIssuer, {{"aud", kAudience},
                                      {"scope", "write:/secret"},
                                      {"ver", "scitoken:2.0"}}));
    auto partial = load(sign(kIssuer, {{"aud", kAudience},
                                       {"scope", "write:/secret read:/a/.."},
                                       {"ver", "scitoken:2.0"}}));
    auto pub = load(sign(kIssuer, {{"aud", kAudience},
                                   {"scope", "read:/public"},
                                   {"ver", "scitoken:2.0"}}));
    ASSERT_TRUE(secret && partial && pub);

    const AclVec expected{{"read", "/public"}};
    AclVec acls;
    std::string err;

    ASSERT_EQ(generate(m_enf.get(), secret, acls, err), 0) << err;
    EXPECT_EQ(acls, (AclVec{{"write", "/secret"}}));
    ASSERT_EQ(generate(m_enf.get(), pub, acls, err), 0) << err;
    EXPECT_EQ(acls, expected);

    // 'write:/secret' is added before the bad path makes the scope fail.
    ASSERT_NE(generate(m_enf.get(), partial, acls, err), 0);
    ASSERT_EQ(generate(m_enf.get(), pub, acls, err), 0) << err;
    EXPECT_EQ(acls, expected);

    ASSERT_NE(generate_async(m_enf.get(), partial, acls, err), 0);
    ASSERT_EQ(generate_async(m_enf.get(), pub, acls, err), 0) << err;
    EXPECT_EQ(acls, expected);

    // A failed enforcer_test leaves nothing behind either.
    Acl acl{"read", "/elsewhere"};
    char *err_msg = nullptr;
    EXPECT_NE(enforcer_test(m_enf.get(), partial.get(), &acl, &err_msg), 0);
    free(err_msg);
    ASSERT_EQ(generate(m_enf.get(), pub, acls, err), 0) << err;
    EXPECT_EQ(acls, expected);
}

// ---------------------------------------------------------------------------
// ML-DSA (RFC 9964) tests.
//
// Tests that need ML-DSA signing return early (with a note) when this build or
// the libcrypto it runs against lacks ML-DSA, unless SCITOKENS_REQUIRE_MLDSA
// is set, in which case they fail.  Tests of JWK validation and of the
// "unsupported" behaviour run everywhere.
// ---------------------------------------------------------------------------

namespace {

const char *const kMldsaAlgs[] = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"};

struct MldsaSizes {
    const char *alg;
    size_t pub_len;
    size_t sig_len;
    unsigned char oid_last_byte;
};

const MldsaSizes kMldsaSizes[] = {{"ML-DSA-44", 1312, 2420, 0x11},
                                  {"ML-DSA-65", 1952, 3309, 0x12},
                                  {"ML-DSA-87", 2592, 4627, 0x13}};

const MldsaSizes &mldsa_sizes(const std::string &alg) {
    for (const auto &sizes : kMldsaSizes) {
        if (alg == sizes.alg) {
            return sizes;
        }
    }
    throw std::runtime_error("unknown ML-DSA algorithm " + alg);
}

bool mldsa_required() {
    const char *env = getenv("SCITOKENS_REQUIRE_MLDSA");
    return env && *env && strcmp(env, "0") != 0;
}

bool test_mldsa_supported(const std::string &alg) {
#ifdef SCITOKENS_HAVE_MLDSA
    EVP_SIGNATURE *sig = EVP_SIGNATURE_fetch(nullptr, alg.c_str(), nullptr);
    bool supported = sig != nullptr;
    EVP_SIGNATURE_free(sig);
    return supported;
#else
    (void)alg;
    return false;
#endif
}

bool any_mldsa_supported() {
    for (const char *alg : kMldsaAlgs) {
        if (test_mldsa_supported(alg)) {
            return true;
        }
    }
    return false;
}

// Return early from a test when `alg` cannot be used here (fail instead if
// SCITOKENS_REQUIRE_MLDSA is set).
#define MLDSA_REQUIRE_SUPPORT(alg)                                             \
    do {                                                                       \
        if (!test_mldsa_supported(alg)) {                                      \
            if (mldsa_required()) {                                            \
                FAIL() << (alg) << " is not supported here, but "              \
                       << "SCITOKENS_REQUIRE_MLDSA is set";                    \
            }                                                                  \
            std::cout << "[     NOTE ] " << (alg)                              \
                      << " not supported by this OpenSSL; skipping"            \
                      << std::endl;                                            \
            return;                                                            \
        }                                                                      \
    } while (0)

std::string b64url_encode(const std::string &data) {
    static const char chars[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    for (size_t i = 0; i < data.size(); i += 3) {
        unsigned int val = static_cast<unsigned char>(data[i]) << 16;
        if (i + 1 < data.size())
            val |= static_cast<unsigned char>(data[i + 1]) << 8;
        if (i + 2 < data.size())
            val |= static_cast<unsigned char>(data[i + 2]);
        out.push_back(chars[(val >> 18) & 0x3F]);
        out.push_back(chars[(val >> 12) & 0x3F]);
        if (i + 1 < data.size())
            out.push_back(chars[(val >> 6) & 0x3F]);
        if (i + 2 < data.size())
            out.push_back(chars[val & 0x3F]);
    }
    return out;
}

// Deterministic filler bytes; any byte string of the right length is a
// well-formed ML-DSA public key encoding.
std::string filler_bytes(size_t len, unsigned char start = 7) {
    std::string out(len, '\0');
    unsigned char value = start;
    for (size_t i = 0; i < len; i++) {
        value = static_cast<unsigned char>(value * 31 + 17);
        out[i] = static_cast<char>(value);
    }
    return out;
}

std::string akp_jwk(const std::string &kid, const std::string &alg,
                    const std::string &pub_b64, const std::string &extra = "") {
    std::string jwk = "{\"kty\": \"AKP\", ";
    if (!alg.empty()) {
        jwk += "\"alg\": \"" + alg + "\", ";
    }
    return jwk + "\"use\": \"sig\", \"kid\": \"" + kid + "\", \"pub\": \"" +
           pub_b64 + "\"" + extra + "}";
}

std::string jwks_of(const std::vector<std::string> &keys) {
    std::string out = "{\"keys\": [";
    for (size_t i = 0; i < keys.size(); i++) {
        out += (i ? ", " : "") + keys[i];
    }
    return out + "]}";
}

// The ES256 JWK for ec_public, as the library itself serializes it.
std::string ec_public_jwk(const std::string &kid) {
    const std::string tmp_issuer = "https://mldsa.example.org/ec-jwk-helper";
    char *err_msg = nullptr;
    if (scitoken_store_public_ec_key(tmp_issuer.c_str(), kid.c_str(), ec_public,
                                     &err_msg) != 0) {
        std::string err = err_msg ? err_msg : "";
        free(err_msg);
        throw std::runtime_error("scitoken_store_public_ec_key: " + err);
    }
    char *jwks = nullptr;
    if (keycache_get_cached_jwks(tmp_issuer.c_str(), &jwks, &err_msg) != 0) {
        std::string err = err_msg ? err_msg : "";
        free(err_msg);
        throw std::runtime_error("keycache_get_cached_jwks: " + err);
    }
    picojson::value json;
    std::string parse_err = picojson::parse(json, jwks);
    free(jwks);
    if (!parse_err.empty()) {
        throw std::runtime_error("bad JWKS: " + parse_err);
    }
    return json.get("keys").get(0).serialize();
}

void set_jwks(const std::string &issuer, const std::string &jwks) {
    char *err_msg = nullptr;
    int rv = keycache_set_jwks(issuer.c_str(), jwks.c_str(), &err_msg);
    std::string err = err_msg ? err_msg : "";
    free(err_msg);
    ASSERT_EQ(rv, 0) << err;
}

// Deserialize (and verify) a token; returns "" on success, else the error.
std::string verify_token(const std::string &token) {
    std::unique_ptr<void, decltype(&scitoken_destroy)> read_token(
        scitoken_create(nullptr), scitoken_destroy);
    char *err_msg = nullptr;
    int rv = scitoken_deserialize_v2(token.c_str(), read_token.get(), nullptr,
                                     &err_msg);
    std::string err = err_msg ? err_msg : "(no error message)";
    free(err_msg);
    return rv == 0 ? "" : err;
}

// Sign a SciToken for `issuer` with the given key.
std::string sign_token(const std::string &kid, const std::string &alg,
                       const std::string &pub_pem, const std::string &priv_pem,
                       const std::string &issuer,
                       const std::string &sub = "mldsa-user") {
    char *err_msg = nullptr;
    std::unique_ptr<void, decltype(&scitoken_key_destroy)> key(
        scitoken_key_create(kid.c_str(), alg.c_str(), pub_pem.c_str(),
                            priv_pem.c_str(), &err_msg),
        scitoken_key_destroy);
    if (!key) {
        std::string err = err_msg ? err_msg : "";
        free(err_msg);
        throw std::runtime_error("scitoken_key_create: " + err);
    }
    std::unique_ptr<void, decltype(&scitoken_destroy)> token(
        scitoken_create(key.get()), scitoken_destroy);
    if (scitoken_set_claim_string(token.get(), "iss", issuer.c_str(),
                                  &err_msg) != 0 ||
        scitoken_set_claim_string(token.get(), "sub", sub.c_str(), &err_msg) !=
            0 ||
        scitoken_set_claim_string(token.get(), "scope", "read:/mldsa",
                                  &err_msg) != 0) {
        std::string err = err_msg ? err_msg : "";
        free(err_msg);
        throw std::runtime_error("scitoken_set_claim_string: " + err);
    }
    scitoken_set_lifetime(token.get(), 60);
    char *value = nullptr;
    if (scitoken_serialize(token.get(), &value, &err_msg) != 0) {
        std::string err = err_msg ? err_msg : "";
        free(err_msg);
        throw std::runtime_error("scitoken_serialize: " + err);
    }
    std::string result(value);
    free(value);
    return result;
}

// A token whose header names `alg`/`kid` and whose signature is `sig_len`
// filler bytes.  Used where verification must fail before (or regardless of)
// checking the signature, so it works on platforms without ML-DSA.
std::string fake_token(const std::string &alg, const std::string &kid,
                       const std::string &issuer, size_t sig_len) {
    std::string header =
        "{\"alg\":\"" + alg + "\",\"kid\":\"" + kid + "\",\"typ\":\"JWT\"}";
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch())
                   .count();
    std::string payload =
        "{\"iss\":\"" + issuer +
        "\",\"sub\":\"mldsa-user\",\"iat\":" + std::to_string(now) +
        ",\"exp\":" + std::to_string(now + 60) + "}";
    return b64url_encode(header) + "." + b64url_encode(payload) + "." +
           b64url_encode(filler_bytes(sig_len, 3));
}

std::string base64url_decode_segment(const std::string &token, int index) {
    auto decoded = jwt::decode(token);
    if (index == 2) {
        return decoded.get_signature();
    }
    return index == 0 ? decoded.get_header() : decoded.get_payload();
}

#ifdef SCITOKENS_HAVE_MLDSA

struct MldsaTestKey {
    std::string alg;
    std::string pub_pem;
    std::string priv_pem;
    std::string pub_b64;
};

std::string bio_to_string(BIO *bio) {
    char *data = nullptr;
    long len = BIO_get_mem_data(bio, &data);
    return std::string(data, len > 0 ? len : 0);
}

MldsaTestKey key_from_pkey(const std::string &alg, EVP_PKEY *pkey) {
    MldsaTestKey key;
    key.alg = alg;
    std::unique_ptr<BIO, decltype(&BIO_free_all)> pub_bio(BIO_new(BIO_s_mem()),
                                                          BIO_free_all);
    std::unique_ptr<BIO, decltype(&BIO_free_all)> priv_bio(BIO_new(BIO_s_mem()),
                                                           BIO_free_all);
    if (PEM_write_bio_PUBKEY(pub_bio.get(), pkey) != 1 ||
        PEM_write_bio_PrivateKey(priv_bio.get(), pkey, nullptr, nullptr, 0,
                                 nullptr, nullptr) != 1) {
        throw std::runtime_error("failed to write ML-DSA test key");
    }
    key.pub_pem = bio_to_string(pub_bio.get());
    key.priv_pem = bio_to_string(priv_bio.get());

    std::string raw(mldsa_sizes(alg).pub_len, '\0');
    size_t raw_len = 0;
    if (EVP_PKEY_get_octet_string_param(
            pkey, OSSL_PKEY_PARAM_PUB_KEY,
            reinterpret_cast<unsigned char *>(&raw[0]), raw.size(),
            &raw_len) != 1 ||
        raw_len != raw.size()) {
        throw std::runtime_error("failed to read ML-DSA public key");
    }
    key.pub_b64 = b64url_encode(raw);
    return key;
}

MldsaTestKey generate_mldsa_key(const std::string &alg) {
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(
        EVP_PKEY_CTX_new_from_name(nullptr, alg.c_str(), nullptr),
        EVP_PKEY_CTX_free);
    EVP_PKEY *raw = nullptr;
    if (!ctx || EVP_PKEY_keygen_init(ctx.get()) <= 0 ||
        EVP_PKEY_keygen(ctx.get(), &raw) <= 0) {
        throw std::runtime_error("failed to generate " + alg + " key");
    }
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> pkey(raw,
                                                             EVP_PKEY_free);
    return key_from_pkey(alg, pkey.get());
}

// Seed-only PKCS#8 (RFC 9881) PEM for a 32-byte seed.
std::string seed_only_pem(const std::string &alg, const std::string &seed) {
    unsigned char der[54] = {0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06,
                             0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
                             0x03, 0x00, 0x04, 0x22, 0x80, 0x20};
    der[17] = mldsa_sizes(alg).oid_last_byte;
    memcpy(der + 22, seed.data(), 32);
    std::unique_ptr<BIO, decltype(&BIO_free_all)> bio(BIO_new(BIO_s_mem()),
                                                      BIO_free_all);
    if (PEM_write_bio(bio.get(), "PRIVATE KEY", "", der, sizeof(der)) <= 0) {
        throw std::runtime_error("failed to write seed-only PEM");
    }
    return bio_to_string(bio.get());
}

MldsaTestKey key_from_private_pem(const std::string &alg,
                                  const std::string &priv_pem) {
    std::unique_ptr<BIO, decltype(&BIO_free_all)> bio(
        BIO_new_mem_buf(priv_pem.data(), static_cast<int>(priv_pem.size())),
        BIO_free_all);
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> pkey(
        PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr),
        EVP_PKEY_free);
    if (!pkey) {
        throw std::runtime_error("failed to load " + alg + " private key");
    }
    MldsaTestKey key = key_from_pkey(alg, pkey.get());
    key.priv_pem = priv_pem; // keep the original (e.g. seed-only) encoding
    return key;
}

#endif // SCITOKENS_HAVE_MLDSA

// Each case gets its own issuer so cached JWKS never leak between tests.
std::string mldsa_issuer(const std::string &name) {
    return "https://mldsa.example.org/" + name;
}

} // namespace

#ifdef SCITOKENS_HAVE_MLDSA

void mldsa_round_trip(const std::string &alg) {
    MLDSA_REQUIRE_SUPPORT(alg);
    const auto &sizes = mldsa_sizes(alg);
    const std::string issuer = mldsa_issuer("roundtrip-" + alg);

    MldsaTestKey key = generate_mldsa_key(alg);
    set_jwks(issuer, jwks_of({akp_jwk("k1", alg, key.pub_b64)}));
    std::string token =
        sign_token("k1", alg, key.pub_pem, key.priv_pem, issuer);

    EXPECT_EQ(jwt::decode(token).get_algorithm(), alg);
    EXPECT_EQ(base64url_decode_segment(token, 2).size(), sizes.sig_len);
    std::cout << "[     NOTE ] " << alg << " token size: " << token.size()
              << " bytes" << std::endl;

    EXPECT_EQ(verify_token(token), "");
}

TEST(MldsaTest, RoundTrip44) { mldsa_round_trip("ML-DSA-44"); }
TEST(MldsaTest, RoundTrip65) { mldsa_round_trip("ML-DSA-65"); }
TEST(MldsaTest, RoundTrip87) { mldsa_round_trip("ML-DSA-87"); }

namespace {

// The JOSE example keys in RFC 9964 Appendix A.1.  Each uses the all-zero
// 32-byte seed as its private key, and each "kid" is the RFC 7638 JWK
// thumbprint of the public key, so the kid alone pins the published key.
const struct {
    const char *alg;
    const char *kid;
} kRfc9964Examples[] = {
    {"ML-DSA-44", "T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o"},
    {"ML-DSA-65", "Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM"},
    {"ML-DSA-87", "tRn1JNIkgMsABVQBlXeDHxAIcclh-2IX0UdDEzPt5XU"},
};

// RFC 7638 thumbprint of an AKP public key: base64url(SHA-256) of its
// required members, "alg", "kty" and "pub", in that order with no spaces.
std::string akp_thumbprint(const std::string &alg, const std::string &pub_b64) {
    const std::string members =
        "{\"alg\":\"" + alg + "\",\"kty\":\"AKP\",\"pub\":\"" + pub_b64 + "\"}";
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int md_len = 0;
    if (EVP_Digest(members.data(), members.size(), md, &md_len, EVP_sha256(),
                   nullptr) != 1) {
        throw std::runtime_error("SHA-256 failed");
    }
    return b64url_encode(
        std::string(reinterpret_cast<const char *>(md), md_len));
}

} // namespace

TEST(MldsaTest, Rfc9964ExampleKeys) {
    // Derive the public key from the RFC's all-zero seed, check it is the
    // RFC's published key (via its thumbprint kid), then sign with the
    // seed-only private key alone and verify against that key.
    for (const auto &example : kRfc9964Examples) {
        const std::string alg = example.alg;
        MLDSA_REQUIRE_SUPPORT(alg);
        const std::string issuer = mldsa_issuer("rfc9964-" + alg);
        MldsaTestKey key =
            key_from_private_pem(alg, seed_only_pem(alg, std::string(32, 0)));
        EXPECT_EQ(akp_thumbprint(alg, key.pub_b64), example.kid) << alg;

        set_jwks(issuer, jwks_of({akp_jwk(example.kid, alg, key.pub_b64)}));
        std::string token =
            sign_token(example.kid, alg, "", key.priv_pem, issuer);
        EXPECT_EQ(verify_token(token), "") << alg;
    }
}

TEST(MldsaTest, Tampering) {
    const std::string alg = "ML-DSA-44";
    MLDSA_REQUIRE_SUPPORT(alg);
    const std::string issuer = mldsa_issuer("tamper");
    MldsaTestKey key = generate_mldsa_key(alg);
    set_jwks(issuer, jwks_of({akp_jwk("k1", alg, key.pub_b64)}));

    std::string good =
        sign_token("k1", alg, key.pub_pem, key.priv_pem, issuer, "alice");
    std::string other =
        sign_token("k1", alg, key.pub_pem, key.priv_pem, issuer, "mallory");
    ASSERT_EQ(verify_token(good), "");
    ASSERT_EQ(verify_token(other), "");

    // Payload from another token, signature from the first.
    auto dot1 = good.find('.');
    auto dot2 = good.rfind('.');
    auto other_dot1 = other.find('.');
    auto other_dot2 = other.rfind('.');
    std::string swapped =
        good.substr(0, dot1 + 1) +
        other.substr(other_dot1 + 1, other_dot2 - other_dot1 - 1) +
        good.substr(dot2);
    EXPECT_NE(verify_token(swapped).find("invalid signature"),
              std::string::npos);

    // One changed character in the middle of the signature.  The failure
    // must not leave entries on the thread's OpenSSL error queue, which would
    // confuse the host application's own OpenSSL calls.
    std::string flipped = good;
    size_t pos = dot2 + 1 + (good.size() - dot2) / 2;
    flipped[pos] = flipped[pos] == 'A' ? 'B' : 'A';
    ERR_clear_error();
    EXPECT_NE(verify_token(flipped).find("invalid signature"),
              std::string::npos);
    EXPECT_EQ(ERR_peek_error(), 0ul);

    // Truncated signature.
    EXPECT_NE(verify_token(good.substr(0, good.size() - 4)), "");
}

TEST(MldsaTest, ParameterSetConfusion) {
    // A token signed with ML-DSA-44 whose kid names an ML-DSA-65 key.
    MLDSA_REQUIRE_SUPPORT("ML-DSA-44");
    MLDSA_REQUIRE_SUPPORT("ML-DSA-65");
    const std::string issuer = mldsa_issuer("param-confusion");
    MldsaTestKey key44 = generate_mldsa_key("ML-DSA-44");
    MldsaTestKey key65 = generate_mldsa_key("ML-DSA-65");
    set_jwks(issuer, jwks_of({akp_jwk("k65", "ML-DSA-65", key65.pub_b64)}));
    std::string token =
        sign_token("k65", "ML-DSA-44", key44.pub_pem, key44.priv_pem, issuer);
    EXPECT_NE(verify_token(token).find("wrong algorithm"), std::string::npos);
}

TEST(MldsaTest, KeyCreateParameterSetMismatch) {
    MLDSA_REQUIRE_SUPPORT("ML-DSA-65");
    MldsaTestKey key65 = generate_mldsa_key("ML-DSA-65");
    char *err_msg = nullptr;
    void *key = scitoken_key_create("k", "ML-DSA-44", key65.pub_pem.c_str(),
                                    key65.priv_pem.c_str(), &err_msg);
    EXPECT_EQ(key, nullptr);
    ASSERT_NE(err_msg, nullptr);
    EXPECT_NE(std::string(err_msg).find("ML-DSA-44"), std::string::npos)
        << err_msg;
    free(err_msg);
    scitoken_key_destroy(key);

    // Public key from a different ML-DSA-65 key pair.
    MldsaTestKey other65 = generate_mldsa_key("ML-DSA-65");
    err_msg = nullptr;
    key = scitoken_key_create("k", "ML-DSA-65", other65.pub_pem.c_str(),
                              key65.priv_pem.c_str(), &err_msg);
    EXPECT_EQ(key, nullptr);
    free(err_msg);
    scitoken_key_destroy(key);
}

TEST(MldsaTest, DeserializeAsync) {
    const std::string alg = "ML-DSA-44";
    MLDSA_REQUIRE_SUPPORT(alg);
    const std::string issuer = mldsa_issuer("async");
    MldsaTestKey key = generate_mldsa_key(alg);
    set_jwks(issuer, jwks_of({akp_jwk("k1", alg, key.pub_b64)}));
    std::string token =
        sign_token("k1", alg, key.pub_pem, key.priv_pem, issuer);

    char *err_msg = nullptr;
    SciToken scitoken = nullptr;
    SciTokenStatus status = nullptr;
    int rv = scitoken_deserialize_start(token.c_str(), &scitoken, nullptr,
                                        &status, &err_msg);
    ASSERT_EQ(rv, 0) << err_msg;
    while (rv == 0 && status) {
        rv = scitoken_deserialize_continue(&scitoken, &status, &err_msg);
        ASSERT_EQ(rv, 0) << err_msg;
    }
    char *value = nullptr;
    ASSERT_EQ(scitoken_get_claim_string(scitoken, "sub", &value, &err_msg), 0)
        << err_msg;
    EXPECT_STREQ(value, "mldsa-user");
    free(value);
    scitoken_destroy(scitoken);
}

TEST(MldsaTest, SupportFollowsActiveLibraryContext) {
    // Support is checked in the calling thread's current OpenSSL library
    // context on every call, not cached for the process: a context without
    // ML-DSA reports it as unsupported, and restoring the default context
    // makes it usable again in the same process.
    const std::string alg = "ML-DSA-44";
    MLDSA_REQUIRE_SUPPORT(alg);
    MldsaTestKey key = generate_mldsa_key(alg);

    // A library context with only the "null" provider has no algorithms.
    std::unique_ptr<OSSL_LIB_CTX, decltype(&OSSL_LIB_CTX_free)> empty(
        OSSL_LIB_CTX_new(), OSSL_LIB_CTX_free);
    ASSERT_TRUE(empty != nullptr);
    OSSL_PROVIDER *null_prov = OSSL_PROVIDER_load(empty.get(), "null");
    ASSERT_TRUE(null_prov != nullptr);

    for (int round = 0; round < 2; round++) {
        OSSL_LIB_CTX *previous = OSSL_LIB_CTX_set0_default(empty.get());
        ASSERT_TRUE(previous != nullptr);
        char *err_msg = nullptr;
        void *k = scitoken_key_create("k", alg.c_str(), key.pub_pem.c_str(),
                                      key.priv_pem.c_str(), &err_msg);
        OSSL_LIB_CTX_set0_default(previous);
        EXPECT_EQ(k, nullptr);
        ASSERT_NE(err_msg, nullptr);
        EXPECT_NE(std::string(err_msg).find("OpenSSL 3.5"), std::string::npos)
            << err_msg;
        free(err_msg);
        scitoken_key_destroy(k);

        err_msg = nullptr;
        k = scitoken_key_create("k", alg.c_str(), key.pub_pem.c_str(),
                                key.priv_pem.c_str(), &err_msg);
        EXPECT_NE(k, nullptr) << (err_msg ? err_msg : "");
        free(err_msg);
        scitoken_key_destroy(k);
    }
    OSSL_PROVIDER_unload(null_prov);
}

#endif // SCITOKENS_HAVE_MLDSA

TEST(MldsaTest, HeaderEs256KidPointsAtAkpKey) {
    // An ES256 token whose kid names an ML-DSA key must not verify.
    const std::string issuer = mldsa_issuer("es256-at-akp");
    set_jwks(issuer, jwks_of({akp_jwk("akp", "ML-DSA-44",
                                      b64url_encode(filler_bytes(1312)))}));
    std::string token =
        sign_token("akp", "ES256", ec_public, ec_private, issuer);
    std::string err = verify_token(token);
    EXPECT_NE(err, "");
    if (test_mldsa_supported("ML-DSA-44")) {
        EXPECT_NE(err.find("wrong algorithm"), std::string::npos) << err;
    }
}

TEST(MldsaTest, HeaderMldsaKidPointsAtEcKey) {
    // A token claiming ML-DSA-44 whose kid names an ES256 key must not
    // verify (jwt-cpp only accepts the JWK's own algorithm).
    const std::string issuer = mldsa_issuer("mldsa-at-ec");
    set_jwks(issuer, jwks_of({ec_public_jwk("ec")}));
    EXPECT_NE(verify_token(fake_token("ML-DSA-44", "ec", issuer, 2420))
                  .find("wrong algorithm"),
              std::string::npos);
}

TEST(MldsaTest, MalformedJwks) {
    const std::string pub44 = b64url_encode(filler_bytes(1312));
    struct Case {
        const char *name;
        std::string jwk;
        std::string token_alg;
        std::string expected_error;
    };
    std::string ec_as_mldsa = ec_public_jwk("bad");
    // Turn the EC JWK into {"kty": "EC", "alg": "ML-DSA-44", ...}.
    auto alg_pos = ec_as_mldsa.find("\"ES256\"");
    ASSERT_NE(alg_pos, std::string::npos) << ec_as_mldsa;
    ec_as_mldsa.replace(alg_pos, 7, "\"ML-DSA-44\"");

    std::vector<Case> cases = {
        {"no-alg", akp_jwk("bad", "", pub44), "ML-DSA-44",
         "AKP keys must include \"alg\""},
        {"priv", akp_jwk("bad", "ML-DSA-44", pub44, ", \"priv\": \"AAAA\""),
         "ML-DSA-44", "must not contain the private key"},
        {"short",
         akp_jwk("bad", "ML-DSA-44", b64url_encode(filler_bytes(1311))),
         "ML-DSA-44", "wrong length"},
        {"long", akp_jwk("bad", "ML-DSA-44", b64url_encode(filler_bytes(1313))),
         "ML-DSA-44", "wrong length"},
        {"not-base64url", akp_jwk("bad", "ML-DSA-44", "+/" + pub44.substr(2)),
         "ML-DSA-44", "not valid base64url"},
        {"standard-padding", akp_jwk("bad", "ML-DSA-44", pub44 + "=="),
         "ML-DSA-44", "not valid base64url"},
        {"excess-padding", akp_jwk("bad", "ML-DSA-44", pub44 + "===="),
         "ML-DSA-44", "not valid base64url"},
        {"missing-pub",
         "{\"kty\": \"AKP\", \"alg\": \"ML-DSA-44\", \"kid\": "
         "\"bad\"}",
         "ML-DSA-44", "missing the \"pub\""},
        {"ec-with-mldsa-alg", ec_as_mldsa, "ML-DSA-44",
         "must have key type \"AKP\""},
        {"akp-with-es256-alg", akp_jwk("bad", "ES256", pub44), "ES256",
         "non-ML-DSA algorithm"},
    };
    for (const auto &c : cases) {
        const std::string issuer =
            mldsa_issuer(std::string("malformed-") + c.name);
        set_jwks(issuer, jwks_of({c.jwk}));
        std::string err = verify_token(fake_token(
            c.token_alg, "bad", issuer, c.token_alg == "ES256" ? 64 : 2420));
        EXPECT_NE(err.find(c.expected_error), std::string::npos)
            << c.name << ": got \"" << err << "\"";
    }
}

TEST(MldsaTest, KeyCreateEcKeyWithMldsaName) {
    for (const char *alg : kMldsaAlgs) {
        char *err_msg = nullptr;
        void *key =
            scitoken_key_create("k", alg, ec_public, ec_private, &err_msg);
        EXPECT_EQ(key, nullptr) << alg;
        ASSERT_NE(err_msg, nullptr) << alg;
        EXPECT_NE(std::string(err_msg).find(alg), std::string::npos) << err_msg;
        free(err_msg);
        scitoken_key_destroy(key);
    }
}

TEST(MldsaTest, MixedJwks) {
    // An issuer publishing both an ES256 and an ML-DSA-44 key: ES256 tokens
    // must always verify; ML-DSA tokens verify only where supported, and
    // otherwise fail with a clear error.
    const std::string issuer = mldsa_issuer("mixed");
    const std::string alg = "ML-DSA-44";
    const bool supported = test_mldsa_supported(alg);
    std::string mldsa_token;
    std::string pub_b64 = b64url_encode(filler_bytes(1312));
#ifdef SCITOKENS_HAVE_MLDSA
    MldsaTestKey key;
    if (supported) {
        key = generate_mldsa_key(alg);
        pub_b64 = key.pub_b64;
    }
#endif
    set_jwks(issuer, jwks_of({ec_public_jwk("A"), akp_jwk("B", alg, pub_b64)}));

    std::string es_token =
        sign_token("A", "ES256", ec_public, ec_private, issuer);
    EXPECT_EQ(verify_token(es_token), "");

    if (supported) {
#ifdef SCITOKENS_HAVE_MLDSA
        mldsa_token = sign_token("B", alg, key.pub_pem, key.priv_pem, issuer);
        EXPECT_EQ(verify_token(mldsa_token), "");
#endif
    } else {
        if (mldsa_required()) {
            FAIL() << alg << " not supported but SCITOKENS_REQUIRE_MLDSA set";
        }
        std::string err = verify_token(fake_token(alg, "B", issuer, 2420));
        EXPECT_NE(err.find("requires OpenSSL 3.5"), std::string::npos) << err;
    }
    // ES256 still verifies after the ML-DSA key was used (or rejected).
    EXPECT_EQ(verify_token(es_token), "");
}

TEST(MldsaTest, UnsupportedPlatform) {
    if (any_mldsa_supported()) {
        std::cout << "[     NOTE ] ML-DSA is supported here; the unsupported "
                     "path is exercised on older OpenSSL builds"
                  << std::endl;
        return;
    }
    if (mldsa_required()) {
        FAIL() << "ML-DSA not supported but SCITOKENS_REQUIRE_MLDSA is set";
    }
    for (const char *alg : kMldsaAlgs) {
        char *err_msg = nullptr;
        void *key = scitoken_key_create("k", alg, "", "dummy", &err_msg);
        EXPECT_EQ(key, nullptr);
        ASSERT_NE(err_msg, nullptr);
        std::string err(err_msg);
        free(err_msg);
        EXPECT_NE(err.find(alg), std::string::npos) << err;
        EXPECT_NE(err.find("OpenSSL 3.5"), std::string::npos) << err;
    }
}

TEST(MldsaTest, GenerateJwksTool) {
    scitokens_test::SecureTempDir dir("mldsa_generate_jwks_");
    ASSERT_TRUE(dir.valid());
    const std::string tool = SCITOKENS_GENERATE_JWKS_PATH;
    for (const char *alg : kMldsaAlgs) {
        const std::string prefix = dir.path() + "/" + alg;
        const std::string cmd =
            "'" + tool + "' --alg " + alg + " --kid tool-" + alg + " --jwks '" +
            prefix + ".json' --private '" + prefix + ".priv' --public '" +
            prefix + ".pub' > /dev/null 2>&1";
        int status = system(cmd.c_str());
        if (!test_mldsa_supported(alg)) {
            EXPECT_NE(status, 0) << alg;
            if (mldsa_required()) {
                ADD_FAILURE() << alg << " not supported but "
                              << "SCITOKENS_REQUIRE_MLDSA is set";
            }
            continue;
        }
        ASSERT_EQ(status, 0) << cmd;

        auto slurp = [](const std::string &path) {
            std::ifstream ifs(path);
            return std::string((std::istreambuf_iterator<char>(ifs)),
                               std::istreambuf_iterator<char>());
        };
        std::string jwks = slurp(prefix + ".json");
        std::string priv = slurp(prefix + ".priv");
        std::string pub = slurp(prefix + ".pub");

        struct stat st;
        ASSERT_EQ(stat((prefix + ".priv").c_str(), &st), 0);
        EXPECT_EQ(st.st_mode & 0777, 0600u) << alg;

        // Public JWKS only: AKP, the right alg, and no "priv".
        picojson::value json;
        ASSERT_EQ(picojson::parse(json, jwks), "") << jwks;
        const auto &jwk = json.get("keys").get(0);
        EXPECT_EQ(jwk.get("kty").to_str(), "AKP");
        EXPECT_EQ(jwk.get("alg").to_str(), alg);
        EXPECT_FALSE(jwk.contains("priv"));

        // Seed-only PKCS#8: 54 bytes of DER, i.e. a two-line PEM body.
        const std::string begin = "-----BEGIN PRIVATE KEY-----\n";
        ASSERT_EQ(priv.compare(0, begin.size(), begin), 0) << alg;
        std::string body = priv.substr(begin.size());
        body = body.substr(0, body.find("-----END"));
        body.erase(std::remove(body.begin(), body.end(), '\n'), body.end());
        EXPECT_EQ(body.size(), 72u) << alg; // base64 of 54 bytes

        // The generated key signs tokens that verify against the JWKS.
        const std::string issuer = mldsa_issuer(std::string("tool-") + alg);
        set_jwks(issuer, jwks);
        std::string token =
            sign_token(std::string("tool-") + alg, alg, pub, priv, issuer);
        EXPECT_EQ(verify_token(token), "") << alg;
    }
}

namespace {

std::string slurp_file(const std::string &path) {
    std::ifstream ifs(path);
    return std::string((std::istreambuf_iterator<char>(ifs)),
                       std::istreambuf_iterator<char>());
}

// True if the private key PEM loads and matches the public key PEM.
bool private_matches_public(const std::string &priv_pem,
                            const std::string &pub_pem) {
    std::unique_ptr<BIO, decltype(&BIO_free_all)> priv_bio(
        BIO_new_mem_buf(priv_pem.data(), static_cast<int>(priv_pem.size())),
        BIO_free_all);
    std::unique_ptr<BIO, decltype(&BIO_free_all)> pub_bio(
        BIO_new_mem_buf(pub_pem.data(), static_cast<int>(pub_pem.size())),
        BIO_free_all);
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> priv(
        PEM_read_bio_PrivateKey(priv_bio.get(), nullptr, nullptr, nullptr),
        EVP_PKEY_free);
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> pub(
        PEM_read_bio_PUBKEY(pub_bio.get(), nullptr, nullptr, nullptr),
        EVP_PKEY_free);
    if (!priv || !pub) {
        return false;
    }
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    return EVP_PKEY_eq(priv.get(), pub.get()) == 1;
#else
    return EVP_PKEY_cmp(priv.get(), pub.get()) == 1;
#endif
}

// Run scitokens-generate-jwks (ES256) with the given outputs; returns the
// exit status from system().
int run_generate_jwks(const std::string &kid_arg, const std::string &jwks,
                      const std::string &priv, const std::string &pub) {
    const std::string cmd = "'" + std::string(SCITOKENS_GENERATE_JWKS_PATH) +
                            "' --kid " + kid_arg + " --jwks '" + jwks +
                            "' --private '" + priv + "' --public '" + pub +
                            "' > /dev/null 2>&1";
    return system(cmd.c_str());
}

mode_t file_mode(const std::string &path) {
    struct stat st;
    if (stat(path.c_str(), &st) != 0) {
        return 0;
    }
    return st.st_mode & 0777;
}

} // namespace

TEST(GenerateJwksTest, KidIsJsonEscaped) {
    scitokens_test::SecureTempDir dir("generate_jwks_kid_");
    ASSERT_TRUE(dir.valid());
    const std::string jwks = dir.path() + "/jwks.json";
    // A key ID with a quote, a backslash and a slash must stay valid JSON and
    // round-trip exactly.
    ASSERT_EQ(run_generate_jwks("'a\"b\\c/d'", jwks, dir.path() + "/priv.pem",
                                dir.path() + "/pub.pem"),
              0);
    picojson::value json;
    std::string contents = slurp_file(jwks);
    ASSERT_EQ(picojson::parse(json, contents), "") << contents;
    EXPECT_EQ(json.get("keys").get(0).get("kid").to_str(), "a\"b\\c/d");
}

TEST(GenerateJwksTest, PrivateKeyFileIsProtected) {
    scitokens_test::SecureTempDir dir("generate_jwks_priv_");
    ASSERT_TRUE(dir.valid());
    const std::string jwks = dir.path() + "/jwks.json";
    const std::string pub = dir.path() + "/public.pem";
    const std::string priv = dir.path() + "/private.pem";

    // Creation: a new 0600 key that matches the public key.
    ASSERT_EQ(run_generate_jwks("k1", jwks, priv, pub), 0);
    EXPECT_EQ(file_mode(priv), 0600u);
    EXPECT_TRUE(private_matches_public(slurp_file(priv), slurp_file(pub)));

    // Replacement of an existing world-readable file: the result is 0600,
    // holds the new key, and none of the old contents.
    {
        std::ofstream old(priv);
        old << "old contents\n";
    }
    ASSERT_EQ(chmod(priv.c_str(), 0644), 0);
    ASSERT_EQ(run_generate_jwks("k2", jwks, priv, pub), 0);
    EXPECT_EQ(file_mode(priv), 0600u);
    std::string key = slurp_file(priv);
    EXPECT_EQ(key.find("old contents"), std::string::npos);
    EXPECT_TRUE(private_matches_public(key, slurp_file(pub)));

    // A hard link at the path: the linked file is not written to.
    const std::string victim = dir.path() + "/victim";
    const std::string linked = dir.path() + "/linked.pem";
    {
        std::ofstream v(victim);
        v << "victim contents\n";
    }
    ASSERT_EQ(chmod(victim.c_str(), 0644), 0);
    ASSERT_EQ(link(victim.c_str(), linked.c_str()), 0);
    ASSERT_EQ(run_generate_jwks("k3", jwks, linked, pub), 0);
    EXPECT_EQ(slurp_file(victim), "victim contents\n");
    EXPECT_EQ(file_mode(victim), 0644u);
    EXPECT_EQ(file_mode(linked), 0600u);
    EXPECT_TRUE(private_matches_public(slurp_file(linked), slurp_file(pub)));

    // A symlink at the path is refused and its target left untouched.
    const std::string target = dir.path() + "/target";
    const std::string symlinked = dir.path() + "/symlinked.pem";
    {
        std::ofstream t(target);
        t << "target contents\n";
    }
    ASSERT_EQ(symlink(target.c_str(), symlinked.c_str()), 0);
    EXPECT_NE(run_generate_jwks("k4", jwks, symlinked, pub), 0);
    EXPECT_EQ(slurp_file(target), "target contents\n");

    // No temporary files are left behind.
    struct DirCloser {
        void operator()(DIR *d) const { closedir(d); }
    };
    std::unique_ptr<DIR, DirCloser> d(opendir(dir.path().c_str()));
    ASSERT_TRUE(d != nullptr);
    while (struct dirent *ent = readdir(d.get())) {
        std::string name = ent->d_name;
        EXPECT_EQ(name.find(".pem."), std::string::npos) << name;
    }
}

#ifdef SCITOKENS_HAVE_MLDSA

namespace {

// The openssl command for the CLI interop test: $SCITOKENS_TEST_OPENSSL if
// set (e.g. when the openssl on PATH is LibreSSL), otherwise "openssl".
std::string openssl_cli() {
    const char *env = getenv("SCITOKENS_TEST_OPENSSL");
    return env && *env ? env : "openssl";
}

// Run a shell command; returns its exit status and captures its output.
int run_capture(const std::string &cmd, std::string &out) {
    out.clear();
    FILE *pipe = popen(cmd.c_str(), "r");
    if (!pipe) {
        return -1;
    }
    char buf[256];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), pipe)) > 0) {
        out.append(buf, n);
    }
    return pclose(pipe);
}

bool openssl_cli_supports(const std::string &alg) {
    std::string out;
    return run_capture("'" + openssl_cli() +
                           "' list -signature-algorithms 2>/dev/null",
                       out) == 0 &&
           out.find(alg) != std::string::npos;
}

// Raw public key (base64url) from a PEM SubjectPublicKeyInfo.
std::string pub_b64_from_public_pem(const std::string &alg,
                                    const std::string &pub_pem) {
    std::unique_ptr<BIO, decltype(&BIO_free_all)> bio(
        BIO_new_mem_buf(pub_pem.data(), static_cast<int>(pub_pem.size())),
        BIO_free_all);
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> pkey(
        PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr),
        EVP_PKEY_free);
    if (!pkey || !EVP_PKEY_is_a(pkey.get(), alg.c_str())) {
        throw std::runtime_error("not an " + alg + " public key");
    }
    std::string raw(mldsa_sizes(alg).pub_len, '\0');
    size_t raw_len = 0;
    if (EVP_PKEY_get_octet_string_param(
            pkey.get(), OSSL_PKEY_PARAM_PUB_KEY,
            reinterpret_cast<unsigned char *>(&raw[0]), raw.size(),
            &raw_len) != 1 ||
        raw_len != raw.size()) {
        throw std::runtime_error("failed to read " + alg + " public key");
    }
    return b64url_encode(raw);
}

} // namespace

TEST(MldsaTest, OpensslCliKeys) {
    // Keys made with the openssl command line, in each private key encoding
    // it can write, must sign tokens that verify against the key's JWK.
    const char *const formats[] = {"default", "seed-only", "priv-only",
                                   "seed-priv"};
    const std::string cli = openssl_cli();
    for (const char *alg_name : kMldsaAlgs) {
        const std::string alg = alg_name;
        MLDSA_REQUIRE_SUPPORT(alg);
        if (!openssl_cli_supports(alg)) {
            if (mldsa_required()) {
                FAIL() << "'" << cli << "' cannot generate " << alg
                       << " keys, but SCITOKENS_REQUIRE_MLDSA is set (set "
                       << "SCITOKENS_TEST_OPENSSL to an OpenSSL 3.5+ binary)";
            }
            std::cout << "[     NOTE ] '" << cli << "' cannot generate " << alg
                      << " keys; skipping" << std::endl;
            return;
        }
        for (const std::string format : formats) {
            SCOPED_TRACE(alg + " " + format);
            SecureTempDir dir("mldsa_cli_");
            ASSERT_TRUE(dir.valid());
            const std::string priv = dir.path() + "/private.pem";
            const std::string pub = dir.path() + "/public.pem";
            std::string cmd = "'" + cli + "' genpkey -algorithm " + alg;
            if (format != "default") {
                cmd += " -provparam ml-dsa.output_formats=" + format;
            }
            cmd += " -out '" + priv + "' 2>&1 && '" + cli + "' pkey -in '" +
                   priv + "' -pubout -out '" + pub + "' 2>&1";
            std::string out;
            ASSERT_EQ(run_capture(cmd, out), 0) << out;

            const std::string priv_pem = slurp_file(priv);
            const std::string pub_pem = slurp_file(pub);
            const std::string issuer =
                mldsa_issuer("cli-" + alg + "-" + format);
            set_jwks(issuer,
                     jwks_of({akp_jwk("cli", alg,
                                      pub_b64_from_public_pem(alg, pub_pem))}));
            // With the matching public key PEM, and with the private key alone.
            EXPECT_EQ(
                verify_token(sign_token("cli", alg, pub_pem, priv_pem, issuer)),
                "");
            EXPECT_EQ(
                verify_token(sign_token("cli", alg, "", priv_pem, issuer)), "");
        }
    }
}

#endif // SCITOKENS_HAVE_MLDSA

int main(int argc, char **argv) {
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}


SciTokens C++ Library
=====================

This repository implements a minimal library for creating and using SciTokens from C or C++.

[SciTokens](https://scitokens.org) provide a token format for distributed authorization.  The
tokens are self-describing, can be verified in a distributed fashion (no need to contact the
issuer to determine if the token is valid).  This is convenient for a federated environment where
several otherwise-independent storage endpoints want to delegate trust for an issuer for
managing a storage allocation.

Building
--------

To build the `scitokens-cpp` library, the following dependencies are needed:

   - [jwt-cpp] v0.5.0 or later (https://github.com/Thalhammer/jwt-cpp): A header-only C++ library for manipulating
     JWTs.
   - OpenSSL 1.0 or later.
   - `sqlite3`

CMake is used for the build system.  To build, from the source directory:

```
mkdir build
cd build
JWT_CPP_DIR=~/path/to/jwt-cpp cmake ..
make
```

Testing
-------

The easiest way to test `scitokens-cpp` is to head to the [SciTokens Demo app](https://demo.scitokens.org)
and copy the generated token.  Then, from the build directory:

```
echo "<your_token_here>" | ./scitokens-verify
```

Replace the given token above with the fresh one you just generated; using the above token should give an expired
token error. The token must be provided via standard input (stdin).

System JWKS Cache
-----------------

The library can read issuers' public keys from a system-wide cache, as defined by the
[WLCG standard system JWKS cache](https://zenodo.org/records/18392301). This allows tokens to be verified while an
issuer is unreachable, or on hosts without internet access. The library only reads this cache; it is populated by an
administrator or a separate tool.

These locations are searched in order, and the first unexpired entry for the issuer is used:

1. The directory named by the `JWKS_CACHE_DIR` environment variable
2. The file named by the `JWKS_CACHE_FILE` environment variable
3. The directory `/etc/jwks`
4. The file `/etc/jwks/cache.json`
5. The directory `/var/cache/jwks`
6. The file `/var/cache/jwks/cache.json`

In a directory, the file name is the hexadecimal SHA256 hash of the issuer URL. Files that cannot be parsed are
skipped.

If there is no usable entry, the library uses its own keycache and then downloads the keys from the issuer. It does the
same when an entry does not have the key ID that a token was signed with, for example after the issuer rotated its
keys. Entries in `/etc/jwks` are the exception: that location is for administrator overrides, so a key missing from
one of those entries is rejected.

Monitoring
----------

The library can emit per-issuer monitoring statistics in JSON via `scitoken_get_monitoring_json()` (C API). Common
fields include `successful_validations`, `unsuccessful_validations`, `successful_key_lookups`, and the filesystem
cache counters `system_cache_hits` and `system_cache_expired` that report JWKS lookups satisfied by system cache files
and expired cache entries that required a web fallback. `system_cache_parse_errors` reports how often a system cache
file was skipped because it could not be parsed. Monitoring file output can be enabled with the `monitoring.file` and
`monitoring.file_interval_s` configuration options.

Generating Keys for Testing
----------------------------

For testing and development purposes, you can generate key pairs using the `scitokens-generate-jwks` tool.
By default it generates an EC (ES256) key:

```
./scitokens-generate-jwks --kid my-key-id --jwks jwks.json --private private.pem --public public.pem
```

This generates:
- `jwks.json`: A JWKS (JSON Web Key Set) file containing the public key
- `public.pem`: The public key in PEM format
- `private.pem`: The private key in PEM format (created with mode 0600)

Use `--alg ML-DSA-44`, `--alg ML-DSA-65` or `--alg ML-DSA-87` to generate a post-quantum ML-DSA key instead
(see [Post-quantum signatures (ML-DSA)](#post-quantum-signatures-ml-dsa) below).  For ML-DSA, `jwks.json` holds an
RFC 9964 `"kty": "AKP"` key with no private part, and `private.pem` is a seed-only PKCS#8 key (RFC 9881), the form the
Python `cryptography` package (and therefore the Python SciTokens library) can load.

With an ES256 key you can then create and verify tokens locally:

```
# Create a token
./scitokens-create --cred public.pem --key private.pem --keyid my-key-id --issuer https://my-issuer.example.com --claim "sub=testuser"

# Verify the token
echo "<token>" | ./scitokens-verify --cred public.pem --issuer https://my-issuer.example.com --keyid my-key-id
```

`scitokens-verify --cred` accepts only an EC (ES256) public key.  To try an ML-DSA key, publish its `jwks.json` at
the issuer's `jwks_uri` and let `scitokens-verify` fetch it from the issuer, as a relying service would:

```
./scitokens-generate-jwks --alg ML-DSA-44 --kid my-mldsa-key --jwks jwks.json --private private.pem --public public.pem

# After publishing jwks.json at https://my-issuer.example.com
./scitokens-create --alg ML-DSA-44 --cred public.pem --key private.pem --keyid my-mldsa-key --issuer https://my-issuer.example.com --claim "sub=testuser" > token
./scitokens-verify < token
```

Post-quantum signatures (ML-DSA)
--------------------------------

scitokens-cpp can sign and verify tokens with ML-DSA (FIPS 204), as specified for JOSE by
[RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html).  The JWS algorithms are `ML-DSA-44`, `ML-DSA-65` and
`ML-DSA-87`, and issuers publish their public keys in the JWKS as `"kty": "AKP"` keys, which must include `"alg"`.

- **OpenSSL 3.5 or later is required** at build time and at run time.  This includes EL 9.7 and later, EL 10,
  Debian 13 and recent Fedora.  It is not available on EL8 (OpenSSL 1.1.1) or Ubuntu 22.04/24.04 (OpenSSL 3.0).  On
  those platforms the library still builds and ES256/RS256 work as before; ML-DSA keys and tokens are rejected with an
  error saying OpenSSL 3.5 or later is needed.  An issuer's JWKS may mix ES256 and ML-DSA keys: only the key named by
  a token's `kid` is examined, so ES256 tokens keep verifying everywhere (see the next point).
- **Give every key and token a `kid` before adding a key.**  A token without a `kid` is accepted only when the issuer's
  JWKS contains exactly one key.  Before publishing an ML-DSA key next to an existing ES256 key, make sure every
  still-valid token carries a `kid` that matches its signing key, and give the new key a distinct `kid`.  Otherwise
  ES256 tokens without a `kid` stop verifying as soon as the second key appears.
- **Relying services should upgrade first.**  Services that validate tokens (XRootD, HTCondor, ...) need a build with
  ML-DSA support before an issuer switches to ML-DSA keys.
- **EL9 crypto policies.**  Red Hat documents that RHEL 9 needs the post-quantum crypto-policy subpolicy
  (`update-crypto-policies --set DEFAULT:PQ`) to use post-quantum algorithms.  In our tests on AlmaLinux 9.9 with
  OpenSSL 3.5 and the `DEFAULT` policy, ML-DSA signing and verification in scitokens-cpp worked without it; check
  your site's policy if ML-DSA is reported as unsupported.
- **Token size.**  ML-DSA signatures are much larger than ES256 signatures (2420, 3309 and 4627 bytes before base64url
  encoding).  A small token is about 3.5 KB with ML-DSA-44, 4.7 KB with ML-DSA-65 and 6.5 KB with ML-DSA-87, compared
  with a few hundred bytes for ES256; tokens with more claims are larger.  Many HTTP servers limit headers to 8 KB,
  so **ML-DSA-44 is recommended for bearer tokens.**

Instructions for Generating a Release
-------------------------------------

SciTokens-cpp includes a submodule, jwt-cpp.  Therefore, to create a release, you have to include the submodule into the release.

    VER=0.3.3 # for example
    git archive --prefix "scitokens-cpp-$VER/" -o "scitokens-cpp-$VER.tar" v$VER
    git submodule update --init
    git submodule foreach --recursive "git archive --prefix=scitokens-cpp-$VER/\$path/ --output=\$sha1.tar HEAD && tar --concatenate --file=$(pwd)/scitokens-cpp-$VER.tar \$sha1.tar && rm \$sha1.tar"
    gzip "scitokens-cpp-$VER.tar"

Before tagging a new release, make sure that the RPM spec file has an updated
version number and an associated changelog entry.
Also, make sure that the ``debian/changelog`` has an entry that matches the
RPM changelog entry.

This package is built on the
[cvmfs-config OpenSUSE Build Service](https://build.opensuse.org/project/show/home:cvmfs:contrib).
In order to support that run `debian/obsupdate.sh` whenever the version
or release number is changed in `rpm/scitokens-cpp.spec`, and commit the
generated `debian/scitokens-cpp.dsc` before tagging the release.


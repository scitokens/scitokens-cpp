API Reference
=============

This page provides the complete API reference for the SciTokens C++ library. 
The API is primarily exposed as a C interface for maximum compatibility.

Signing Algorithms
------------------

Tokens can be signed and verified with these JWS algorithms:

* ``ES256`` (ECDSA with P-256; the default in the command-line tools)
* ``RS256`` (RSA)
* ``ML-DSA-44``, ``ML-DSA-65`` and ``ML-DSA-87``: post-quantum ML-DSA
  (FIPS 204) signatures as specified for JOSE by
  `RFC 9964 <https://www.rfc-editor.org/rfc/rfc9964.html>`_

The ML-DSA algorithms need OpenSSL 3.5 or later, both when the library is built
and at run time.  Where ML-DSA is not available (for example EL8 with OpenSSL
1.1.1, or Ubuntu 22.04/24.04 with OpenSSL 3.0), ``scitoken_key_create`` returns
``NULL`` for an ML-DSA algorithm, and validating an ML-DSA token fails, with an
error that names the algorithm and the OpenSSL 3.5 requirement.  ES256 and
RS256 are unaffected.

When validating, the issuer's JWKS must publish ML-DSA public keys as RFC 9964
``"kty": "AKP"`` keys with an ``"alg"`` value.  A key is rejected if ``"alg"``
is missing, if it contains a private key (``"priv"``), if ``"pub"`` is not
canonical unpadded base64url of exactly the right length, or if its key type and algorithm do not
match.  The token's ``alg`` header must equal the key's ``alg``.  Only the key
named by the token's ``kid`` is examined, so ES256 tokens from an issuer that
also publishes ML-DSA keys verify on every platform.

A token without a ``kid`` is accepted only when the issuer's JWKS contains
exactly one key.  Before an issuer publishes an ML-DSA key next to an existing
ES256 key, every still-valid token must carry a ``kid`` that matches its
signing key, and the new key needs a distinct ``kid``; otherwise ES256 tokens
without a ``kid`` stop verifying once the second key is published.

ML-DSA signatures are large (2420, 3309 and 4627 bytes for ML-DSA-44, -65 and
-87 before base64url encoding), so a small token grows from a few hundred
bytes with ES256 to about 3.5 KB, 4.7 KB and 6.5 KB respectively.  Because many
HTTP servers limit request headers to 8 KB, ML-DSA-44 is recommended for bearer
tokens.  On EL9, Red Hat documents the ``DEFAULT:PQ`` crypto-policy subpolicy
for post-quantum algorithms; see the README for what we observed.

Functions
---------

.. doxygenfile:: scitokens.h
   :project: scitokens-cpp
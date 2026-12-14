# Threat model: `laravel-rust-oidc`

`laravel-rust-oidc` signs users in to a Laravel for Rust application through an OpenID Connect
provider. It builds the authorization redirect, handles the callback, exchanges the code, verifies
the ID token, optionally calls UserInfo, and builds the logout redirect. A flaw here lets someone sign
in as another user, so the package is `security_sensitive = true`.

This document lists what we protect, where untrusted data enters, the concrete attacks we considered,
the code that stops each one, and what remains the application's job. File paths are relative to
`crates/core/src/` unless stated.

## Assets

| Asset | Why it matters |
| --- | --- |
| The authenticated identity (`OidcUser.sub`, `email`, claims) | Applications create sessions and link accounts from it. Forging it is account takeover. |
| `client_secret` | Lets anyone redeem codes issued to this client. |
| Authorization `code`, PKCE `code_verifier`, `state`, `nonce` | Together they bind a callback to the browser session that started it. |
| Access, refresh and ID tokens | Bearer credentials for the provider's APIs and for logout. |
| Verification keys and the JWKS cache | Swapping or poisoning them means accepting forged tokens. |
| Process availability | Callback handlers must not panic or be driven into unbounded CPU, memory or outbound requests. |

## Trust boundaries and inputs

| Boundary | Untrusted input | Entry point |
| --- | --- | --- |
| Browser → application callback | `code`, `state` query parameters; any token the application passes to `verify_id_token` | `OidcClient::exchange_code`, `OidcClient::verify_id_token`, `jwt::verify_id_token` |
| Provider → application (HTTPS) | Discovery document, JWKS, token response, UserInfo (JSON or JWT) | `discovery.rs`, `jwk.rs`, `token.rs`, `client.rs` |
| Network path | Anything between the application and the provider | `http.rs` (`rustls`, `webpki-roots`) |
| Application session store | The serialized `AuthorizationState` coming back on the callback | `client.rs::exchange_code` |
| Operator configuration | Issuer, endpoints, static keys, algorithm list, timing knobs | `client.rs::OidcClientConfig::validate`, `crates/laravel-rust-oidc/src/config.rs` |

The provider named by the configured issuer is trusted to issue identities; everything it serves is
still parsed defensively, because a compromised or misconfigured provider, a hostile network, or an
attacker posting crafted tokens must not be able to crash the process or bypass verification. The
operator's configuration is trusted but validated so mistakes fail closed.

## Threats and mitigations

### T1: JWT algorithm confusion (`alg: none`, `HS*` with a public key, unpinned downgrade)

- **Attack:** a token with `alg: none`, or `alg: HS256` that uses the provider's public key as an HMAC
  secret, or a weaker algorithm than the one the provider uses (for example `RS256` when `PS256` is
  expected).
- **Mitigation:**
  - `algorithm.rs::SigningAlgorithm::parse_jws_alg` rejects `none` in any case and every `HS*` value
    with `DisallowedAlgorithm`. Matching is case-sensitive and byte-based, so it never panics on
    multi-byte input (this was a reachable panic before the audit fix).
  - `jwt.rs::verify_jws_signature` accepts the header `alg` only if it is in the caller's pinned
    `allowed_algorithms` (default `[RS256]`), then uses that pinned value, never the header text, to
    pick the verification routine.
  - There is no symmetric key type: `jwk.rs::VerificationKey::from_jwk` rejects `kty: "oct"`.
- **Tests:** `tests/security_and_protocol.rs::rejects_alg_none_all_cases_hs_key_confusion_unpinned_alg_crit_and_header_injection`,
  `tests/hardening.rs::multibyte_alg_header_is_rejected_without_panicking`, `algorithm.rs` unit tests,
  fixtures `jwt-alg-none-rejected` and `jwt-hs256-key-confusion-rejected`.

### T2: Algorithm and key-type mismatch

- **Attack:** an `ES384` header verified with a P-256 key, an `EdDSA` header with an EC key, an RSA
  key used for a PSS-only purpose, or a JWK that claims one `alg` and holds another key type.
- **Mitigation:** `jwk.rs::VerificationKey::material_matches_algorithm` binds each algorithm to one
  key type and curve: `RS*`/`PS*` need RSA, `ES256` P-256, `ES384` P-384, `EdDSA` Ed25519. A JWK `alg`
  must parse and match its key type or the key is refused. An unrestricted `id-RSASSA-PSS` SPKI key
  is restricted to `PS*` (RFC 4055 §1.2), and parameterized `id-RSASSA-PSS` SPKI keys are rejected
  so explicit hash/MGF/salt-length constraints are never ignored (RFC 4055 §3.3).
  `VerificationKey::verify` re-checks compatibility before calling `ring`.
- **Tests:** `tests/hardening.rs::algorithm_must_match_key_type_and_curve`,
  `jwk.rs::tests::rsassa_pss_spki_keys_only_verify_pss`,
  `jwk.rs::tests::parameterized_rsassa_pss_spki_key_is_rejected`.

### T3: Header injection (`jwk`, `jku`, `x5u`, `x5c`, `crit`)

- **Attack:** a token that carries its own key or points at an attacker-hosted key URL or
  certificate chain, or marks an extension as critical so a lenient verifier ignores it.
- **Mitigation:** `jwt.rs::verify_jws_signature` rejects `jwk`, `jku`, `x5u` and `x5c`
  (`DisallowedHeaderParameter`; OIDC Core §10.1) and any `crit` member, including an empty array
  (`UnsupportedCriticalHeader`). Keys come only from configuration or the discovered `jwks_uri`.
- **Tests:** `tests/hardening.rs::embedded_key_and_certificate_headers_are_rejected`.

### T4: Parser differentials (duplicate members, non-canonical base64url)

- **Attack:** `{"alg":"RS256","alg":"none"}` or two `sub` members, read one way by the provider or a
  WAF and another way here; padded, whitespace-laden or non-canonical base64url that some decoders
  accept.
- **Mitigation:** `strict_json.rs::parse_object` rejects duplicate member names at every depth in
  the JOSE header and the claims (RFC 7515 §5.2, RFC 7519 §7.2). Segments decode with
  `URL_SAFE_NO_PAD`, which refuses padding, `+`/`/`, whitespace and non-zero trailing bits; tokens
  containing whitespace, empty segments or other than three segments are rejected first. The
  payload is decoded only after the signature verifies.
- **Tests:** `tests/hardening.rs::duplicate_header_or_claim_members_are_rejected_even_when_signed`,
  `tests/hardening.rs::base64url_must_be_canonical_unpadded_and_whitespace_free`, `strict_json.rs` unit tests.

### T5: Malformed key material (ASN.1, PEM, JWK, ECDSA, Ed25519, RSA)

- **Attack:** crafted DER, PEM or JWK that panics a parser, smuggles a curve identifier, or yields a
  key that is weaker than it looks.
- **Mitigation:**
  - `jwk.rs::parse_spki_der` uses `spki`/`der` (no unsafe code); the EC curve parameter must be an
    OBJECT IDENTIFIER TLV (an OCTET STRING that merely contains OID bytes was accepted before the
    audit and is now refused). EC points must be uncompressed and of exact length; Ed25519 keys 32
    bytes.
  - `jwk.rs::parse_x509_cert_spki` walks `tbsCertificate` with `der`, takes the
    `subjectPublicKeyInfo` TLV and requires no trailing bytes. Certificates are key containers only;
    no chain or validity checks are made, so only configure certificates you trust.
  - RSA JWK moduli and exponents require minimal unsigned big-endian encodings.
    `jwk.rs::normalize_rsa_components` requires a 2048 to 8192-bit modulus and an odd public
    exponent of at least 3 and at most 32 bits. `ring` re-checks both at verification.
  - ECDSA signatures must be fixed-width `R || S` (64 bytes for `ES256`, 96 for `ES384`); DER
    signatures and wrong lengths fail (`ECDSA_P256_SHA256_FIXED`, `ECDSA_P384_SHA384_FIXED`).
- **Tests:** `tests/hardening.rs::ecdsa_signatures_must_be_fixed_width_raw_r_s`,
  `tests/hardening.rs::jwk_use_key_ops_and_kty_filters`, `jwk.rs` unit tests, fuzz target `jwks_parse`.

### T6: Claim validation bypass (`iss`, `aud`, `azp`, `sub`, `exp`, `nbf`, `iat`, `nonce`, `at_hash`)

- **Attack:** a validly signed token minted for another client, another issuer, another session or
  another time; a replayed token; an ID token paired with a different access token.
- **Mitigation** (`jwt.rs::validate_id_token_claims`, OIDC Core §3.1.3.7):
  - `iss` must equal the configured issuer exactly.
  - `aud` defaults to single-audience `client_id` (`require_single_audience = true`); even when
    `require_single_audience = false`, every additional audience must be explicitly listed in
    `trusted_audiences` and `azp` must equal `client_id` (OIDC Core §3.1.3.7 steps 3–5). Whenever
    `azp` is present it must equal `client_id`.
  - `sub` must be a non-empty string; `exp` is required and numeric; `nbf` and `iat` are checked
    against `now ± clock_skew`; `iat` is required by default and may be at most 24 hours old.
    `clock_skew` is capped at 10 minutes in both `OidcClientConfig::validate` and direct
    `jwt::verify_id_token` calls.
  - `nonce` is compared in constant time (`subtle`). `exchange_code` fails closed with
    `InvalidNonce` when nonces are enabled but the saved session state has none, so a stripped
    session cannot switch the check off.
  - `at_hash`, when present, must match the access token using the hash of the signing algorithm:
    SHA-256 for `*256`, SHA-384 for `*384`, SHA-512 for `*512` and for `EdDSA` (Ed25519), compared
    in constant time.
  - Only absent `typ` or generic `JWT` / `application/jwt` (case-insensitive) is accepted for ID
    tokens; every other explicit `typ` (`at+jwt`, `logout+jwt`, `secevent+jwt`, `dpop+jwt`,
    `oauth-authz-req+jwt`, etc.) is rejected.
  - `token.rs::exchange_authorization_code` requires a non-empty `access_token` and case-insensitive
    `token_type: Bearer` per OIDC Core §3.1.3.3.
- **Tests:** `tests/hardening.rs::claim_validation_edge_cases`, `tests/hardening.rs::at_hash_uses_the_signing_algorithm_hash_and_is_enforced`,
  `tests/hardening.rs::non_id_token_typ_values_are_rejected_for_id_tokens_only`,
  `tests/hardening.rs::exchange_code_fails_closed_when_saved_nonce_or_verifier_is_missing`,
  `tests/security_and_protocol.rs::validates_all_id_token_claims_and_at_hash_and_token_size`.

### T7: Login CSRF, state replay and PKCE downgrade

- **Attack:** an attacker's callback URL completed in the victim's browser; replay of an old
  callback; stripping or overriding the PKCE challenge, `state` or `nonce` in the authorization URL.
- **Mitigation:**
  - `pkce.rs::generate_authorization_state` draws `state`, `nonce` and the PKCE verifier from the OS
    CSPRNG (`ring::rand::SystemRandom`, 256 bits each) and always uses `S256`.
  - `pkce.rs::verify_state` compares in constant time and runs before any network call.
  - `client.rs::authorization_url_with_state` validates `state`, configured `nonce`, RFC 7636
    `code_verifier`, and `S256` challenge derivation before calling discovery, preventing callers
    from weakening or omitting PKCE.
  - `exchange_code` fails closed with `InvalidState` when PKCE is enabled but the saved state has no
    verifier.
  - `pkce.rs::build_authorization_url` rejects both `extra_parameters` and existing query parameters
    on `authorization_endpoint` that collide with `client_id`, `redirect_uri`, `scope`,
    `response_type`, `state`, `nonce`, `code_challenge`, or `code_challenge_method` (and
    `logout.rs::build_logout_url` rejects managed logout parameter names already in the endpoint
    query).
- **Residual:** single use of `AuthorizationState` is the application's job: delete it from the
  session when the callback starts. See `docs/security.md`.
- **Tests:** `tests/hardening.rs::reserved_authorization_parameters_cannot_be_overridden`, fixture
  `callback-invalid-state-rejected`.

### T8: Discovery spoofing and issuer mix-up

- **Attack:** a discovery document that claims another issuer, or that points the token or JWKS
  endpoint at plain HTTP.
- **Mitigation:** `discovery.rs::OidcDiscovery::validate` requires `issuer` to equal the configured
  issuer exactly, without slash, case or encoding normalisation (OIDC Discovery §4.3), and validates
  every advertised endpoint with `http.rs::validate_endpoint_url`. The ID token `iss` check uses the
  same configured value.
- **Tests:** `tests/hardening.rs::discovery_tolerates_null_lists_but_keeps_exact_issuer`, fuzz
  target `discovery_parse` (asserts the issuer equality invariant).

### T9: SSRF, plaintext transport and credential leakage through redirects or URLs

- **Attack:** sending the client secret, code or bearer token over HTTP, to a URL with embedded
  credentials, or to another origin via an HTTP redirect; leaking the access token through a
  `?access_token=` query string into logs.
- **Mitigation:**
  - `http.rs::validate_endpoint_url` requires `https://`, a host, no user info and no fragment for the
    issuer, redirect URI and every endpoint (manual or discovered), and omits embedded credentials and
    query values from error messages. `allow_insecure_http_for_testing` defaults to `false`.
  - `http.rs::ReqwestTransport` enforces `validate_endpoint_url` on every direct `send()` call and
    disables redirects (`Policy::none()`), so `Authorization` and form credentials never travel over
    plaintext HTTP or follow a 3xx; non-2xx responses are errors.
  - UserInfo uses `Authorization: Bearer` only (RFC 6750 §2.1), never a query parameter.
  - TLS is `rustls` with the `ring` provider and `webpki-roots`.
- **Residual:** endpoint hosts are not restricted to the issuer's origin or to public addresses,
  because real providers (for example Google) serve JWKS from another host. A provider, or whoever
  controls the operator's issuer setting, can make the application request an internal URL. JWKS and
  discovery bodies are never reflected to end users, which limits this to blind SSRF. Applications
  that need egress control should enforce it at the network layer or with a custom `HttpTransport`.

### T10: UserInfo subject substitution

- **Attack:** a UserInfo response for another user merged into this login.
- **Mitigation:** `client.rs::fetch_userinfo_from_url` and `user.rs::OidcUser::merge_userinfo` both
  require `userinfo.sub == id_token.sub` (OIDC Core §5.3.4). `fetch_userinfo_from_url` requires
  `application/json` (or `+json`) or signed `application/jwt` content types. Signed UserInfo JWTs
  are verified with the pinned algorithms through the shared JWKS rotation path and must carry the
  expected `iss` and trusted `aud`. The merge never overwrites `iss`, `sub`, `aud`, `azp`, `exp`,
  `iat`, `nbf`, `nonce` or `at_hash`, and clears `email_verified` (and `phone_number_verified`)
  whenever UserInfo changes the address without supplying a new verification status.
- **Tests:** `tests/security_and_protocol.rs::discovery_issuer_mismatch_and_userinfo_sub_mismatch_and_signed_userinfo`,
  `tests/hardening.rs::userinfo_merge_clears_email_verified_when_email_changes_without_status`,
  `tests/hardening.rs::concurrent_discovery_failures_coalesce_and_jwks_rotation_works_with_unlabelled_keys_and_userinfo`,
  fuzz target `user_claims` (asserts protected claims and `sub` never change).

### T11: JWKS `kid` ambiguity and refresh amplification

- **Attack:** tokens with random `kid` values that force a JWKS fetch each; a cold cache or a
  failing discovery/JWKS endpoint hit by many concurrent callbacks; two keys sharing one `kid`; an
  unlabelled key in a remote JWKS suppressing rotation recovery.
- **Mitigation:**
  - `jwk.rs::JwksCache` caches keys for `jwks_cache_ttl` (1 hour) and `OidcClient::discover` caches
    discovery for `discovery_cache_ttl` (15 minutes). Both go through single-flight refresh locks so
    concurrent callers share one fetch — including sharing a failed fetch so an outage never queues
    sequential timeouts.
  - An unknown `kid` triggers at most one refresh per `jwks_refresh_cooldown` (30 seconds) across
    both ID token verification and signed UserInfo verification, and the cooldown counts failed
    attempts too. Remote unlabelled JWKS keys never act as fallback for a token carrying a `kid`
    (only unlabelled static keys do), so key rotation always triggers `UnknownKeyId` recovery.
  - Every key whose `kid` matches is tried (duplicates are tried in order, each still bound to the
    pinned algorithm); a token without `kid` is tried against the compatible keys only. JWKS
    documents are capped at 64 entries; malformed entries are skipped rather than failing the set.
- **Residual:** a token without `kid` costs up to 64 signature checks against a full JWKS of RSA
  keys. Applications that verify unsolicited tokens on hot paths should rate-limit those requests.
- **Tests:** `tests/hardening.rs::concurrent_cold_cache_verifications_share_one_jwks_fetch`,
  `tests/hardening.rs::concurrent_unknown_kid_refreshes_once`,
  `tests/hardening.rs::concurrent_callers_do_not_stack_fetches_behind_a_failed_one`,
  `tests/hardening.rs::concurrent_discovery_failures_coalesce_and_jwks_rotation_works_with_unlabelled_keys_and_userinfo`,
  `tests/security_and_protocol.rs::jwks_unknown_kid_cooldown_prevents_refresh_amplification`,
  `jwk.rs::tests::failed_fetch_attempts_count_towards_the_refresh_cooldown`.

### T12: Secret leakage through `Debug`, logs and memory

- **Attack:** a log line with `{:?}` of the config, validation options, logout params, redirect
  request, HTTP request/response, session state, or a rejected URL containing credentials.
- **Mitigation:** custom `Debug` implementations redact `client_secret` (`OidcClientConfig`,
  `OidcConfig`), `state`/`nonce`/`code_verifier` (`AuthorizationState`, query of
  `AuthorizationRequest`), `expected_nonce`/`access_token` (`ValidationOptions`),
  `id_token_hint`/`state` (`LogoutParams`), all tokens (`TokenResponse`, `OidcTokens`), and
  credential headers/bodies/queries (`HttpRequest`, `HttpResponse`). `validate_endpoint_url` omits
  embedded credentials and query strings from error messages. Owned secret copies in
  `OidcClientConfig`, `OidcConfig`, `ValidationOptions`, `AuthorizationState`, `TokenResponse`,
  `OidcTokens`, `HttpRequest`, and `HttpResponse` are zeroized on drop (`zeroize`). Provider error
  text copied into `InvalidCode` is limited to 256 characters with control characters removed, so it
  cannot forge log lines.
- **Residual:** zeroizing is best effort: `reqwest`, `serde_json` and `String` reallocation can leave
  copies the package does not own. `OidcUser::raw` holds personal data and is the application's to
  protect.
- **Tests:** `tests/hardening.rs::http_request_and_response_debug_never_show_credentials_or_bodies`,
  `token.rs` unit tests.

### T13: Resource exhaustion and panics on hostile input

- **Attack:** huge responses, huge or deeply nested JWTs, and inputs crafted to hit a panic path.
- **Mitigation:** `ReqwestTransport` rejects a response whose `Content-Length` exceeds 1 MiB and stops
  reading once the streamed body passes the limit, with a 15-second timeout covering the whole
  request. Compact JWTs are capped at 64 KiB before decoding. serde_json's recursion limit (128)
  bounds nesting. The workspace forbids `unsafe` and denies `unwrap`/`expect`; slicing is bounds- or
  boundary-checked.
- **Tests:** fuzz targets `jwt_verify`, `jwks_parse`, `discovery_parse`, `user_claims`;
  `strict_json.rs::tests::deep_nesting_is_rejected_without_overflow`.

### T14: Unsafe redirects after logout

- **Attack:** `post_logout_redirect_uri` set to `javascript:` or an attacker URL, or query corruption
  of the end-session endpoint.
- **Mitigation:** `logout.rs::build_logout_url` validates the end-session endpoint and the
  post-logout URI with `validate_endpoint_url` (HTTPS, no credentials, no fragment) and appends
  parameters with `url`'s form serializer, preserving existing query parameters.
- **Residual:** the package cannot know which hosts are yours. Pass only application-controlled
  post-logout URIs; the provider must also enforce its registered list.
- **Tests:** `tests/hardening.rs::logout_url_preserves_existing_query_and_rejects_unsafe_redirects`.

## Fuzzing

`fuzz/` is a `cargo-fuzz` crate outside the workspace (`exclude = ["fuzz"]`) with seven targets and
seed corpora in `fuzz/corpus/<target>/`:

| Target | Input | Invariants |
| --- | --- | --- |
| `jwt_verify` | Compact JWS bytes and an algorithm selector, against fixed RSA, P-256, P-384 and Ed25519 keys | No panic; an accepted token has three non-empty segments and a pinned `alg`; `none`/`HS256` headers are never accepted |
| `jwks_parse` | JSON, and the same bytes as DER under each PEM label | No panic; at most 64 JWKS entries; no more verification keys than entries |
| `discovery_parse` | Flags, issuer URL and discovery JSON | No panic; accepted issuer equals the expected issuer; accepted endpoints obey the HTTPS policy; logout builder keeps the existing query |
| `user_claims` | Dot path, ID token claims and UserInfo JSON | No panic; `sub` non-empty and unchanged by a merge; protected claims unchanged |
| `apple_client_secret_key` | Arbitrary PEM bytes for Apple P-256 PKCS#8 keys | No panic, 4 KiB input cap, accepted keys can sign a client secret |
| `apple_jwks` | Arbitrary bytes for the strict parser shared by offline snapshots and online Apple key fetches | No panic, 1 MiB input cap |
| `apple_identity_claims` | Arbitrary payload bytes signed with a fixed synthetic RS256 key | No panic, accepted claims bind to Apple's issuer, the trusted audience and the expected nonce |

Run one with `cargo +nightly fuzz run <target> -- -max_total_time=60` from the repository root.

## Residual risks the application owns

- Store `AuthorizationState` server-side or in an encrypted, `HttpOnly`, `SameSite=Lax` cookie, and
  delete it when the callback starts so a callback cannot be replayed.
- Link accounts on `(issuer, sub)`, not on email. Use `email_verified` and your trust in the
  provider before treating an email as proof of ownership.
- Keep `allow_insecure_http_for_testing` off outside tests.
- Treat static PEM certificates as plain key containers: they are not chain-validated.

## Sign in with Apple

The optional Apple APIs introduce two separate trust boundaries. The application supplies the
long-lived Apple `.p8` key from secret storage to mint client credentials. An untrusted client
supplies a native identity token, which must verify against Apple's public signing keys.

| Threat | Control |
| --- | --- |
| Malformed, mismatched, or exposed private key | `apple/client_secret.rs` limits PEM to 4 KiB, decodes into zeroizing storage, validates a single PKCS#8 envelope and lets `p256` check the named P-256 curve and key consistency. The PEM, DER and JWT buffers are zeroizing. The parsed `p256::ecdsa::SigningKey` implements `ZeroizeOnDrop` and wipes its private scalar when dropped. The API redacts both secrets in `Debug` and `Display`. |
| Overlong or incorrectly encoded client credentials | The signer requires the Team ID, key ID and client ID, checks lifetime arithmetic and caps TTL at 15,552,000 seconds (180 days). The crypto routine emits the 64-byte P1363 ES256 signature required by JWS. |
| SSRF, key injection, and signature confusion | The verifier pins the URL to `https://appleid.apple.com/auth/keys`. The default transport authenticates TLS and disables redirects. No token claim or JOSE field supplies a destination. The same strict JWT parser rejects key headers, unsupported critical headers and duplicate JSON names. The verifier accepts only RS256 and requires a matching non-empty `kid` on an eligible RSA signing key. |
| Key rotation and request amplification | The offline and online paths share a JWKS parser that enforces unique JSON members, the JSON recursion limit, a 1 MiB byte cap and a 64-key cap. It skips keys with explicit null signing metadata or noncanonical RSA integers. The single-flight cache expires after one hour. Unknown IDs can trigger one fetch per verification after a 30-second cooldown. Failed and cancelled requests count towards the cooldown. Verification fails closed with expired keys when refresh fails. |
| Cross-client tokens, stale tokens and replay | Signature verification precedes claim interpretation. The verifier checks the exact Apple issuer, that every audience is an allowlisted client ID, and integer `exp` and `iat` with bounded skew. A supplied nonce is required and compared with `subtle`. The hashed policy compares the signed claim with the lowercase SHA-256 hex of the raw nonce. Applications must bind the nonce to a login attempt and consume it once. |
| Claim coercion | Subjects are nonblank strings. Email verification and private-relay flags accept only JSON booleans or lowercase boolean strings. Optional typed claims with incorrect types are rejected. |

The default transport trusts the WebPKI roots and the system's network routing. A custom transport
and an offline JWKS snapshot are trusted inputs. The caller must protect the snapshot and obtain
it from Apple. Callers must also protect any secret copies created outside the package, including
copies made when constructing OAuth requests.

The Apple module tests fixed-width signature output, key and TTL rejection, and single-refresh
rotation. `crates/core/tests/apple.rs` covers RS256 verification, ES256 rejection before any network
request, typed claims and audience arrays, session nonce matching, strict JOSE inputs and the
shared JWKS parser.

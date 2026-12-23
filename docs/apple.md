# Sign in with Apple

Enable the `apple` feature to generate an OAuth client secret and verify native
`identityToken` values from Sign in with Apple.

```toml
[dependencies]
laravel-rust-oidc = { version = "0.5", features = ["apple"] }
```

For a project without Laravel, enable `apple` on `laravel-rust-oidc-core` instead.
The same types and functions are available from either crate's `apple` module.

## Generate a client secret

Load the unencrypted P-256 PKCS#8 `.p8` file from Apple Developer into a zeroizing buffer
on the server. Pass the Team ID, key ID, and the same App ID or Services ID you send as
`client_id`. Choose a lifetime of 1 through 15,552,000 seconds (180 days) and renew the secret before
it expires. [Apple's client-secret documentation](https://developer.apple.com/documentation/accountorganizationaldatasharing/creating-a-client-secret)

```rust
use std::fs::File;
use std::io::Read;
use laravel_rust_oidc::apple::{AppleClientSecret, AppleSigningKey};
use zeroize::Zeroizing; // Add zeroize to your application's dependencies.

fn client_secret(
    key_path: &str,
    team_id: &str,
    key_id: &str,
    client_id: &str,
) -> Result<AppleClientSecret, Box<dyn std::error::Error>> {
    let mut pem = Zeroizing::new(Vec::with_capacity(4097));
    File::open(key_path)?.take(4097).read_to_end(&mut pem)?;
    let key = AppleSigningKey::from_pem(pem)?;
    Ok(key.sign(team_id, key_id, client_id, 3600)?)
}
```

Call `secret.expose_secret()` at the point where your Apple token request sets the
`client_secret` form field. Keep the key and JWT on the server and out of logs. For deterministic
tests use `sign_at` with an explicit Unix timestamp.

## Verify a native identity token

Generate a random nonce on the server for each sign-in attempt and associate the raw nonce
with a short-lived session or challenge record. For a native client that sends the lowercase
hex SHA-256 digest in its Apple authorization request, pass the saved raw value to
`NonceCheck::Sha256Hex`. If the request sends the nonce directly, use `NonceCheck::Exact`.
Consume the saved challenge once. [Apple's authentication guide](https://developer.apple.com/documentation/signinwithapple/authenticating-users-with-sign-in-with-apple)

```rust
use laravel_rust_oidc::Result;
use laravel_rust_oidc::apple::{AppleIdentity, AppleIdentityPolicy, AppleIdentityVerifier, NonceCheck};

fn apple_verifier() -> Result<AppleIdentityVerifier> {
    let policy = AppleIdentityPolicy::new(["com.example.ios", "com.example.web"])?;
    AppleIdentityVerifier::new(policy)
}

async fn verify_login(
    verifier: &AppleIdentityVerifier,
    identity_token: &str,
    saved_raw_nonce: &str,
) -> Result<AppleIdentity> {
    verifier.verify(identity_token, Some(NonceCheck::Sha256Hex(saved_raw_nonce))).await
}
```

Create the verifier once and reuse it across requests. It fetches public keys from
`https://appleid.apple.com/auth/keys`. Use the verified `sub` as the account identifier under
Apple's issuer. The verifier accepts RS256 identity tokens. A signed audience can be a string
or a non-empty array of strings. Every entry must be a configured client ID.
`AppleIdentity::aud` returns the first entry for an array. Email and other optional claims can
be absent. Pass `None` for nonce policy only when your flow has another way to bind the token
to the sign-in attempt.

For offline verification, pass trusted Apple JWKS bytes to `AppleJwks::from_json_bytes` and
call `snapshot.verify_at(token, &policy, nonce, now)` with a Unix timestamp. The snapshot
parser applies the same limits and key filtering as the online verifier. Use
`AppleIdentityVerifier::verify_at` with an injected `HttpTransport` to test the async path
without a live call.

## Register in Laravel for Rust

```dotenv
APPLE_CLIENT_IDS=com.example.ios,com.example.web
APPLE_CLOCK_SKEW_SECONDS=60
```

```rust
use laravel::foundation::Application;
use laravel_rust_oidc::AppleServiceProvider;

let _builder = Application::configure().with_providers(|providers| {
    providers.add(AppleServiceProvider);
});
```

Inject `laravel::container::Inject<AppleIdentityVerifier>` in handlers. The provider validates
its audience allowlist and 0–300 second skew at boot and shares the JWKS cache through the
container. For a single app or tenant, configure only the client IDs it should accept.

See [Security](security.md#sign-in-with-apple) for the claim, key, and cache checks.

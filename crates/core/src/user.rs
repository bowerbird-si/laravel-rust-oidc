//! Authenticated OIDC user model, UserInfo merging, and nested dot-path claim extraction.

use std::fmt;

use serde_json::{Map, Value};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{OidcError, Result};

/// Authenticated OpenID Connect user returned after token verification (and optional UserInfo fetch).
///
/// Maps every field produced by `kovah/laravel-socialite-oidc`'s `Provider::mapUserToObject()`
/// (`sub`/`id`, `email`, `name`, `nickname`, `given_name`, `family_name`, `idp`, `role`, `groups`),
/// standard OIDC claims (`email_verified`, `picture`), raw JSON claims, OAuth tokens (redacted in
/// `Debug` and zeroized on drop), and BookStack-compatible dot-path claim extraction helpers.
#[derive(Clone, PartialEq, Eq)]
pub struct OidcUser {
    /// Subject identifier (`sub`, mapped to Socialite's `$user->id`).
    pub sub: String,
    /// User's email address (`email`), if present.
    pub email: Option<String>,
    /// Whether the provider verified the email address (`email_verified`).
    pub email_verified: Option<bool>,
    /// User's full display name (`name`).
    pub name: Option<String>,
    /// Given / first name (`given_name`).
    pub given_name: Option<String>,
    /// Family / last name (`family_name`).
    pub family_name: Option<String>,
    /// Preferred nickname (`nickname`).
    pub nickname: Option<String>,
    /// Profile picture URL (`picture`).
    pub picture: Option<String>,
    /// Upstream identity provider claim (`idp`), matching `kovah/laravel-socialite-oidc`.
    pub idp: Option<String>,
    /// Single role claim (`role`), matching `kovah/laravel-socialite-oidc`.
    pub role: Option<Value>,
    /// Group membership claim (`groups`), normalized to strings when present as a string array.
    pub groups: Option<Vec<String>>,
    /// Complete raw claims JSON object merged from the verified ID token and UserInfo response.
    pub raw: Map<String, Value>,
    /// OAuth 2.0 tokens associated with this login session (redacted in `Debug`).
    pub tokens: OidcTokens,
}

/// Sensitive OAuth 2.0 / OIDC tokens attached to an [`OidcUser`], redacted in `Debug` and zeroized on drop.
#[derive(Clone, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct OidcTokens {
    /// OAuth 2.0 access token.
    pub access_token: Option<String>,
    /// OAuth 2.0 refresh token.
    pub refresh_token: Option<String>,
    /// Raw verified OIDC ID token (useful for RP-Initiated Logout `id_token_hint`).
    pub id_token: Option<String>,
    /// Access token lifetime in seconds, if advertised by the token endpoint.
    pub expires_in: Option<u64>,
}

impl fmt::Debug for OidcTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcTokens")
            .field("access_token", &self.access_token.as_ref().map(|_| "[REDACTED]"))
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("id_token", &self.id_token.as_ref().map(|_| "[REDACTED]"))
            .field("expires_in", &self.expires_in)
            .finish()
    }
}

impl fmt::Debug for OidcUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcUser")
            .field("sub", &self.sub)
            .field("email", &self.email)
            .field("email_verified", &self.email_verified)
            .field("name", &self.name)
            .field("given_name", &self.given_name)
            .field("family_name", &self.family_name)
            .field("nickname", &self.nickname)
            .field("picture", &self.picture)
            .field("idp", &self.idp)
            .field("role", &self.role)
            .field("groups", &self.groups)
            .field("tokens", &self.tokens)
            .finish()
    }
}

impl OidcUser {
    /// Maps a verified claims map into an [`OidcUser`].
    ///
    /// PHP equivalent: `Provider::mapUserToObject()` in `kovah/laravel-socialite-oidc`.
    pub fn from_claims(raw: Map<String, Value>, tokens: OidcTokens) -> Result<Self> {
        let sub = raw
            .get("sub")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| OidcError::InvalidClaims("claims object missing non-empty `sub`".to_owned()))?
            .to_owned();

        Ok(Self {
            sub,
            email: non_empty_string(&raw, "email"),
            email_verified: raw.get("email_verified").and_then(Value::as_bool),
            name: non_empty_string(&raw, "name"),
            given_name: non_empty_string(&raw, "given_name"),
            family_name: non_empty_string(&raw, "family_name"),
            nickname: non_empty_string(&raw, "nickname"),
            picture: non_empty_string(&raw, "picture"),
            idp: non_empty_string(&raw, "idp"),
            role: raw.get("role").filter(|v| !v.is_null()).cloned(),
            groups: extract_string_array(raw.get("groups")),
            raw,
            tokens,
        })
    }

    /// Returns the user's subject identifier (`sub`), matching Socialite's `$user->getId()`.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.sub
    }

    /// Merges validated UserInfo claims into this user, enforcing `userinfo.sub == self.sub`
    /// per OIDC Core §5.3.4.
    ///
    /// Existing ID token protocol claims (`iss`, `aud`, `azp`, `exp`, `iat`, `nbf`, `nonce`,
    /// `at_hash`) are preserved while profile claims returned by UserInfo populate or override
    /// user attributes.
    pub fn merge_userinfo(&mut self, userinfo: Map<String, Value>) -> Result<()> {
        let ui_sub = userinfo
            .get("sub")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or(OidcError::UserInfoSubjectMismatch)?;

        if ui_sub != self.sub {
            return Err(OidcError::UserInfoSubjectMismatch);
        }

        const PROTECTED_ID_CLAIMS: &[&str] = &[
            "iss", "sub", "aud", "azp", "exp", "iat", "nbf", "nonce", "at_hash",
        ];

        // Track paired verification flags so changing `email` (or `phone_number`) via UserInfo
        // without supplying a valid boolean verification status never carries over the old flag
        // or leaves a non-boolean value in `raw` that disagrees with the typed field.
        let previous_email = self.email.clone();
        let userinfo_has_email = userinfo.contains_key("email");
        let userinfo_has_valid_email_verified = userinfo.get("email_verified").is_some_and(Value::is_boolean);

        let previous_phone = non_empty_string(&self.raw, "phone_number");
        let userinfo_has_phone = userinfo.contains_key("phone_number");
        let userinfo_has_valid_phone_verified = userinfo
            .get("phone_number_verified")
            .is_some_and(Value::is_boolean);

        for (key, value) in userinfo {
            if !PROTECTED_ID_CLAIMS.contains(&key.as_str()) {
                self.raw.insert(key, value);
            }
        }

        let new_email = non_empty_string(&self.raw, "email");
        if (userinfo_has_email && new_email != previous_email && !userinfo_has_valid_email_verified)
            || self.raw.get("email_verified").is_some_and(|v| !v.is_boolean())
        {
            self.raw.remove("email_verified");
        }
        let new_phone = non_empty_string(&self.raw, "phone_number");
        if (userinfo_has_phone && new_phone != previous_phone && !userinfo_has_valid_phone_verified)
            || self
                .raw
                .get("phone_number_verified")
                .is_some_and(|v| !v.is_boolean())
        {
            self.raw.remove("phone_number_verified");
        }

        // Refresh typed fields from the merged claims map.
        self.email = new_email;
        self.email_verified = self.raw.get("email_verified").and_then(Value::as_bool);
        self.name = non_empty_string(&self.raw, "name");
        self.given_name = non_empty_string(&self.raw, "given_name");
        self.family_name = non_empty_string(&self.raw, "family_name");
        self.nickname = non_empty_string(&self.raw, "nickname");
        self.picture = non_empty_string(&self.raw, "picture");
        self.idp = non_empty_string(&self.raw, "idp");
        self.role = self.raw.get("role").filter(|v| !v.is_null()).cloned();
        self.groups = extract_string_array(self.raw.get("groups"));

        Ok(())
    }

    /// Extracts an arbitrary claim using dot-path traversal (for example `"realm_access.roles"` or
    /// `"groups"`), matching BookStack's `Arr::get($claims, $path)` behavior.
    ///
    /// Checks for a literal top-level key matching `path` first (for namespaced claims containing
    /// dots such as `"https://example.com/roles"`), then falls back to splitting on `.`.
    ///
    /// ```
    /// use serde_json::json;
    /// use laravel_rust_oidc_core::{OidcTokens, OidcUser};
    ///
    /// let raw = json!({
    ///     "sub": "u-1",
    ///     "realm_access": { "roles": ["admin", "editor"] }
    /// }).as_object().cloned().unwrap();
    /// let user = OidcUser::from_claims(raw, OidcTokens::default()).unwrap();
    /// assert_eq!(
    ///     user.claim_string_list("realm_access.roles"),
    ///     Some(vec!["admin".to_owned(), "editor".to_owned()])
    /// );
    /// ```
    #[must_use]
    pub fn claim(&self, path: &str) -> Option<&Value> {
        extract_claim(&self.raw, path)
    }

    /// Extracts a string claim using dot-path traversal.
    #[must_use]
    pub fn claim_str(&self, path: &str) -> Option<&str> {
        self.claim(path).and_then(Value::as_str)
    }

    /// Extracts a list of string values from a claim using dot-path traversal, filtering non-string
    /// array entries (matching BookStack's `OidcUserDetails::getUserGroups()`).
    #[must_use]
    pub fn claim_string_list(&self, path: &str) -> Option<Vec<String>> {
        extract_string_array(self.claim(path))
    }

    /// Composes a display name from a pipe-separated claim specification such as `"name"` or
    /// `"given_name|family_name"`, matching BookStack's `OIDC_DISPLAY_NAME_CLAIMS`.
    ///
    /// ```
    /// use serde_json::json;
    /// use laravel_rust_oidc_core::{OidcTokens, OidcUser};
    ///
    /// let raw = json!({
    ///     "sub": "u-1",
    ///     "given_name": "Ada",
    ///     "family_name": "Lovelace"
    /// }).as_object().cloned().unwrap();
    /// let user = OidcUser::from_claims(raw, OidcTokens::default()).unwrap();
    /// assert_eq!(user.display_name("given_name|family_name").as_deref(), Some("Ada Lovelace"));
    /// ```
    #[must_use]
    pub fn display_name(&self, claim_spec: &str) -> Option<String> {
        let mut parts = Vec::new();
        for segment in claim_spec.split('|') {
            let trimmed = segment.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(val) = self.claim_str(trimmed)
                && !val.is_empty()
            {
                parts.push(val);
            }
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(" "))
        }
    }
}

/// Looks up a claim in `claims` by literal key first, then by `.`-delimited path segments.
#[must_use]
pub fn extract_claim<'a>(claims: &'a Map<String, Value>, path: &str) -> Option<&'a Value> {
    if path.is_empty() {
        return None;
    }
    if let Some(exact) = claims.get(path) {
        return Some(exact);
    }

    let mut segments = path.split('.');
    let first = segments.next()?;
    let mut current = claims.get(first)?;

    for segment in segments {
        match current {
            Value::Object(map) => {
                current = map.get(segment)?;
            }
            Value::Array(arr) => {
                let idx = segment.parse::<usize>().ok()?;
                current = arr.get(idx)?;
            }
            _ => return None,
        }
    }

    Some(current)
}

fn non_empty_string(map: &Map<String, Value>, key: &str) -> Option<String> {
    map.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn extract_string_array(value: Option<&Value>) -> Option<Vec<String>> {
    let arr = value?.as_array()?;
    Some(
        arr.iter()
            .filter_map(Value::as_str)
            .map(ToOwned::to_owned)
            .collect(),
    )
}

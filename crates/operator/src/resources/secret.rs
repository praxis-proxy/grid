//! Kubernetes Secret builders for grid TLS certificates and SWIM encryption keys.

use std::collections::BTreeMap;

use k8s_openapi::{ByteString, api::core::v1::Secret};

use super::trust_bundle::MAX_PUBLIC_CERT_PEM_BYTES;

// ---------------------------------------------------------------------------
// Builders
// ---------------------------------------------------------------------------

/// Build a Kubernetes Secret with the given data.
pub fn build(name: &str, namespace: &str, data: BTreeMap<String, ByteString>) -> Secret {
    Secret {
        metadata: kube::api::ObjectMeta {
            name: Some(name.to_owned()),
            namespace: Some(namespace.to_owned()),
            ..Default::default()
        },
        data: Some(data),
        type_: Some("Opaque".to_owned()),
        ..Default::default()
    }
}

/// Build Secret data for a grid CA certificate.
pub fn ca_secret_data(ca: &certs::CaCert) -> BTreeMap<String, ByteString> {
    let mut data = BTreeMap::new();
    data.insert("ca.crt".to_owned(), ByteString(ca.cert_pem.as_bytes().to_vec()));
    data.insert("ca.key".to_owned(), ByteString(ca.key_pem.as_bytes().to_vec()));
    data
}

/// Read only the public certificate PEM from a site certificate Secret.
///
/// Reads the `tls.crt` key from the named Secret.  The private key (`tls.key`)
/// is deliberately not read; this function must never return private key material.
///
/// Returns `None` when the Secret does not exist or does not contain the
/// `tls.crt` key.
///
/// # Errors
///
/// Returns [`kube::Error`] on Kubernetes API failures.
pub async fn read_site_cert_pem(
    client: &kube::Client,
    secret_ref: Option<&crate::crd::grid_network::SecretRef>,
) -> Result<Option<String>, kube::Error> {
    let Some(r) = secret_ref else {
        return Ok(None);
    };
    let api: kube::Api<Secret> = kube::Api::namespaced(client.clone(), &r.namespace);
    let Some(secret) = api.get_opt(&r.name).await? else {
        return Ok(None);
    };
    Ok(public_cert_pem_from_secret(&secret))
}

/// Result of looking up a named key within a Kubernetes Secret's `data` map.
///
/// Distinguishes "the Secret itself is absent" from "the Secret exists but
/// the key is absent (or empty)" so callers can surface an accurate
/// diagnostic instead of collapsing both into a single `None`. See
/// [grid#58](https://github.com/praxis-proxy/grid/issues/58).
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum SecretKeyLookup {
    /// The key was found and contains non-empty bytes.
    Found(Vec<u8>),
    /// The Secret does not exist, or exists but has no `data` section.
    SecretMissing,
    /// The Secret exists but the key is absent from `data`, or its value is
    /// empty.
    KeyMissing,
}

impl SecretKeyLookup {
    /// Collapse into the historical `Option<Vec<u8>>` shape for callers that
    /// don't need to distinguish "Secret missing" from "key missing".
    pub(crate) fn into_bytes(self) -> Option<Vec<u8>> {
        match self {
            Self::Found(bytes) => Some(bytes),
            Self::SecretMissing | Self::KeyMissing => None,
        }
    }
}

/// Read raw bytes from a named key within a Kubernetes Secret.
///
/// Returns [`SecretKeyLookup`] so callers can distinguish a missing Secret
/// from a Secret that exists but lacks (or has an empty) requested key.
/// Never logs the byte content; callers handle private material.
///
/// # Errors
///
/// Returns [`kube::Error`] on Kubernetes API failures.
pub(crate) async fn read_secret_bytes(
    client: &kube::Client,
    secret_ref: &crate::crd::grid_network::SecretRef,
    key_name: &str,
) -> Result<SecretKeyLookup, kube::Error> {
    let api: kube::Api<Secret> = kube::Api::namespaced(client.clone(), &secret_ref.namespace);
    let Some(secret) = api.get_opt(&secret_ref.name).await? else {
        return Ok(SecretKeyLookup::SecretMissing);
    };
    let Some(data) = &secret.data else {
        return Ok(SecretKeyLookup::SecretMissing);
    };
    Ok(match data.get(key_name) {
        Some(bytes) if !bytes.0.is_empty() => SecretKeyLookup::Found(bytes.0.clone()),
        Some(_) | None => SecretKeyLookup::KeyMissing,
    })
}

/// Read the non-empty value of `key_name` from a `ConfigMap`, as for a Secret.
///
/// Reads `data` then `binaryData`. A missing `ConfigMap` maps to `SecretMissing`
/// so callers share one failure vocabulary.
///
/// # Errors
///
/// Returns [`kube::Error`] on Kubernetes API failures.
pub(crate) async fn read_config_map_bytes(
    client: &kube::Client,
    config_map_ref: &crate::crd::inference_provider::ConfigMapKeyRef,
    key_name: &str,
) -> Result<SecretKeyLookup, kube::Error> {
    let api: kube::Api<k8s_openapi::api::core::v1::ConfigMap> =
        kube::Api::namespaced(client.clone(), &config_map_ref.namespace);
    let Some(config_map) = api.get_opt(&config_map_ref.name).await? else {
        return Ok(SecretKeyLookup::SecretMissing);
    };
    let text = config_map
        .data
        .as_ref()
        .and_then(|data| data.get(key_name))
        .map(|v| v.as_bytes().to_vec());
    let binary = || {
        config_map
            .binary_data
            .as_ref()
            .and_then(|data| data.get(key_name))
            .map(|v| v.0.clone())
    };
    Ok(match text.or_else(binary) {
        Some(bytes) if !bytes.is_empty() => SecretKeyLookup::Found(bytes),
        Some(_) | None => SecretKeyLookup::KeyMissing,
    })
}

/// Extract public certificate PEM from `secret.data["tls.crt"]`.
///
/// Returns `None` for missing, empty, invalid UTF-8, or private-key-looking
/// content.  This is deliberately conservative because the returned value may
/// be broadcast to peers and written to `GridSite.status.publicCertPem`.
pub(crate) fn public_cert_pem_from_secret(secret: &Secret) -> Option<String> {
    secret
        .data
        .as_ref()
        .and_then(|d| d.get("tls.crt"))
        .and_then(|b| String::from_utf8(b.0.clone()).ok())
        .filter(|s| !s.trim().is_empty())
        .filter(|s| s.len() <= MAX_PUBLIC_CERT_PEM_BYTES)
        .filter(|s| !contains_private_key_marker(s))
}

/// Return true if PEM text appears to contain private key material.
fn contains_private_key_marker(pem: &str) -> bool {
    pem.contains("PRIVATE KEY")
}

/// Read a 32-byte AES-256-GCM encryption key from a Kubernetes Secret.
///
/// The Secret is identified by the provided `SecretRef`.  The key name within
/// the Secret's `data` map defaults to `"key"` when `SecretRef::key` is
/// `None`.
///
/// Returns `Ok(Some(key))` when the Secret exists and contains a SWIM key as
/// 32 raw bytes or 64 hex characters, `Ok(None)` when the Secret does not
/// exist or the key field is absent or holds neither form, and `Err` on
/// Kubernetes API failures.
///
/// # Errors
///
/// Returns [`kube::Error`] on Kubernetes API failures (e.g. network errors,
/// RBAC denial).  Key-format and missing-field issues return `Ok(None)`, not
/// `Err`.
///
/// # Security invariant
///
/// The decoded key bytes are **never** written to logs, tracing spans, error
/// messages, or Kubernetes resources.  This function does not expose key
/// contents in any return path; callers receive either the raw bytes or
/// `None`/`Err`.
pub async fn read_swim_key(
    client: &kube::Client,
    secret_ref: &crate::crd::grid_network::SecretRef,
) -> Result<Option<swim::crypto::SwimKey>, kube::Error> {
    let api: kube::Api<Secret> = kube::Api::namespaced(client.clone(), &secret_ref.namespace);
    let Some(secret) = api.get_opt(&secret_ref.name).await? else {
        return Ok(None);
    };
    let key_field = secret_ref.key.as_deref().unwrap_or("key");
    let Some(bytes) = secret.data.as_ref().and_then(|d| d.get(key_field)) else {
        tracing::warn!(
            secret = %secret_ref.name,
            namespace = %secret_ref.namespace,
            key_field = %key_field,
            "swimKeySecretRef Secret missing key field; SWIM key not applied"
        );
        return Ok(None);
    };
    match swim_key_from_secret_bytes(&bytes.0) {
        Ok(key) => Ok(Some(key)),
        Err(reason) => {
            tracing::warn!(
                secret = %secret_ref.name,
                namespace = %secret_ref.namespace,
                key_field = %key_field,
                len = bytes.0.len(),
                reason,
                "swimKeySecretRef key is not 32 raw bytes or 64 hex characters; SWIM key not applied"
            );
            Ok(None)
        },
    }
}

/// Decode a SWIM key from Secret bytes.
///
/// Accepts the same 32 raw bytes the field has always required, or the
/// 64-character hex string `GRID_SWIM_ENCRYPT_KEY` already takes, so a Secret
/// can store either form.  A value of exactly 32 bytes is always raw key
/// material, even when those bytes are ASCII hex, so existing Secrets keep
/// their meaning.  Surrounding whitespace is trimmed only when decoding hex.
pub(crate) fn swim_key_from_secret_bytes(bytes: &[u8]) -> Result<swim::crypto::SwimKey, &'static str> {
    if bytes.len() == 32 {
        let mut key = [0_u8; 32];
        key.copy_from_slice(bytes);
        return Ok(key);
    }
    let text = std::str::from_utf8(bytes).map_err(|_utf8| "must be 32 raw bytes or 64 hex characters")?;
    parse_swim_key_hex(text)
}

/// Decode 64 hex characters into a 32-byte SWIM key, trimming surrounding whitespace.
///
/// # Errors
///
/// Returns a `&'static str` describing the problem if `hex` is not exactly 64 hex characters
/// after trimming, or contains a non-hex character.
pub fn parse_swim_key_hex(hex: &str) -> Result<swim::crypto::SwimKey, &'static str> {
    let hex = hex.trim();
    if hex.len() != 64 {
        return Err("must be 32 raw bytes or 64 hex characters");
    }
    // to_digit(16) yields 0..=15, so the cast to u8 cannot truncate.
    let nibbles: Vec<u8> = hex
        .chars()
        .filter_map(|c| c.to_digit(16).and_then(|n| u8::try_from(n).ok()))
        .collect();
    if nibbles.len() != 64 {
        return Err("contains a character that is not hex");
    }
    let mut key = [0_u8; 32];
    for (byte, pair) in key.iter_mut().zip(nibbles.chunks_exact(2)) {
        if let [hi, lo] = pair {
            *byte = (hi << 4) | lo;
        }
    }
    Ok(key)
}

/// Build Secret data for a site certificate.
pub fn site_cert_secret_data(site: &certs::SiteCertOutput) -> BTreeMap<String, ByteString> {
    let mut data = BTreeMap::new();
    data.insert("tls.crt".to_owned(), ByteString(site.cert_pem.as_bytes().to_vec()));
    data.insert("tls.key".to_owned(), ByteString(site.key_pem.as_bytes().to_vec()));
    data
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, clippy::expect_used, reason = "tests")]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::resources::test_doubles::mock_kube_client_with_secrets;

    fn secret_ref(name: &str) -> crate::crd::grid_network::SecretRef {
        crate::crd::grid_network::SecretRef {
            name: name.to_owned(),
            namespace: "default".to_owned(),
            key: None,
        }
    }

    // -----------------------------------------------------------------------
    // read_secret_bytes: SecretMissing vs KeyMissing (grid#58)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn read_secret_bytes_found_returns_bytes() {
        let mut data = BTreeMap::new();
        data.insert("ca.crt".to_owned(), ByteString(b"ca-bytes".to_vec()));
        let client = mock_kube_client_with_secrets(HashMap::from([(
            "ca-secret",
            Secret {
                data: Some(data),
                ..Default::default()
            },
        )]));
        let result = read_secret_bytes(&client, &secret_ref("ca-secret"), "ca.crt")
            .await
            .expect("mock API call must not fail");
        assert_eq!(result, SecretKeyLookup::Found(b"ca-bytes".to_vec()));
    }

    #[tokio::test]
    async fn read_secret_bytes_secret_absent_returns_secret_missing() {
        let client = mock_kube_client_with_secrets(HashMap::new());
        let result = read_secret_bytes(&client, &secret_ref("absent"), "ca.crt")
            .await
            .expect("mock API call must not fail");
        assert_eq!(result, SecretKeyLookup::SecretMissing);
    }

    #[tokio::test]
    async fn read_secret_bytes_secret_with_no_data_section_returns_secret_missing() {
        let client = mock_kube_client_with_secrets(HashMap::from([(
            "empty-secret",
            Secret {
                data: None,
                ..Default::default()
            },
        )]));
        let result = read_secret_bytes(&client, &secret_ref("empty-secret"), "ca.crt")
            .await
            .expect("mock API call must not fail");
        assert_eq!(
            result,
            SecretKeyLookup::SecretMissing,
            "a Secret with no data section at all has nothing to read; treated as missing"
        );
    }

    #[tokio::test]
    async fn read_secret_bytes_key_absent_from_existing_secret_returns_key_missing() {
        let mut data = BTreeMap::new();
        data.insert("wrong-key".to_owned(), ByteString(b"ca-bytes".to_vec()));
        let client = mock_kube_client_with_secrets(HashMap::from([(
            "ca-secret",
            Secret {
                data: Some(data),
                ..Default::default()
            },
        )]));
        let result = read_secret_bytes(&client, &secret_ref("ca-secret"), "ca.crt")
            .await
            .expect("mock API call must not fail");
        assert_eq!(
            result,
            SecretKeyLookup::KeyMissing,
            "grid#58: a key absent from an existing Secret's data must be KeyMissing, not SecretMissing"
        );
    }

    #[tokio::test]
    async fn read_secret_bytes_key_present_but_empty_returns_key_missing() {
        let mut data = BTreeMap::new();
        data.insert("ca.crt".to_owned(), ByteString(Vec::new()));
        let client = mock_kube_client_with_secrets(HashMap::from([(
            "ca-secret",
            Secret {
                data: Some(data),
                ..Default::default()
            },
        )]));
        let result = read_secret_bytes(&client, &secret_ref("ca-secret"), "ca.crt")
            .await
            .expect("mock API call must not fail");
        assert_eq!(result, SecretKeyLookup::KeyMissing);
    }

    // -----------------------------------------------------------------------
    // SecretKeyLookup::into_bytes: pure collapse to Option<Vec<u8>>
    // -----------------------------------------------------------------------

    #[test]
    fn into_bytes_found_yields_some() {
        assert_eq!(SecretKeyLookup::Found(b"x".to_vec()).into_bytes(), Some(b"x".to_vec()));
    }

    #[test]
    fn into_bytes_secret_missing_yields_none() {
        assert_eq!(SecretKeyLookup::SecretMissing.into_bytes(), None);
    }

    #[test]
    fn into_bytes_key_missing_yields_none() {
        assert_eq!(SecretKeyLookup::KeyMissing.into_bytes(), None);
    }

    #[test]
    fn build_creates_secret_with_metadata() {
        let mut data = BTreeMap::new();
        data.insert("key".to_owned(), ByteString(b"value".to_vec()));
        let secret = build("test-secret", "test-ns", data);

        assert_eq!(secret.metadata.name.as_deref(), Some("test-secret"), "name mismatch");
        assert_eq!(
            secret.metadata.namespace.as_deref(),
            Some("test-ns"),
            "namespace mismatch"
        );
        assert_eq!(secret.type_.as_deref(), Some("Opaque"), "type mismatch");
    }

    #[test]
    fn ca_secret_data_has_expected_keys() {
        let ca = certs::generate_ca("test-ca").unwrap_or_else(|_| std::process::abort());
        let data = ca_secret_data(&ca);
        assert!(data.contains_key("ca.crt"), "should have ca.crt");
        assert!(data.contains_key("ca.key"), "should have ca.key");
    }

    #[test]
    fn site_cert_data_has_expected_keys() {
        let ca = certs::generate_ca("test-ca").unwrap_or_else(|_| std::process::abort());
        let site = certs::generate_site_cert(&ca, "test-site").unwrap_or_else(|_| std::process::abort());
        let data = site_cert_secret_data(&site);
        assert!(data.contains_key("tls.crt"), "should have tls.crt");
        assert!(data.contains_key("tls.key"), "should have tls.key");
    }

    #[test]
    fn public_cert_pem_from_secret_reads_only_tls_crt() {
        let secret = build(
            "site-cert",
            "default",
            BTreeMap::from([
                (
                    "tls.crt".to_owned(),
                    ByteString(b"-----BEGIN CERTIFICATE-----\npublic\n-----END CERTIFICATE-----\n".to_vec()),
                ),
                (
                    "tls.key".to_owned(),
                    ByteString(b"-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----\n".to_vec()),
                ),
            ]),
        );

        let pem = public_cert_pem_from_secret(&secret).unwrap_or_else(|| std::process::abort());
        assert!(pem.contains("BEGIN CERTIFICATE"));
        assert!(!pem.contains("PRIVATE KEY"));
    }

    #[test]
    fn public_cert_pem_from_secret_rejects_private_key_marker_in_tls_crt() {
        let secret = build(
            "site-cert",
            "default",
            BTreeMap::from([(
                "tls.crt".to_owned(),
                ByteString(b"-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----\n".to_vec()),
            )]),
        );

        assert!(
            public_cert_pem_from_secret(&secret).is_none(),
            "tls.crt content with private-key marker must not be propagated"
        );
    }

    #[test]
    fn public_cert_pem_from_secret_rejects_oversized_certificate() {
        let oversized = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----",
            "A".repeat(MAX_PUBLIC_CERT_PEM_BYTES)
        );
        let secret = build(
            "site-cert",
            "default",
            BTreeMap::from([("tls.crt".to_owned(), ByteString(oversized.into_bytes()))]),
        );
        assert!(
            public_cert_pem_from_secret(&secret).is_none(),
            "oversized public certificate must not enter SWIM state"
        );
    }

    // ---------------------------------------------------------------------------
    // swim_key_from_secret_bytes: 32 raw bytes or 64 hex characters
    // ---------------------------------------------------------------------------

    const RAW: [u8; 32] = [0xAB; 32];
    const HEX: &str = "abababababababababababababababababababababababababababababababab";

    #[test]
    fn a_32_byte_secret_is_raw_key_material() {
        assert_eq!(swim_key_from_secret_bytes(&RAW), Ok(RAW));
    }

    #[test]
    fn a_64_character_hex_secret_matches_the_env_var_form() {
        assert_eq!(swim_key_from_secret_bytes(HEX.as_bytes()), Ok(RAW));
        assert_eq!(
            swim_key_from_secret_bytes(format!(" {HEX}\n").as_bytes()),
            Ok(RAW),
            "surrounding whitespace is trimmed for the hex form"
        );
        assert_eq!(
            swim_key_from_secret_bytes(HEX.to_ascii_uppercase().as_bytes()),
            Ok(RAW),
            "hex is case-insensitive, as in GRID_SWIM_ENCRYPT_KEY"
        );
    }

    #[test]
    fn thirty_two_ascii_hex_digits_stay_raw_bytes() {
        let raw = *b"0123456789abcdef0123456789abcdef";
        assert_eq!(
            swim_key_from_secret_bytes(&raw),
            Ok(raw),
            "a 32-byte value is never decoded as 16 bytes of hex"
        );
    }

    #[test]
    fn a_secret_that_is_neither_raw_nor_hex_is_refused() {
        let cases: &[(&[u8], &str)] = &[
            (b"", "must be 32 raw bytes or 64 hex characters"),
            (b"short", "must be 32 raw bytes or 64 hex characters"),
            (
                b"not-hex-not-hex-not-hex-not-hex-not-hex-not-hex-not-hex-not-hex-",
                "contains a character that is not hex",
            ),
            (&[0_u8; 64], "contains a character that is not hex"),
            (&[0xFF_u8; 64], "must be 32 raw bytes or 64 hex characters"),
            (&[0xAB_u8; 31], "must be 32 raw bytes or 64 hex characters"),
            (&[0xAB_u8; 33], "must be 32 raw bytes or 64 hex characters"),
        ];
        for (bad, expected_reason) in cases {
            assert_eq!(
                swim_key_from_secret_bytes(bad),
                Err(*expected_reason),
                "len {} input must be refused with the expected reason",
                bad.len()
            );
        }
    }

    #[tokio::test]
    async fn read_swim_key_accepts_hex_secret() {
        let mut data = BTreeMap::new();
        data.insert("key".to_owned(), ByteString(HEX.as_bytes().to_vec()));
        let client = mock_kube_client_with_secrets(HashMap::from([(
            "swim-key",
            Secret {
                data: Some(data),
                ..Default::default()
            },
        )]));
        let result = read_swim_key(&client, &secret_ref("swim-key"))
            .await
            .expect("mock API call must not fail");
        assert_eq!(result, Some(RAW), "64-char hex Secret must decode to raw key bytes");
    }

    #[tokio::test]
    async fn read_swim_key_accepts_raw_secret() {
        let mut data = BTreeMap::new();
        data.insert("key".to_owned(), ByteString(RAW.to_vec()));
        let client = mock_kube_client_with_secrets(HashMap::from([(
            "swim-key",
            Secret {
                data: Some(data),
                ..Default::default()
            },
        )]));
        let result = read_swim_key(&client, &secret_ref("swim-key"))
            .await
            .expect("mock API call must not fail");
        assert_eq!(result, Some(RAW), "32-byte raw Secret must pass through unchanged");
    }

    #[tokio::test]
    async fn read_swim_key_refuses_invalid_value() {
        let mut data = BTreeMap::new();
        data.insert("key".to_owned(), ByteString(b"bad".to_vec()));
        let client = mock_kube_client_with_secrets(HashMap::from([(
            "swim-key",
            Secret {
                data: Some(data),
                ..Default::default()
            },
        )]));
        let result = read_swim_key(&client, &secret_ref("swim-key"))
            .await
            .expect("mock API call must not fail");
        assert_eq!(result, None, "a malformed Secret value must return None, not an error");
    }
}

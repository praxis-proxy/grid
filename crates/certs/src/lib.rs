//! Certificate management for AI Grid site-to-site mTLS.
//!
//! Provides a [`CertificateProvider`] trait that abstracts
//! certificate sourcing. The POC uses [`StaticFileProvider`]
//! (certs from disk); production will use a `SpiffeProvider`
//! (SPIRE workload API) without changing the mTLS plumbing.

#[cfg(all(feature = "rcgen", feature = "fips"))]
compile_error!("features `rcgen` and `fips` are mutually exclusive");
#[cfg(not(any(feature = "rcgen", feature = "fips")))]
compile_error!("one of `rcgen` or `fips` must be enabled");

mod backend;
mod enroll;
mod generate;
#[cfg(feature = "verifier")]
mod grid_verifier;
mod provider;
mod verify;

pub use enroll::{
    CLOCK_SKEW_ALLOWANCE, DEFAULT_SITE_CERT_LIFETIME, EnrollError, EnrolledCert, MAX_CSR_PEM_BYTES, Validity,
    key_matches_cert, key_matches_csr, sign_csr, validate_site_name, verify_csr,
};
pub use generate::{
    CaCert, GenerateError, GeneratedCsr, MAX_SITE_NAME_LEN, SPIFFE_TRUST_DOMAIN, SiteCertOutput, generate_ca,
    generate_cert_with_org, generate_csr, generate_dns_cert, generate_dns_only_cert, generate_expired_dns_cert,
    generate_not_yet_valid_dns_cert, generate_site_cert, generate_site_cert_with_names, is_grid_name, is_stable_id,
    is_valid_site_name, load_ca, sign_with_ca, site_dns_name, spiffe_id,
};
#[cfg(feature = "verifier")]
pub use grid_verifier::{DEFAULT_TRUST_DOMAIN, GridSpiffeClientVerifier, GridSpiffeServerVerifier};
pub use provider::{CertificateProvider, ProviderError, SiteCertificate, StaticFileProvider, TrustBundle};
pub use verify::{
    MAX_CERT_PEM_BYTES, VerifyError, anchored_ca, bundle_fingerprints, bundle_within, canonical_fingerprint,
    cert_dns_sans, cert_expires_within, cert_issuer_and_expiry, cert_organizations, cert_pem_from_der, cert_public_key,
    cert_public_key_sha256, cert_validity, csr_public_key, has_svid_profile, leaf_names_site, leaf_only,
    leaf_spiffe_id, site_of_spiffe_id, verify_ca_signature, verify_issued_by, verify_site_cert,
};

/// SHA-256 through the active backend: the sha2 crate by default, system openssl
/// under `fips`. A caller hashing an identity value (a token, a public key) reuses
/// this so the digest follows the crate's FIPS backend instead of picking its own.
///
/// # Panics
///
/// Under `fips`, panics if the OpenSSL EVP SHA-256 digest fails, since a
/// FIPS-approved digest failing means the crypto module is unusable.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    backend::sha256(data)
}

/// HMAC-SHA256 through the active backend, as [`sha256`] is.
///
/// # Panics
///
/// Under `fips`, panics if the OpenSSL EVP HMAC fails, since a FIPS-approved MAC
/// failing means the crypto module is unusable.
#[must_use]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    backend::hmac_sha256(key, data)
}

/// Rustls provider used by the standard Grid TLS build.
#[cfg(any(feature = "ring-provider", all(test, feature = "verifier")))]
#[must_use]
#[expect(deprecated, reason = "the standard Grid TLS build explicitly selects ring")]
pub fn ring_tls_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// Use the process TLS provider when one is installed, otherwise use Grid's standard provider.
#[cfg(feature = "ring-provider")]
#[must_use]
pub fn configured_tls_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| std::sync::Arc::new(ring_tls_provider()))
}

//! The egress fetcher's settings, which a token-issuing replica reads:
//! [`CA_FILE_VAR`] and [`PRIVATE_NETWORKS_VAR`]. An unset or empty one is
//! none; a malformed one refuses the start.

use std::{ffi::OsString, fmt, path::Path};

use tokio_rustls::rustls::RootCertStore;

use super::{Egress, InvalidNetwork, PrivateNetworks};
use crate::{audit_sink::pem_certificates, config_file::read_regular_file};

/// A PEM file of the CA certificates that sign the issuers' certificates,
/// the only trust anchors: with none, no issuer is trusted.
pub const CA_FILE_VAR: &str = "SKYOAUTH_EGRESS_CA_FILE";

/// The networks, not public, whose addresses issuers may have
/// ([`PrivateNetworks::parse`]).
pub const PRIVATE_NETWORKS_VAR: &str = "SKYOAUTH_EGRESS_PRIVATE_NETWORKS";

/// Why the settings were refused. It holds no value of a setting.
#[derive(Debug, PartialEq, Eq)]
pub enum EgressConfigError {
    /// The CA file cannot be read, or is not a regular file.
    CaFile,
    /// It is not a PEM file of CA certificates, at least one.
    CaCertificates,
    /// The network list is not text.
    NetworksText,
    /// One of its entries is not a network.
    Network(InvalidNetwork),
}

impl fmt::Display for EgressConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CaFile => write!(f, "{CA_FILE_VAR} names no file that can be read"),
            Self::CaCertificates => write!(f, "{CA_FILE_VAR} names no PEM file of certificates"),
            Self::NetworksText => write!(f, "{PRIVATE_NETWORKS_VAR} is not text"),
            Self::Network(err) => write!(f, "{PRIVATE_NETWORKS_VAR}: {err}"),
        }
    }
}

impl std::error::Error for EgressConfigError {}

impl Egress {
    /// The fetcher of the settings `lookup` gives.
    ///
    /// # Errors
    ///
    /// [`EgressConfigError`].
    pub fn from_lookup(
        lookup: impl Fn(&str) -> Option<OsString>,
    ) -> Result<Self, EgressConfigError> {
        let set = |var| lookup(var).filter(|value| !value.is_empty());
        let mut roots = RootCertStore::empty();
        match set(CA_FILE_VAR) {
            None => tracing::warn!(
                "{CA_FILE_VAR} is not set: no issuer's certificate is trusted, and no \
                 oidc_discovery keys are fetched"
            ),
            Some(path) => {
                let pem = read_regular_file(Path::new(&path)).ok_or(EgressConfigError::CaFile)?;
                let certificates =
                    pem_certificates(&pem).map_err(|_| EgressConfigError::CaCertificates)?;
                for certificate in certificates {
                    roots
                        .add(certificate)
                        .map_err(|_| EgressConfigError::CaCertificates)?;
                }
            }
        }
        let private = match set(PRIVATE_NETWORKS_VAR) {
            None => PrivateNetworks::default(),
            Some(list) => {
                let list = list.to_str().ok_or(EgressConfigError::NetworksText)?;
                PrivateNetworks::parse(list).map_err(EgressConfigError::Network)?
            }
        };
        Ok(Self::new(roots, private))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(var: &'static str, value: &str) -> Result<(), EgressConfigError> {
        let value = OsString::from(value);
        Egress::from_lookup(|asked| (asked == var).then(|| value.clone())).map(|_| ())
    }

    #[test]
    fn unset_and_empty_settings_are_none() {
        assert!(Egress::from_lookup(|_| None).is_ok());
        assert_eq!(with(CA_FILE_VAR, ""), Ok(()));
        assert_eq!(with(PRIVATE_NETWORKS_VAR, ""), Ok(()));
        assert_eq!(with(PRIVATE_NETWORKS_VAR, "10.0.0.0/8, ::1/128"), Ok(()));
    }

    #[test]
    fn a_malformed_setting_is_refused() {
        assert_eq!(
            with(CA_FILE_VAR, "/nonexistent/ca.pem"),
            Err(EgressConfigError::CaFile)
        );
        // A regular file that holds no certificate.
        let manifest = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
        assert_eq!(
            with(CA_FILE_VAR, manifest),
            Err(EgressConfigError::CaCertificates)
        );
        assert_eq!(
            with(PRIVATE_NETWORKS_VAR, "10.0.0.0/8, ten"),
            Err(EgressConfigError::Network(InvalidNetwork(2)))
        );
    }
}

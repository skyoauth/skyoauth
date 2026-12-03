//! The external audit sink: its deployment configuration, the digest of
//! that configuration and its startup validation (tasks §13 D6;
//! identity-registry IR-053; slice D6a of
//! `docs/proposals/audit-sink-forwarder.md`).
//!
//! The sink is a syslog-over-TLS receiver. Its endpoint, server name and
//! TLS trust are deployment configuration, read from the environment by
//! [`SinkConfig::from_lookup`] and never stored in the database; the
//! instance security policy row will hold only the
//! [digest](SinkConfig::digest) and the validation time (the mirror, S8).
//! The trust store is the operator's CA file only: no system roots.
//!
//! Not here yet: the forwarder (framing, the stored cursor, the lease and
//! the forwarding loop, D6b), its wiring into the server (D6c) and the
//! sink-change handover (D6d, pending a ruling). Nothing in the crate calls
//! this module yet.
//!
//! # Not configured is not fatal
//!
//! No sink variable at all means no sink is configured, which is not an
//! error here. A [`SinkConfigError`] or a failed [`validate()`] leaves the
//! sink not configured: the caller raises an alert and the service still
//! starts, so emergency disable and standby promotion are never refused
//! (IR-053; A19).
//!
//! # Redaction
//!
//! Neither the `Display` nor the `Debug` of a type of this module holds an
//! endpoint, a host or server name, a file path or key material: a
//! [`SinkConfigError`] names the variable, never its value, and a
//! [`ValidateError`] carries only a [`StepKind`], never the text of the
//! underlying `rustls` or I/O error (`rustls`'s certificate-name error
//! prints the names the certificate carries).

mod config;
mod validate;

pub use config::{
    CA_FILE_VAR, CLIENT_CERT_FILE_VAR, CLIENT_KEY_FILE_VAR, ENDPOINT_VAR, SERVER_NAME_VAR,
    SinkConfig, SinkConfigError,
};
pub use validate::{StepKind, ValidateError, validate};

#[cfg(test)]
mod test_acceptor;

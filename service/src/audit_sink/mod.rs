//! The external audit sink: its deployment configuration, the digest of
//! that configuration and its startup validation (tasks §13 D6;
//! identity-registry IR-053; slice D6a of
//! `docs/proposals/audit-sink-forwarder.md`).
//!
//! The sink is a syslog-over-TLS receiver. Its endpoint, server name and
//! TLS trust are deployment configuration, read from the environment by
//! [`SinkConfig::from_lookup`] and never stored in the database; the
//! instance security policy row holds only the
//! [digest](SinkConfig::digest), which the server's start writes, and the
//! validation time, which the [`SinkTask`] records (S8;
//! `crate::persistence::registry::mirror`).
//! The trust store is the operator's CA file only: no system roots.
//!
//! The [`Forwarder`] (D6b) reads the committed audit events after its
//! stored cursor (`audit_sink_cursor`, migration `0012`), frames them as
//! RFC 5424 messages in RFC 5425 octet-counted framing, sends them a batch
//! per TLS connection and advances the cursor only once the sink confirmed
//! the batch. It holds a lease on the cursor, never a lock across network
//! I/O, and forwards nothing unless the policy row's
//! `audit_sink_config_digest` is its own (see its module docs).
//!
//! The server starts a [`SinkTask`] (D6c) after its start checks when a
//! sink is configured: it validates the sink off the startup critical path
//! and then runs the forwarder on the runtime pool until the server's stop
//! signal. When the sink changed, the forwarder hands the cursor over to
//! the new configuration (D6d, ruled 2026-12-04: option (ii) of
//! `docs/proposals/audit-sink-forwarder.md`): the new sink's stream starts
//! with the earliest sink-changed event after the cursor, and the previous
//! sink (`SKYOAUTH_AUDIT_SINK_PREVIOUS_*`, read by
//! [`SinkConfig::previous_from_env`]), when it is the one the cursor was
//! under, is first drained through that event, best effort. The lease
//! holder also sends a heartbeat frame every 60 seconds.
//! [`Forwarder::run_once`] is the test entry point.
//!
//! The server also starts a [`SealTask`], whatever the sink's
//! configuration: it seals signature issuance records into the audit chain
//! (M2 WP19, part 5b).
//!
//! # Not configured is not fatal
//!
//! No sink variable at all means no sink is configured, which is not an
//! error here: the server logs it and serves. A failed [`validate()`]
//! leaves the sink unvalidated: the [`SinkTask`] raises an alert, forwards
//! nothing and validates again with backoff, and the service still serves,
//! so emergency disable and standby promotion are never refused (IR-053;
//! A19). A [`SinkConfigError`] (a partial or invalid configuration) never
//! stops the service either ("Parsing never stops the service"): the
//! server starts a [`SinkTask::config_error`] task, which forwards
//! nothing, reports the error in its [`SinkStatus`] and raises
//! `audit_sink.config_invalid`, naming the variable, at start and every 60
//! seconds; the server serves. A [`PreviousConfigError`] (the previous
//! sink's variables) raises `audit_sink.previous_config_invalid` once at
//! start, naming the variable; nothing is drained, and the handover and
//! the server go on.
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
mod cursor;
mod forward;
mod frame;
mod seal;
mod task;
mod validate;

pub use config::{
    CA_FILE_VAR, CLIENT_CERT_FILE_VAR, CLIENT_KEY_FILE_VAR, ENDPOINT_VAR, PREVIOUS_CA_FILE_VAR,
    PREVIOUS_CLIENT_CERT_FILE_VAR, PREVIOUS_CLIENT_KEY_FILE_VAR, PREVIOUS_ENDPOINT_VAR,
    PREVIOUS_SERVER_NAME_VAR, PreviousConfigError, SERVER_NAME_VAR, SinkConfig, SinkConfigError,
};
// The PEM file reading the admin listener's configuration shares
// (`admin_http/config/listener.rs`, `docs/proposals/s7-admin-listener.md`
// 2(b): "PEM read as `audit_sink/config.rs` reads it"); the file reader
// itself is `crate::config_file`'s.
pub(crate) use config::{PemCertificatesError, pem_certificates, pem_private_key};
pub use forward::{Cycle, Forwarder, ForwarderInitError, SinkStatus};
pub use frame::FrameError;
pub(crate) use frame::{hex, issuance_frame};
pub use seal::SealTask;
pub use task::{MirroredDigest, SinkTask};
pub use validate::{StepKind, ValidateError, validate};

#[cfg(test)]
pub(crate) mod test_acceptor;
#[cfg(test)]
pub(crate) mod test_logs;

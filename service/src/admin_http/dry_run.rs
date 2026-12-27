//! The runner of a dry run (T13.3; docs/proposals/dry-run-and-diff.md):
//! [`run_dry_run`], [`run_write`](super::write::run_write)'s twin, which
//! runs the same write and always rolls it back. No route calls it yet.

use std::{fmt, sync::Mutex};

use sqlx::Postgres;
use tracing::Instrument;

use super::write::{CallFuture, WriteCall, failed, open_write};
use super::{AdminHttpError, AdminPeer, AdminState};
use crate::ids::{IdError, IdGenerator, IdKind};
use crate::persistence::registry::RegistryError;

use uncommitted::Uncommitted;

/// The write's transaction, behind a type that cannot commit it: the field
/// is private to this module, which has no method that commits.
mod uncommitted {
    use sqlx::{Postgres, Transaction};

    pub(super) struct Uncommitted(Transaction<'static, Postgres>);

    impl Uncommitted {
        pub(super) fn new(transaction: Transaction<'static, Postgres>) -> Self {
            Self(transaction)
        }

        /// For the write, which takes `&mut`: `commit` takes the
        /// transaction by value, so this cannot give it one to commit.
        pub(super) fn transaction(&mut self) -> &mut Transaction<'static, Postgres> {
            &mut self.0
        }

        /// Rolls back. A failed rollback is not reported: the connection is
        /// discarded with its transaction, which never commits.
        pub(super) async fn discard(self) {
            let _ = self.0.rollback().await;
        }
    }
}

/// The state's generator, keeping every ID it gave: the IDs of a dry run
/// name nothing afterwards, so its answer must not show them.
struct Recorded<'a> {
    generator: &'a dyn IdGenerator,
    ids: Mutex<Vec<String>>,
}

impl IdGenerator for Recorded<'_> {
    fn new_id(&self, kind: IdKind) -> Result<String, IdError> {
        let id = self.generator.new_id(kind)?;
        // A poisoned lock still holds the IDs: a push does not leave them
        // half-written.
        self.ids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(id.clone());
        Ok(id)
    }
}

/// What a dry run returns: the value the write returned before it was rolled
/// back, and the IDs generated for it.
#[derive(Debug)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "read by the T13.3 dry-run routes")
)]
pub(super) struct DryRun<T> {
    pub(super) value: T,
    /// Every ID the run took from the state's generator: none names a row.
    pub(super) generated: Vec<String>,
}

/// Runs one write as a dry run: [`run_write`](super::write::run_write)'s
/// steps 1 to 4 (the same function, [`open_write`]), then `call`, then
/// `SET CONSTRAINTS ALL IMMEDIATE`, so that the deferred constraint
/// triggers run now rather than at a `COMMIT` that never comes, and
/// `ROLLBACK`, on every path. An error of `call` maps as `run_write` maps
/// it, and one of a deferred trigger as `run_write` maps a failed `COMMIT`
/// that has a SQLSTATE.
///
/// The write's row locks and the audit chain head's are held until the
/// rollback, as a write holds them until its `COMMIT`. What the run logs is
/// logged all the same: a rollback takes back no log line
/// (`signature_algorithm.flagged` names an object that the dry run did not
/// keep). The whole run is inside a `dry_run` span, which marks them.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "called by the T13.3 dry-run routes")
)]
pub(super) async fn run_dry_run<const N: usize, T, E>(
    state: &AdminState,
    peer: &AdminPeer,
    kinds: [IdKind; N],
    call: impl for<'t> FnOnce(
        &'t mut sqlx::Transaction<'static, Postgres>,
        WriteCall<'t, N>,
    ) -> CallFuture<'t, Result<T, E>>,
) -> Result<DryRun<T>, AdminHttpError>
where
    E: fmt::Debug,
    for<'e> AdminHttpError: From<&'e E>,
{
    let run = async move {
        let recorded = Recorded {
            generator: state.ids.as_ref(),
            ids: Mutex::new(Vec::new()),
        };
        let (transaction, input) = open_write(state, peer, kinds, &recorded).await?;
        let mut held = Uncommitted::new(transaction);
        let result = match call(held.transaction(), input).await {
            Ok(value) => sqlx::raw_sql("SET CONSTRAINTS ALL IMMEDIATE")
                .execute(&mut **held.transaction())
                .await
                .map(|_| value)
                .map_err(|err| failed::<RegistryError>(&RegistryError::from(err))),
            Err(err) => Err(failed(&err)),
        };
        held.discard().await;
        let value = result?;
        Ok(DryRun {
            value,
            generated: recorded
                .ids
                .into_inner()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        })
    };
    run.instrument(tracing::warn_span!("dry_run")).await
}

//! The recording ID generator of the tests of audited writes: a helper
//! module of the `pg` target, not a scenario (no test). Its first users
//! are `security::a49` and `security::a49_services`.

use std::sync::Mutex;

use skyoauth_service::ids::{IdError, IdGenerator, IdKind, test_support::SequentialIds};

/// [`SequentialIds`] with a seed, recording each ID it gives with its
/// kind, so a test can tell an ID the generator gave from one a write made
/// up.
pub(crate) struct LoggedIds {
    inner: SequentialIds,
    given: Mutex<Vec<(IdKind, String)>>,
}

impl LoggedIds {
    /// A generator giving [`SequentialIds::with_seed`]`(seed)`'s IDs, none
    /// given yet.
    pub(crate) fn with_seed(seed: u64) -> Self {
        Self {
            inner: SequentialIds::with_seed(seed),
            given: Mutex::new(Vec::new()),
        }
    }

    /// Every ID given so far, in order, with its kind.
    pub(crate) fn given(&self) -> Vec<(IdKind, String)> {
        self.given.lock().unwrap().clone()
    }

    /// How many IDs of `kind` were given so far.
    pub(crate) fn count(&self, kind: IdKind) -> usize {
        self.given().iter().filter(|(k, _)| *k == kind).count()
    }

    /// Whether `id` is an ID this generator gave for `kind`, compared byte
    /// for byte.
    pub(crate) fn gave(&self, kind: IdKind, id: &str) -> bool {
        self.given()
            .iter()
            .any(|(k, given)| *k == kind && given == id)
    }
}

impl IdGenerator for LoggedIds {
    fn new_id(&self, kind: IdKind) -> Result<String, IdError> {
        let id = self.inner.new_id(kind)?;
        self.given.lock().unwrap().push((kind, id.clone()));
        Ok(id)
    }
}

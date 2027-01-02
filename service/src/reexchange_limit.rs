//! The limit on reusable re-exchange of one proof (ADR-016 item 5; T21.2):
//! at most [`EXCHANGES`] exchanges of one proof in any [`WINDOW`], counted in
//! this replica's memory by the SHA-256 of the proof's JWS signing input.
//! At most [`PROOFS`] proofs are remembered: past it, those with no exchange
//! in the window are forgotten, and if none, the one whose last exchange is
//! oldest, whose count then starts again.

use std::{
    collections::{HashMap, VecDeque},
    sync::{Mutex, PoisonError},
    time::Duration,
};

use tokio::time::Instant;

/// The exchanges of one proof a window admits (lead decision; a default the
/// owner may change).
const EXCHANGES: usize = 30;

/// The window.
const WINDOW: Duration = Duration::from_secs(60);

/// The most proofs remembered.
const PROOFS: usize = 10_000;

/// The admitted exchanges of each proof, oldest first.
#[derive(Default)]
pub(crate) struct ReexchangeLimit(Mutex<HashMap<[u8; 32], VecDeque<Instant>>>);

impl ReexchangeLimit {
    /// Counts an exchange of `proof` at the time `clock` gives, unless its
    /// window is full: then the time until one is admitted again. The clock
    /// is read under the lock, so a proof's times are kept in order.
    pub(crate) fn admit(
        &self,
        proof: [u8; 32],
        clock: impl FnOnce() -> Instant,
    ) -> Result<(), Duration> {
        let mut proofs = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let now = clock();
        if proofs.len() >= PROOFS && !proofs.contains_key(&proof) {
            forget_one(&mut proofs, now);
        }
        let admitted = proofs.entry(proof).or_default();
        while admitted
            .front()
            .is_some_and(|at| now.duration_since(*at) >= WINDOW)
        {
            admitted.pop_front();
        }
        match admitted.front() {
            Some(oldest) if admitted.len() >= EXCHANGES => {
                Err(WINDOW.saturating_sub(now.duration_since(*oldest)))
            }
            _ => {
                admitted.push_back(now);
                Ok(())
            }
        }
    }
}

/// Makes room for one proof.
fn forget_one(proofs: &mut HashMap<[u8; 32], VecDeque<Instant>>, now: Instant) {
    let last = |admitted: &VecDeque<Instant>| admitted.back().copied();
    proofs.retain(|_, admitted| last(admitted).is_some_and(|at| now.duration_since(at) < WINDOW));
    if proofs.len() < PROOFS {
        return;
    }
    let oldest = proofs
        .iter()
        .min_by_key(|(_, admitted)| last(admitted))
        .map(|(proof, _)| *proof);
    if let Some(oldest) = oldest {
        proofs.remove(&oldest);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proof(number: usize) -> [u8; 32] {
        let mut proof = [0; 32];
        proof[..8].copy_from_slice(&number.to_le_bytes());
        proof
    }

    #[test]
    fn a_proof_is_admitted_thirty_times_in_any_minute() {
        let limit = ReexchangeLimit::default();
        let start = Instant::now();
        let at = |seconds| move || start + Duration::from_secs(seconds);
        for _ in 0..EXCHANGES {
            assert_eq!(limit.admit(proof(1), at(0)), Ok(()));
        }
        assert_eq!(limit.admit(proof(1), at(15)), Err(Duration::from_secs(45)));
        assert_eq!(limit.admit(proof(2), at(15)), Ok(()));
        // A refusal is not counted: the window frees as its exchanges age.
        assert_eq!(limit.admit(proof(1), at(60)), Ok(()));
        // The clock is read under the lock, so no later exchange of the
        // proof can be kept before an earlier one.
        let read_locked = || {
            assert!(limit.0.try_lock().is_err());
            start
        };
        assert_eq!(limit.admit(proof(3), read_locked), Ok(()));
    }

    #[test]
    fn a_full_memory_forgets_the_proof_unused_longest() {
        let limit = ReexchangeLimit::default();
        let start = Instant::now();
        for number in 0..PROOFS {
            let at = start + Duration::from_micros(number as u64);
            for _ in 0..EXCHANGES {
                assert_eq!(limit.admit(proof(number), || at), Ok(()));
            }
        }
        let later = start + Duration::from_secs(1);
        assert_eq!(limit.admit(proof(PROOFS), || later), Ok(()));
        // Proof 1 is still counted; proof 0 was forgotten.
        assert!(limit.admit(proof(1), || later).is_err());
        assert_eq!(limit.admit(proof(0), || later), Ok(()));
        // Past the window, everything unused is forgotten at once.
        let after = later + WINDOW;
        assert_eq!(limit.admit(proof(PROOFS + 1), || after), Ok(()));
        assert_eq!(limit.0.lock().unwrap().len(), 1);
    }
}

//! The measure of a page body of the trust reads and the operation lists:
//! the keyset versions read (`keysets`), the trust sources list (`sources`)
//! and the operation lists (`operations`) each fetch the leading rows whose
//! PostgreSQL estimate fits their 1 MiB budget, which only bounds what they
//! load, then [`trim`] leaves out the trailing ones the page body, as
//! written, does not fit.
//!
//! The estimate cannot be the page's own measure: the service reads a
//! number beyond the 64-bit integers as an `f64`, which PostgreSQL stores
//! as `18446744073709552000` (20 bytes) and the page writes as
//! `1.8446744073709552e+19` (22 bytes), so a page whose estimate fits the
//! budget could be written larger (review of #331, 2026-12-11).

use std::io;

use serde::Serialize;

use super::AdminHttpError;
use super::operations::store;
use crate::persistence::registry::RegistryError;

/// A writer that only counts the bytes written to it.
struct Counted(usize);

impl io::Write for Counted {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The length in bytes of `value` as compact JSON, as `Json` writes it
/// within a page.
pub(super) fn json_len(value: &impl Serialize) -> Result<usize, serde_json::Error> {
    let mut counted = Counted(0);
    serde_json::to_writer(&mut counted, value)?;
    Ok(counted.0)
}

/// The leading `rows` of a page, and its `next`, where `rows` are the
/// fetched rows by ID, `more` says whether a row follows the last of them,
/// `envelope` is the length of the page's own bytes (its object, the
/// array's brackets and the member names) and `id` a row's ID: the leading
/// rows whose page body, the envelope, each row and the commas between them
/// and `next` measured as written ([`json_len`]), is at most `budget`
/// bytes, but always the first. `next` is the last kept ID exactly when a
/// row follows it, one fetched and left out here or one not fetched, else
/// `null` (none on an empty page). The trailing rows are left out one by
/// one, since each one left out changes `next` as well as the sum.
pub(super) fn trim<T: Serialize>(
    mut rows: Vec<T>,
    more: bool,
    (budget, envelope): (usize, usize),
    id: fn(&T) -> &str,
) -> Result<(Vec<T>, Option<String>), serde_json::Error> {
    let sizes = rows.iter().map(json_len).collect::<Result<Vec<_>, _>>()?;
    let mut taken = rows.len();
    let mut elements: usize = sizes.iter().sum();
    while taken > 1 {
        let next = if more || taken < rows.len() {
            json_len(&id(&rows[taken - 1]))?
        } else {
            "null".len()
        };
        let body = envelope + elements + (taken - 1) + next;
        if body <= budget {
            break;
        }
        taken -= 1;
        elements -= sizes[taken];
    }
    let more = more || taken < rows.len();
    rows.truncate(taken);
    let next = more
        .then(|| rows.last().map(|last| id(last).to_owned()))
        .flatten();
    Ok((rows, next))
}

/// The answer when a page cannot be measured: the 500 of any encode
/// failure. A page row always serializes (string keys, JSON values), so it
/// is never expected.
pub(super) fn unwritable(err: serde_json::Error) -> AdminHttpError {
    store(RegistryError::Other(sqlx::Error::Encode(Box::new(err))))
}

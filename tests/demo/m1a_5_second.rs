//! The second recovery of each installation of journey M1a-5 ([`super`]):
//! the replacement the first restore enrolled loses its key, and the
//! recovery key that restore rotated to signs the next restore
//! (docs/proposals/recovery-hybrid-key.md, section 8). Shown shorter than
//! the first: the issue, the signature, the restore and its status.

use std::time::Duration;

use super::super::runner::Transcript;
use super::keys::TestKey;
use super::{CLIENT_CA_2_REF, Half, Held, Operator, REPLACEMENT, Rotation};

/// How far the transport's clock moves between the two restores of an
/// installation. Any time would do: they must only differ.
pub(super) const LATER: Duration = Duration::from_secs(3600);
/// The TLS fixture leaf of the second replacement's key, under `client_ca_2`.
const SECOND_REPLACEMENT: &str = "client_ca2_ed25519";

impl Half<'_> {
    /// Recovers this installation again, from `current` (the first
    /// replacement): `signer`, the key the first restore rotated to, signs,
    /// and the restore rotates to `new`.
    pub(super) async fn second_rotation(
        &self,
        t: &mut Transcript,
        held: &mut Held,
        signer: &TestKey,
        new: &TestKey,
        current: Operator,
    ) {
        self.installation.advance(LATER);
        let now = self.now + i64::try_from(LATER.as_micros()).unwrap();
        let later = Half {
            installation: self.installation,
            pool: self.pool.clone(),
            instance_id: self.instance_id.clone(),
            now,
            now_text: now.to_string(),
        };
        let rotation = Rotation {
            epoch: 2,
            signer,
            new,
            current,
            old_leaf: REPLACEMENT,
            leaf: SECOND_REPLACEMENT,
            anchor: CLIENT_CA_2_REF,
        };

        t.caption(
            "An hour later the replacement's key is lost too: a second recovery on the same installation",
        );
        t.note(format!(
            "new.der: now the next replacement's public key; REF: now {}; --epoch: now {}",
            rotation.anchor, rotation.epoch
        ));
        let issued = later.issue(t, held, &rotation, "challenge-2").await;
        t.caption("The key the first restore rotated to signs it on the workstation");
        let (response, _) = later.signed(t, held, &issued, &rotation, "response-2");
        t.caption("Restore: only the first replacement is revoked, the recovery key rotated again");
        later
            .restored(t, held, &issued, &rotation, (&response, "response-2"))
            .await;
        later
            .status(t, held, &issued, &rotation, (&response, "response-2"))
            .await;
    }
}

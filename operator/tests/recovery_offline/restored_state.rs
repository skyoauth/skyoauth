//! What the emit job's dump and its import keep besides the challenge, on
//! copies of the imported database (Gate M1a's replay and restore
//! isolation): the consumed `single_use` proof is still consumed, and
//! bootstrap is still closed. Both are on A64's M1a stage.

use super::{Chain, Database, artifact, helper};

/// The replay key digest of the proof the emit job consumed (the helper's),
/// and one no job consumed.
const CONSUMED: &str = "a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6";
const FRESH: &str = "f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1";

fn consume(database: &Database, digest: &str, at: i64) -> String {
    helper(&[
        "consume",
        "--database",
        &database.name,
        "--digest",
        digest,
        "--at",
        &at.to_string(),
    ])
    .ok("consume")
    .stdout
}

fn bootstrap(database: &Database, chain: &Chain) -> super::Run {
    helper(&[
        "bootstrap",
        "--database",
        &database.name,
        "--instance-id",
        &chain.instance_id,
        "--at",
        &chain.applied_at().to_string(),
    ])
}

#[test]
fn a64_neg_the_imported_dump_keeps_a_consumed_proof_consumed() {
    let chain = Chain::read();
    let database = Database::restored("consumed");
    let at = chain.applied_at();
    assert_eq!(consume(&database, CONSUMED, at), "replay\n");
    // The control: the source takes a proof that was not consumed, once.
    assert_eq!(consume(&database, FRESH, at), "consumed\n");
    assert_eq!(consume(&database, FRESH, at), "replay\n");
}

#[test]
fn a64_neg_the_imported_dump_keeps_bootstrap_closed() {
    let chain = Chain::read();
    let database = Database::restored("closed");
    let refused = bootstrap(&database, &chain);
    assert_eq!(
        (refused.code, refused.stdout.as_str()),
        (1, "refused: AlreadyClosed\n"),
        "{refused:?}"
    );
    // Nothing of it was written: the offline restore still revokes the
    // first operator's credential alone.
    let restored = database.restore(&artifact("sign", "response"), chain.applied_at());
    assert_eq!(restored.line("revoked_credential_ids"), "crd_a64_first");
    // The control: the same bootstrap succeeds where none has happened.
    let (empty, _) = Database::fresh("open");
    assert_eq!(
        bootstrap(&empty, &chain).ok("bootstrap").stdout,
        "bootstrapped\n"
    );
}

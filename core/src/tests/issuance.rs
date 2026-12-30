//! `check_signable`: a permit that passes, and one broken at a time.

use crate::issuance::{
    Actor, Allowlist, Dimension, ExchangeMode, IssuancePermit, Signable, SigningAlgorithm,
    SigningRules, Unsignable, WifClaims, check_signable,
};
use crate::opaque::{Opaque, Seconds};

fn text<Kind>(text: &str) -> Opaque<Kind> {
    Opaque::new(text.as_bytes().to_vec())
}

fn dimension(name: &str, values: &[&str]) -> Dimension {
    Dimension {
        name: text(name),
        values: values.iter().map(|value| text(value)).collect(),
    }
}

fn rules() -> SigningRules {
    SigningRules {
        issuer: text("https://skyoauth.example"),
        audiences: vec![text("api://other"), text("api://backend")],
        algorithm: SigningAlgorithm::Es256,
    }
}

fn direct() -> IssuancePermit {
    IssuancePermit {
        claims: WifClaims {
            typ: b"skyoauth-access+jwt".to_vec(),
            alg: b"ES256".to_vec(),
            iss: text("https://skyoauth.example"),
            sub: text("wl_1"),
            aud: text("api://backend"),
            act: None,
            iat: Seconds(1_000),
            nbf: Seconds(1_000),
            exp: Seconds(1_300),
            jti: text("jti_1"),
            scope: vec![text("read"), text("write")],
            tenant: text("ten_1"),
            grant: text("grant_1"),
            mode: ExchangeMode::Direct,
            policy_revision: text("polrev_1"),
            constraints: Allowlist {
                version: 1,
                dimensions: vec![dimension("projects", &["a", "b"])],
            },
        },
        workload: text("wl_1"),
        service: None,
    }
}

fn delegation() -> IssuancePermit {
    let mut permit = direct();
    permit.claims.mode = ExchangeMode::Delegation;
    permit.claims.sub = text("svc_1");
    permit.claims.act = Some(Actor {
        iss: text("https://skyoauth.example"),
        sub: text("wl_1"),
    });
    permit.service = Some(text("svc_1"));
    permit
}

fn refusal(permit: IssuancePermit) -> Option<Unsignable> {
    check_signable(permit, &rules()).err()
}

/// Each change of `from`, alone, is refused as `expected`.
fn refused(
    from: fn() -> IssuancePermit,
    expected: fn(&Unsignable) -> bool,
    changes: &[fn(&mut IssuancePermit)],
) {
    for (at, change) in changes.iter().enumerate() {
        let mut permit = from();
        change(&mut permit);
        let refusal = refusal(permit);
        assert!(refusal.as_ref().is_some_and(expected), "change {at}");
    }
}

#[test]
fn a_permit_that_holds_every_rule_is_signable_unchanged() {
    for permit in [direct(), delegation()] {
        let sub = permit.claims.sub.bytes.clone();
        let signable: Option<Signable> = check_signable(permit, &rules()).ok();
        assert_eq!(signable.map(|s| s.claims().sub.bytes.clone()), Some(sub));
    }
    let mut es384 = direct();
    es384.claims.alg = b"ES384".to_vec();
    let rules = SigningRules {
        algorithm: SigningAlgorithm::Es384,
        ..rules()
    };
    assert!(check_signable(es384, &rules).is_ok());
    // A lifetime of one second, `nbf` within it, and no dimension.
    let mut short = direct();
    short.claims.iat = Seconds(1_299);
    short.claims.nbf = Seconds(1_299);
    short.claims.constraints.dimensions = Vec::new();
    assert!(refusal(short).is_none());
}

#[test]
fn each_broken_rule_is_refused() {
    refused(
        direct,
        |r| matches!(r, Unsignable::Header),
        &[
            |p| p.claims.typ = b"at+jwt".to_vec(),
            |p| p.claims.typ = b"skyoauth-internal+jwt".to_vec(),
            |p| p.claims.alg = b"ES384".to_vec(),
            |p| p.claims.alg = b"none".to_vec(),
        ],
    );
    refused(
        direct,
        |r| matches!(r, Unsignable::Issuer),
        &[|p| p.claims.iss = text("https://skyoauth.example/")],
    );
    refused(
        direct,
        |r| matches!(r, Unsignable::Audience),
        &[|p| p.claims.aud = text("api://unknown")],
    );
    refused(
        direct,
        |r| matches!(r, Unsignable::Principals),
        &[
            |p| p.claims.sub = text("wl_2"),
            |p| {
                p.claims.act = Some(Actor {
                    iss: text("https://skyoauth.example"),
                    sub: text("wl_1"),
                })
            },
            |p| p.service = Some(text("svc_1")),
        ],
    );
    refused(
        delegation,
        |r| matches!(r, Unsignable::Principals),
        &[
            |p| p.claims.act = None,
            |p| p.service = None,
            |p| p.claims.sub = text("wl_1"),
            |p| p.claims.act.as_mut().unwrap().iss = text("https://other.example"),
            |p| p.claims.act.as_mut().unwrap().sub = text("wl_2"),
        ],
    );
    refused(
        direct,
        |r| matches!(r, Unsignable::Identifier),
        &[
            |p| {
                p.claims.sub = text("");
                p.workload = text("");
            },
            |p| p.claims.jti = text(""),
            |p| p.claims.tenant = text(""),
            |p| p.claims.grant = text(""),
            |p| p.claims.policy_revision = text(""),
        ],
    );
    refused(
        delegation,
        |r| matches!(r, Unsignable::Identifier),
        &[|p| {
            p.claims.act.as_mut().unwrap().sub = text("");
            p.workload = text("");
        }],
    );
    refused(
        direct,
        |r| matches!(r, Unsignable::Constraints),
        &[
            |p| p.claims.constraints.version = 0,
            |p| p.claims.constraints.version = 2,
            |p| p.claims.constraints.dimensions = vec![dimension("", &["a"])],
            |p| p.claims.constraints.dimensions = vec![dimension("version", &["a"])],
            |p| p.claims.constraints.dimensions = vec![dimension("authorization", &["a"])],
            |p| p.claims.constraints.dimensions = vec![dimension("projects", &[])],
            |p| p.claims.constraints.dimensions = vec![dimension("projects", &["a", ""])],
            |p| p.claims.constraints.dimensions = vec![dimension("projects", &["a", "a"])],
            |p| {
                p.claims
                    .constraints
                    .dimensions
                    .push(dimension("projects", &["c"]))
            },
        ],
    );
    refused(
        direct,
        |r| matches!(r, Unsignable::Lifetime),
        &[
            |p| p.claims.exp = Seconds(1_301),
            |p| p.claims.nbf = Seconds(999),
            |p| p.claims.nbf = Seconds(1_300),
            |p| {
                p.claims.iat = Seconds(i64::MIN);
                p.claims.nbf = Seconds(0);
                p.claims.exp = Seconds(i64::MAX);
            },
        ],
    );
    refused(
        direct,
        |r| matches!(r, Unsignable::Scope),
        &[
            |p| p.claims.scope = Vec::new(),
            |p| p.claims.scope = vec![text("write"), text("read")],
            |p| p.claims.scope = vec![text("read"), text("read")],
            |p| p.claims.scope = vec![text("read write")],
            |p| p.claims.scope = vec![text("")],
            |p| p.claims.scope = vec![text("a"), text("c"), text("b")],
        ],
    );
}

#[test]
fn the_first_broken_rule_is_the_refusal() {
    let mut permit = direct();
    permit.claims.scope = Vec::new();
    permit.claims.exp = Seconds(2_000);
    assert!(matches!(refusal(permit), Some(Unsignable::Lifetime)));
    let mut permit = direct();
    permit.claims.alg = Vec::new();
    permit.claims.iss = text("");
    assert!(matches!(refusal(permit), Some(Unsignable::Header)));
}

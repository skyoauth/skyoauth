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

/// Every member of the claims, to compare two of them. The patterns name
/// each field, so a new one does not compile until it is added here.
fn members(claims: &WifClaims) -> Vec<String> {
    let WifClaims {
        typ,
        alg,
        iss,
        sub,
        aud,
        act,
        iat,
        nbf,
        exp,
        jti,
        scope,
        tenant,
        grant,
        mode,
        policy_revision,
        constraints: Allowlist {
            version,
            dimensions,
        },
    } = claims;
    let act = act
        .as_ref()
        .map(|Actor { iss, sub }| (&iss.bytes, &sub.bytes));
    let scope: Vec<_> = scope.iter().map(|token| &token.bytes).collect();
    let dimensions: Vec<_> = dimensions
        .iter()
        .map(|Dimension { name, values }| {
            let values: Vec<_> = values.iter().map(|value| &value.bytes).collect();
            (&name.bytes, values)
        })
        .collect();
    let mode = match mode {
        ExchangeMode::Direct => "direct",
        ExchangeMode::Delegation => "delegation",
    };
    vec![
        format!("{typ:?} {alg:?} {:?} {:?}", iss.bytes, sub.bytes),
        format!("{:?} {act:?}", aud.bytes),
        format!("{} {} {}", iat.0, nbf.0, exp.0),
        format!("{:?} {scope:?}", jti.bytes),
        format!("{:?} {:?}", tenant.bytes, grant.bytes),
        format!("{mode} {:?}", policy_revision.bytes),
        format!("{version} {dimensions:?}"),
    ]
}

#[test]
fn a_permit_that_holds_every_rule_is_signable_unchanged() {
    for from in [direct, delegation] {
        let signable: Option<Signable> = check_signable(from(), &rules()).ok();
        assert_eq!(
            signable.map(|s| members(s.claims())),
            Some(members(&from().claims))
        );
    }
    let mut es384 = direct();
    es384.claims.alg = b"ES384".to_vec();
    let rules = SigningRules {
        algorithm: SigningAlgorithm::Es384,
        ..rules()
    };
    assert!(check_signable(es384, &rules).is_ok());
    // `iat < nbf < exp`.
    let mut later = direct();
    later.claims.nbf = Seconds(1_001);
    assert!(refusal(later).is_none());
    // A lifetime of one second, and no dimension.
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
            // A second dimension is checked as the first.
            |p| {
                p.claims
                    .constraints
                    .dimensions
                    .push(dimension("regions", &[]))
            },
            // A name repeated past another.
            |p| {
                let dimensions = &mut p.claims.constraints.dimensions;
                dimensions.push(dimension("regions", &["c"]));
                dimensions.push(dimension("projects", &["d"]));
            },
        ],
    );
    // The bound counts bytes: 255 pass and 256 do not, in ASCII or not.
    let two_bytes = "é".repeat(127);
    for name in ["a".repeat(255), format!("{two_bytes}a")] {
        let mut longest = direct();
        longest.claims.constraints.dimensions = vec![dimension(&name, &["a"])];
        assert!(refusal(longest).is_none());
        let mut over = direct();
        over.claims.constraints.dimensions = vec![dimension(&format!("{name}a"), &["a"])];
        assert!(matches!(refusal(over), Some(Unsignable::Constraints)));
    }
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
            |p| p.claims.scope = vec![text("read"), text("wri te")],
        ],
    );
}

/// A break of one rule and the refusal it gets.
type Break = (fn(&mut IssuancePermit), fn(&Unsignable) -> bool);

#[test]
fn the_first_broken_rule_is_the_refusal() {
    // One per rule, in the order of the refusals; no two change one member.
    let breaks: [Break; 8] = [
        (
            |p| p.claims.alg = Vec::new(),
            |r| matches!(r, Unsignable::Header),
        ),
        (
            |p| p.claims.iss = text(""),
            |r| matches!(r, Unsignable::Issuer),
        ),
        (
            |p| p.claims.aud = text(""),
            |r| matches!(r, Unsignable::Audience),
        ),
        (
            |p| p.claims.sub = text("wl_2"),
            |r| matches!(r, Unsignable::Principals),
        ),
        (
            |p| p.claims.jti = text(""),
            |r| matches!(r, Unsignable::Identifier),
        ),
        (
            |p| p.claims.constraints.version = 2,
            |r| matches!(r, Unsignable::Constraints),
        ),
        (
            |p| p.claims.exp = Seconds(2_000),
            |r| matches!(r, Unsignable::Lifetime),
        ),
        (
            |p| p.claims.scope = Vec::new(),
            |r| matches!(r, Unsignable::Scope),
        ),
    ];
    for (first, (break_first, expected)) in breaks.iter().enumerate() {
        for (later, (break_later, _)) in breaks.iter().enumerate().skip(first + 1) {
            let mut permit = direct();
            break_later(&mut permit);
            break_first(&mut permit);
            let refusal = refusal(permit);
            assert!(
                refusal.as_ref().is_some_and(expected),
                "rules {first} and {later}"
            );
        }
    }
}

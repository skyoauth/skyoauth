//! Byte strings: equality, the byte-wise (lexicographic) order, and
//! membership in a list of them.

use vstd::prelude::*;

verus! {

/// The strings of a list.
pub open spec fn views(list: Seq<Vec<u8>>) -> Seq<Seq<u8>> {
    list.map_values(|item: Vec<u8>| item@)
}

/// Whether `a` sorts before `b` byte-wise: at the first differing byte, or
/// as a proper prefix.
pub open spec fn lex_lt(a: Seq<u8>, b: Seq<u8>) -> bool
    decreases a.len(),
{
    if b.len() == 0 {
        false
    } else if a.len() == 0 {
        true
    } else if a[0] != b[0] {
        a[0] < b[0]
    } else {
        lex_lt(a.skip(1), b.skip(1))
    }
}

/// Strictly ascending byte-wise: sorted, and without repeats.
pub open spec fn strictly_sorted(list: Seq<Seq<u8>>) -> bool {
    forall|i: int, j: int| 0 <= i < j < list.len() ==> lex_lt(#[trigger] list[i], #[trigger] list[j])
}

/// No string is before itself.
pub proof fn lex_lt_irreflexive(a: Seq<u8>)
    ensures
        !lex_lt(a, a),
    decreases a.len(),
{
    if a.len() > 0 {
        lex_lt_irreflexive(a.skip(1));
    }
}

/// The order is transitive.
pub proof fn lex_lt_transitive(a: Seq<u8>, b: Seq<u8>, c: Seq<u8>)
    requires
        lex_lt(a, b),
        lex_lt(b, c),
    ensures
        lex_lt(a, c),
    decreases a.len(),
{
    if a.len() > 0 && a[0] == b[0] && b[0] == c[0] {
        lex_lt_transitive(a.skip(1), b.skip(1), c.skip(1));
    }
}

/// How two strings compare byte-wise.
pub enum Order {
    Less,
    Equal,
    Greater,
}

/// Compares `a` and `b` byte-wise.
pub fn compare(a: &[u8], b: &[u8]) -> (order: Order)
    ensures
        match order {
            Order::Less => a@ != b@ && lex_lt(a@, b@),
            Order::Equal => a@ == b@,
            Order::Greater => a@ != b@ && lex_lt(b@, a@),
        },
{
    proof {
        lex_lt_irreflexive(a@);
        assert(a@.skip(0) =~= a@);
        assert(b@.skip(0) =~= b@);
    }
    let mut at: usize = 0;
    while at < a.len() && at < b.len()
        invariant
            at <= a@.len(),
            at <= b@.len(),
            a@.take(at as int) == b@.take(at as int),
            lex_lt(a@, b@) == lex_lt(a@.skip(at as int), b@.skip(at as int)),
            lex_lt(b@, a@) == lex_lt(b@.skip(at as int), a@.skip(at as int)),
            !lex_lt(a@, a@),
        decreases a@.len() - at,
    {
        if a[at] != b[at] {
            assert(a@.skip(at as int)[0] == a@[at as int]);
            assert(b@.skip(at as int)[0] == b@[at as int]);
            return if a[at] < b[at] {
                Order::Less
            } else {
                Order::Greater
            };
        }
        proof {
            assert(a@.skip(at as int).skip(1) =~= a@.skip(at + 1));
            assert(b@.skip(at as int).skip(1) =~= b@.skip(at + 1));
            assert(a@.take(at + 1) =~= a@.take(at as int).push(a@[at as int]));
            assert(b@.take(at + 1) =~= b@.take(at as int).push(b@[at as int]));
        }
        at += 1;
    }
    proof {
        assert(a@.take(a@.len() as int) =~= a@);
        assert(b@.take(b@.len() as int) =~= b@);
    }
    if a.len() < b.len() {
        Order::Less
    } else if b.len() < a.len() {
        Order::Greater
    } else {
        Order::Equal
    }
}

/// Whether `a` and `b` are the same bytes.
pub fn equal(a: &[u8], b: &[u8]) -> (same: bool)
    ensures
        same == (a@ == b@),
{
    matches!(compare(a, b), Order::Equal)
}

/// Whether `list` holds `item`.
pub fn contains(list: &[Vec<u8>], item: &[u8]) -> (found: bool)
    ensures
        found == views(list@).contains(item@),
{
    let mut at: usize = 0;
    while at < list.len()
        invariant
            at <= list@.len(),
            forall|i: int| 0 <= i < at ==> #[trigger] views(list@)[i] != item@,
        decreases list@.len() - at,
    {
        if equal(list[at].as_slice(), item) {
            assert(views(list@)[at as int] == item@);
            return true;
        }
        at += 1;
    }
    false
}

/// Whether no string is twice in `list`.
pub fn all_distinct(list: &[Vec<u8>]) -> (distinct: bool)
    ensures
        distinct == views(list@).no_duplicates(),
{
    let mut at: usize = 0;
    while at < list.len()
        invariant
            at <= list@.len(),
            forall|i: int, j: int|
                0 <= i < j < list@.len() && i < at ==> #[trigger] views(list@)[i]
                    != #[trigger] views(list@)[j],
        decreases list@.len() - at,
    {
        let mut other: usize = at + 1;
        while other < list.len()
            invariant
                at < list@.len(),
                at < other <= list@.len(),
                forall|j: int| at < j < other ==> views(list@)[at as int] != #[trigger] views(
                    list@,
                )[j],
            decreases list@.len() - other,
        {
            if equal(list[at].as_slice(), list[other].as_slice()) {
                assert(views(list@)[at as int] == views(list@)[other as int]);
                return false;
            }
            other += 1;
        }
        at += 1;
    }
    true
}

} // verus!

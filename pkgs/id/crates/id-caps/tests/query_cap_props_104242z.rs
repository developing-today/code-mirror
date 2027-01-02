//! Property-based and contract audit tests for `id_caps::query_cap` (`104242z`).
//!
//! Covers `QueryCap` and `QueryPathCap` expiry boundary semantics, monotone
//! attenuation and fail-closed widening rejection, `QueryCap::id()` field
//! sensitivity, `from_cap` equivalence, pre-engine refusal precedence in
//! `serve` / `serve_path`, and `ServeError::class()` / `Display` contracts.

use id_caps::query_cap::{
    AttenuateError, PathAttenuateError, PathIssueError, QueryCap, QueryPathCap, ServeError, serve,
    serve_path,
};
use id_core::graph::cursor::Frontier;
use id_core::graph::query::{Profile, Query, Snapshot, TermPattern, TriplePattern, Variable};
use id_core::signed_envelope::LogicalGraphId;
use proptest::prelude::*;

fn make_graph(byte: u8) -> LogicalGraphId {
    LogicalGraphId::new([byte; 32])
}

fn make_query(graph_id: u8, var_name: &str) -> Option<Query> {
    let var = Variable::new(var_name).ok()?;
    Some(Query {
        patterns: vec![TriplePattern {
            graph: Some(make_graph(graph_id)),
            subject: Some(TermPattern::Var(var.clone())),
            predicate: None,
            object: None,
        }],
        projection: vec![var],
        limit: None,
        cursor: None,
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    /// `QueryCap::is_expired` is half-open (`now >= expires_at`), and
    /// `attenuate` succeeds iff `requested <= expires_at`, preserving graph,
    /// query digest, and frontier pin while never widening expiry.
    #[test]
    fn prop_query_cap_expiry_and_attenuation_monotonicity(
        g_byte in any::<u8>(),
        frontier_bytes in prop::array::uniform32(any::<u8>()),
        expires_at in any::<u64>(),
        requested in any::<u64>(),
        now in any::<u64>(),
    ) {
        let Some(q) = make_query(g_byte, "x") else {
            return Err(TestCaseError::fail("valid variable name should construct Query"));
        };
        let cap = QueryCap::issue(make_graph(g_byte), &q, Frontier(frontier_bytes), expires_at);

        prop_assert_eq!(cap.is_expired(now), now >= expires_at);
        prop_assert_eq!(cap.query_digest, q.digest());

        let att = cap.attenuate(requested);
        if requested > expires_at {
            prop_assert_eq!(
                att,
                Err(AttenuateError::LaterExpiry {
                    cap_expires_at: expires_at,
                    requested,
                })
            );
        } else {
            let Ok(narrowed) = att else {
                return Err(TestCaseError::fail("requested <= expires_at must succeed"));
            };
            prop_assert_eq!(narrowed.graph, cap.graph);
            prop_assert_eq!(narrowed.query_digest, cap.query_digest);
            prop_assert_eq!(narrowed.frontier_pin, cap.frontier_pin);
            prop_assert_eq!(narrowed.expires_at, requested);
            if cap.is_expired(now) {
                prop_assert!(narrowed.is_expired(now));
            }
        }
    }

    /// `QueryCap::id()` is deterministic and changes whenever any field
    /// (`graph`, `query_digest`, `frontier_pin`, or `expires_at`) changes.
    #[test]
    fn prop_query_cap_id_sensitive_to_every_field(
        g_byte in 0_u8..=254_u8,
        frontier_bytes in prop::array::uniform32(any::<u8>()),
        expires_at in 1_u64..=u64::MAX,
    ) {
        let Some(q1) = make_query(g_byte, "a") else {
            return Err(TestCaseError::fail("valid query a"));
        };
        let Some(q2) = make_query(g_byte, "b") else {
            return Err(TestCaseError::fail("valid query b"));
        };
        let base = QueryCap::issue(make_graph(g_byte), &q1, Frontier(frontier_bytes), expires_at);
        prop_assert_eq!(base.id(), base.id());

        let diff_graph = QueryCap::issue(
            make_graph(g_byte.wrapping_add(1)),
            &q1,
            Frontier(frontier_bytes),
            expires_at,
        );
        prop_assert_ne!(base.id(), diff_graph.id());

        let diff_query = QueryCap::issue(make_graph(g_byte), &q2, Frontier(frontier_bytes), expires_at);
        prop_assert_ne!(base.id(), diff_query.id());

        let mut flipped_frontier = frontier_bytes;
        flipped_frontier[0] ^= 0x01;
        let diff_frontier = QueryCap::issue(
            make_graph(g_byte),
            &q1,
            Frontier(flipped_frontier),
            expires_at,
        );
        prop_assert_ne!(base.id(), diff_frontier.id());

        let Ok(earlier) = base.attenuate(expires_at - 1) else {
            return Err(TestCaseError::fail("expires_at - 1 attenuation must succeed"));
        };
        prop_assert_ne!(base.id(), earlier.id());
    }

    /// `QueryPathCap` rejects empty issuance, narrows membership and expiry
    /// strictly, and rejects foreign digests or later expiries fail-closed.
    #[test]
    fn prop_query_path_cap_attenuation_and_from_cap_equivalence(
        g_byte in any::<u8>(),
        frontier_bytes in prop::array::uniform32(any::<u8>()),
        expires_at in 1_u64..=1_000_000_u64,
        narrow_delta in 0_u64..=100_u64,
    ) {
        let Some(q1) = make_query(g_byte, "s1") else {
            return Err(TestCaseError::fail("valid query s1"));
        };
        let Some(q2) = make_query(g_byte, "s2") else {
            return Err(TestCaseError::fail("valid query s2"));
        };
        let Some(q3) = make_query(g_byte, "s3") else {
            return Err(TestCaseError::fail("valid query s3"));
        };

        let empty_res = QueryPathCap::issue(
            make_graph(g_byte),
            &[],
            Frontier(frontier_bytes),
            expires_at,
        );
        prop_assert_eq!(empty_res, Err(PathIssueError::EmptyPathSet));

        let Ok(path_cap) = QueryPathCap::issue(
            make_graph(g_byte),
            &[q1.clone(), q2.clone()],
            Frontier(frontier_bytes),
            expires_at,
        ) else {
            return Err(TestCaseError::fail("non-empty path cap issuance must succeed"));
        };
        prop_assert!(path_cap.names(&q1));
        prop_assert!(path_cap.names(&q2));
        prop_assert!(!path_cap.names(&q3));

        prop_assert_eq!(
            path_cap.attenuate(&[], expires_at),
            Err(PathAttenuateError::EmptySubset)
        );
        prop_assert_eq!(
            path_cap.attenuate(&[q3.digest()], expires_at),
            Err(PathAttenuateError::NotInSet {
                digest: q3.digest(),
            })
        );
        prop_assert_eq!(
            path_cap.attenuate(&[q1.digest()], expires_at + 1),
            Err(PathAttenuateError::LaterExpiry {
                cap_expires_at: expires_at,
                requested: expires_at + 1,
            })
        );

        let target_exp = expires_at.saturating_sub(narrow_delta);
        let Ok(narrowed) = path_cap.attenuate(&[q1.digest()], target_exp) else {
            return Err(TestCaseError::fail("valid subset attenuation must succeed"));
        };
        prop_assert!(narrowed.names(&q1));
        prop_assert!(!narrowed.names(&q2));
        prop_assert_eq!(narrowed.expires_at, target_exp);

        let single = QueryCap::issue(make_graph(g_byte), &q1, Frontier(frontier_bytes), target_exp);
        prop_assert_eq!(QueryPathCap::from_cap(&single), narrowed);
    }

    /// `serve` and `serve_path` enforce strict pre-engine refusal precedence:
    /// `Expired` -> `DigestMismatch`/`DigestNotInSet` -> `FrontierMismatch`.
    #[test]
    fn prop_serve_and_serve_path_refusal_precedence(
        g_byte in any::<u8>(),
        expires_at in 1_u64..=10_000_u64,
    ) {
        let Some(q1) = make_query(g_byte, "p1") else {
            return Err(TestCaseError::fail("valid query p1"));
        };
        let Some(q2) = make_query(g_byte, "p2") else {
            return Err(TestCaseError::fail("valid query p2"));
        };
        let snapshot = Snapshot::empty();
        let profile = Profile::default();
        let real_frontier = snapshot.graph_frontier(&make_graph(g_byte));
        let mut wrong_frontier_bytes = real_frontier.0;
        wrong_frontier_bytes[0] ^= 0xff;
        let wrong_frontier = Frontier(wrong_frontier_bytes);

        let cap = QueryCap::issue(make_graph(g_byte), &q1, wrong_frontier, expires_at);
        // 1. Expired wins over digest mismatch and frontier mismatch.
        prop_assert_eq!(
            serve(&cap, &q2, &snapshot, &profile, expires_at),
            Err(ServeError::Expired)
        );
        // 2. Digest mismatch wins over frontier mismatch when unexpired.
        prop_assert_eq!(
            serve(&cap, &q2, &snapshot, &profile, expires_at - 1),
            Err(ServeError::DigestMismatch)
        );
        // 3. Frontier mismatch fires when unexpired and digest matches.
        prop_assert_eq!(
            serve(&cap, &q1, &snapshot, &profile, expires_at - 1),
            Err(ServeError::FrontierMismatch)
        );

        let path_cap = QueryPathCap::from_cap(&cap);
        prop_assert_eq!(
            serve_path(&path_cap, &q2, &snapshot, &profile, expires_at),
            Err(ServeError::Expired)
        );
        prop_assert_eq!(
            serve_path(&path_cap, &q2, &snapshot, &profile, expires_at - 1),
            Err(ServeError::DigestNotInSet)
        );
        prop_assert_eq!(
            serve_path(&path_cap, &q1, &snapshot, &profile, expires_at - 1),
            Err(ServeError::FrontierMismatch)
        );
    }
}

#[test]
fn serve_error_classes_and_display_contract() {
    assert_eq!(ServeError::Expired.class(), "cap_expired");
    assert_eq!(ServeError::DigestMismatch.class(), "cap_digest_mismatch");
    assert_eq!(ServeError::DigestNotInSet.class(), "cap_digest_not_in_set");
    assert_eq!(ServeError::FrontierMismatch.class(), "cap_frontier_mismatch");
    assert!(!format!("{}", ServeError::Expired).is_empty());
    assert!(!format!("{}", PathIssueError::EmptyPathSet).is_empty());
    assert!(!format!("{}", PathAttenuateError::EmptySubset).is_empty());
}

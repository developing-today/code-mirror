//! Property-based and contract audit tests for `id_caps::cap_profile` (`104242z`).
//!
//! Covers `CapName::parse` registry gating and ordering/hash consistency,
//! `TypedCapProfile::from_doc` / `to_doc` round-trips, fail-closed rejection of
//! `"RegistryProbe"`, `"*"`, `"<unknown>"`, and unregistered names, and profile
//! set-algebra invariants (`names`, `required_names`, `optional_names`,
//! `names_not_in`, `required_names_not_in`, and `is_subset_of`).

use std::collections::{BTreeMap, BTreeSet};

use id_caps::cap_expr::{CapExpr, CapRequirementsDoc, OptionalClause, ParamVal};
use id_caps::cap_profile::{CapName, CapProfileError, TypedCapExpr, TypedCapProfile};
use id_caps::world_caps::{PROVIDER_REGISTRY, UNKNOWN_CAP_USAGE_KEY};
use proptest::prelude::*;

fn arb_registered_cap_str() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        Just("Screen"),
        Just("Key"),
        Just("Clock"),
        Just("fs.sandbox.read"),
        Just("fs.sandbox.write"),
        Just("kv.get"),
        Just("kv.set"),
    ]
}

fn arb_param_val() -> impl Strategy<Value = ParamVal> {
    prop_oneof![
        "[a-z0-9_-]{1,8}".prop_map(ParamVal::Str),
        (-100_i64..=100_i64).prop_map(ParamVal::Int),
        any::<bool>().prop_map(ParamVal::Bool),
    ]
}

fn arb_leaf_expr() -> impl Strategy<Value = CapExpr> {
    (
        arb_registered_cap_str(),
        prop::collection::btree_map("[a-z_]{1,8}", arb_param_val(), 0..=2),
    )
        .prop_map(|(cap, params)| CapExpr::atom_with_params(cap, params))
}

fn arb_valid_expr() -> impl Strategy<Value = CapExpr> {
    prop_oneof![
        arb_leaf_expr(),
        prop::collection::vec(arb_leaf_expr(), 1..=3).prop_map(CapExpr::AllOf),
        prop::collection::vec(arb_leaf_expr(), 1..=3).prop_map(CapExpr::AnyOf),
        prop::collection::vec(arb_leaf_expr(), 1..=3).prop_map(CapExpr::Prefer),
    ]
}

fn arb_valid_doc() -> impl Strategy<Value = CapRequirementsDoc> {
    (
        arb_valid_expr(),
        prop::collection::vec((arb_valid_expr(), prop::option::of("[a-zA-Z0-9 _.-]{1,20}")), 0..=3),
    )
        .prop_map(|(required, opt_items)| CapRequirementsDoc {
            schema_version: 1,
            required,
            optional: opt_items
                .into_iter()
                .enumerate()
                .map(|(idx, (expr, degrade_note))| OptionalClause {
                    id: format!("opt-{idx}"),
                    expr,
                    degrade_note,
                })
                .collect(),
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    /// `CapName` ordering, equality, `as_str`, and `Display` agree with the
    /// underlying registered capability string.
    #[test]
    fn prop_cap_name_ordering_and_display_match_str(
        a in arb_registered_cap_str(),
        b in arb_registered_cap_str(),
    ) {
        let Ok(ca) = CapName::parse(a) else {
            return Err(TestCaseError::fail("registered cap a must parse"));
        };
        let Ok(cb) = CapName::parse(b) else {
            return Err(TestCaseError::fail("registered cap b must parse"));
        };
        prop_assert_eq!(ca.as_str(), a);
        prop_assert_eq!(ca.manifest().name, a);
        prop_assert_eq!(format!("{ca}"), a);
        prop_assert_eq!(ca == cb, a == b);
        prop_assert_eq!(ca.cmp(&cb), a.cmp(b));
    }

    /// `CapName::parse` fails closed on `"RegistryProbe"` with
    /// `TestOnlyCapability` and on `"*"`, `"<unknown>"`, and unregistered
    /// identifiers with `UnknownCapability`.
    #[test]
    fn prop_cap_name_parse_rejects_disallowed_and_unregistered(
        bad in prop_oneof![
            Just(String::from("*")),
            Just(String::from(UNKNOWN_CAP_USAGE_KEY)),
            "unregistered\\.[a-z]{3,12}",
        ],
    ) {
        prop_assert_eq!(
            CapName::parse("RegistryProbe"),
            Err(CapProfileError::TestOnlyCapability)
        );
        prop_assert_eq!(
            CapName::parse(&bad),
            Err(CapProfileError::UnknownCapability { name: bad })
        );
    }

    /// `TypedCapProfile::from_doc` and `to_doc` round-trip losslessly, and
    /// `names()` equals `required_names() ∪ optional_names()`.
    #[test]
    fn prop_typed_cap_profile_doc_roundtrip_and_name_union(
        doc in arb_valid_doc(),
    ) {
        let Ok(profile) = TypedCapProfile::from_doc(&doc) else {
            return Err(TestCaseError::fail("valid CapRequirementsDoc must convert"));
        };
        prop_assert_eq!(profile.to_doc(), doc.clone());
        prop_assert_eq!(profile.has_optional(), !profile.optional.is_empty());

        let mut union = profile.required_names();
        union.extend(profile.optional_names());
        prop_assert_eq!(profile.names(), union);

        for cap in profile.names() {
            prop_assert!(profile.contains(cap));
        }
        for clause in &profile.optional {
            prop_assert_eq!(profile.optional_clause(&clause.id), Some(clause));
        }
        prop_assert_eq!(profile.optional_clause("nonexistent-clause"), None);
    }

    /// Profile diff and subset algebra (`names_not_in`, `required_names_not_in`,
    /// `is_subset_of`) satisfy reflexivity, subset equivalence, and required-diff
    /// containment invariants.
    #[test]
    fn prop_typed_cap_profile_diff_and_subset_algebra(
        doc_a in arb_valid_doc(),
        doc_b in arb_valid_doc(),
    ) {
        let Ok(a) = TypedCapProfile::from_doc(&doc_a) else {
            return Err(TestCaseError::fail("valid doc_a must convert"));
        };
        let Ok(b) = TypedCapProfile::from_doc(&doc_b) else {
            return Err(TestCaseError::fail("valid doc_b must convert"));
        };

        prop_assert!(a.is_subset_of(&a));
        prop_assert!(a.names_not_in(&a).is_empty());
        prop_assert!(a.required_names_not_in(&a).is_empty());

        let diff_ab = a.names_not_in(&b);
        let req_diff_ab = a.required_names_not_in(&b);
        prop_assert_eq!(a.is_subset_of(&b), diff_ab.is_empty());
        prop_assert!(req_diff_ab.is_subset(&diff_ab));

        // Verify diff_ab has zero intersection with b.names().
        let b_names = b.names();
        for cap in &diff_ab {
            prop_assert!(!b_names.contains(cap));
        }
    }
}

#[test]
fn typed_cap_expr_empty_and_registry_coverage_contract() {
    let empty_all = TypedCapExpr::AllOf(Vec::new());
    let empty_nested = TypedCapExpr::AnyOf(vec![TypedCapExpr::Prefer(Vec::new())]);
    assert!(empty_all.is_empty());
    assert!(empty_nested.is_empty());
    assert!(empty_all.names().is_empty());

    let Some(screen) = PROVIDER_REGISTRY.get("Screen") else {
        assert!(false, "Screen must be in PROVIDER_REGISTRY");
        return;
    };
    let Ok(parsed_screen) = CapName::parse(screen.name) else {
        assert!(false, "CapName::parse(Screen) must succeed");
        return;
    };
    let atom = TypedCapExpr::Atom {
        cap: parsed_screen,
        params: BTreeMap::new(),
    };
    assert!(!atom.is_empty());
    assert_eq!(atom.names(), BTreeSet::from([parsed_screen]));
}

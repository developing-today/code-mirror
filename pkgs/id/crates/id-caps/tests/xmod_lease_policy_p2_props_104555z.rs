//! Pass-2 property-based tests for `id_caps::lease_policy`.
//!
//! Covers the hard local-first non-expiring ownership invariant, the
//! `OwnershipScope <-> LeaseDomain` bijection and serde representation,
//! `DomainLeasePolicy` invariant validation and atomic `set_domain_policy`
//! rejection, single-round `negotiate_for_scope` fail-closed floor and ceiling
//! clamping, `validate_batch_size` bounds, and renewal-window monotonicity.
//!
//! Refs #10049, Refs #10050, Refs #6302.

use id_caps::lease_policy::{
    DomainLeasePolicy, LeasePolicyError, LeasePolicyTable, MAX_POLICY_BATCH_SIZE,
    MAX_POLICY_RENEWAL_DELEGATION_DEPTH, MAX_POLICY_TTL_MS, NegotiatedLeaseTerms, OwnershipScope,
    PolicyViolation,
};
use id_core::jini_lease::LeaseDomain;
use proptest::prelude::*;

fn arb_local_scope() -> impl Strategy<Value = OwnershipScope> {
    prop_oneof![
        Just(OwnershipScope::LocalOwner),
        Just(OwnershipScope::LocalPetname),
    ]
}

fn arb_lease_eligible_scope() -> impl Strategy<Value = OwnershipScope> {
    prop_oneof![
        Just(OwnershipScope::DelegatedCapability),
        Just(OwnershipScope::GrantHold),
        Just(OwnershipScope::WorldSession),
        Just(OwnershipScope::WriteEpoch),
        Just(OwnershipScope::NamespaceRegistration),
    ]
}

fn arb_lease_domain() -> impl Strategy<Value = LeaseDomain> {
    prop_oneof![
        Just(LeaseDomain::Capability),
        Just(LeaseDomain::GrantHold),
        Just(LeaseDomain::WorldSession),
        Just(LeaseDomain::WriteEpoch),
        Just(LeaseDomain::NamespaceReg),
    ]
}

fn arb_valid_domain_policy() -> impl Strategy<Value = DomainLeasePolicy> {
    (2_u64..=MAX_POLICY_TTL_MS).prop_flat_map(|min_ttl_ms| {
        (
            Just(min_ttl_ms),
            min_ttl_ms..=MAX_POLICY_TTL_MS,
            1_u64..min_ttl_ms,
            0_u8..=MAX_POLICY_RENEWAL_DELEGATION_DEPTH,
            1_usize..=MAX_POLICY_BATCH_SIZE,
        )
            .prop_flat_map(
                |(min_ttl_ms, max_ttl_ms, min_renewal_margin_ms, depth, max_batch_size)| {
                    (min_ttl_ms..=max_ttl_ms).prop_map(move |default_ttl_ms| DomainLeasePolicy {
                        min_ttl_ms,
                        default_ttl_ms,
                        max_ttl_ms,
                        min_renewal_margin_ms,
                        max_renewal_delegation_depth: depth,
                        max_batch_size,
                    })
                },
            )
    })
}

proptest! {
    #[test]
    fn prop_local_ownership_scopes_always_fail_closed_first(
        scope in arb_local_scope(),
        requested_ttl_ms in prop_oneof![
            Just(None),
            Just(Some(0_u64)),
            Just(Some(1_u64)),
            Just(Some(u64::MAX)),
            any::<u64>().prop_map(Some),
        ],
        renewable in any::<bool>(),
        batch_len in prop_oneof![
            Just(0_usize),
            Just(1_usize),
            Just(usize::MAX),
            any::<usize>(),
        ],
    ) {
        // Even with a corrupted policy table, local ownership scopes must fail closed
        // FIRST with LocalOwnershipCannotExpire before any table validation runs.
        let mut table = LeasePolicyTable::default_policy();
        table.capability.min_ttl_ms = 0;

        let expected = LeasePolicyError::LocalOwnershipCannotExpire { scope };
        prop_assert_eq!(scope.require_lease_domain(), Err(expected.clone()));
        prop_assert_eq!(table.policy_for_scope(scope), Err(expected.clone()));
        prop_assert_eq!(table.validate_batch_size(scope, batch_len), Err(expected.clone()));
        prop_assert_eq!(
            table.negotiate_for_scope(scope, requested_ttl_ms, renewable),
            Err(expected.clone())
        );
        prop_assert_eq!(expected.code(), "local_ownership_cannot_expire");
    }

    #[test]
    fn prop_ownership_scope_lease_domain_bijection_and_serde(
        idx in 0_usize..OwnershipScope::ALL.len(),
    ) {
        let scope = OwnershipScope::ALL[idx];
        prop_assert_eq!(scope.is_local_non_expiring(), !scope.is_lease_eligible());
        prop_assert_eq!(scope.lease_domain().is_some(), scope.is_lease_eligible());

        if let Some(domain) = scope.lease_domain() {
            prop_assert_eq!(OwnershipScope::from_lease_domain(domain), scope);
            prop_assert_eq!(scope.require_lease_domain(), Ok(domain));
        } else {
            prop_assert_eq!(
                scope.require_lease_domain(),
                Err(LeasePolicyError::LocalOwnershipCannotExpire { scope })
            );
        }

        prop_assert_eq!(format!("{scope}"), scope.as_str());
        let Ok(json) = serde_json::to_string(&scope) else {
            return Err(TestCaseError::fail("failed to serialize OwnershipScope"));
        };
        prop_assert_eq!(json.as_str(), format!("\"{}\"", scope.as_str()).as_str());
        let Ok(decoded) = serde_json::from_str::<OwnershipScope>(&json) else {
            return Err(TestCaseError::fail("failed to deserialize OwnershipScope"));
        };
        prop_assert_eq!(decoded, scope);
    }

    #[test]
    fn prop_valid_domain_policy_roundtrip_and_set_domain_policy(
        domain in arb_lease_domain(),
        policy in arb_valid_domain_policy(),
    ) {
        prop_assert_eq!(policy.validate(domain), Ok(()));
        prop_assert_eq!(
            policy.allows_renewal_delegation(),
            policy.max_renewal_delegation_depth > 0
        );

        let mut table = LeasePolicyTable::default_policy();
        prop_assert_eq!(table.set_domain_policy(domain, policy), Ok(()));
        prop_assert_eq!(*table.policy_for_domain(domain), policy);
        prop_assert_eq!(table.validate(), Ok(()));

        let Ok(json) = serde_json::to_string(&policy) else {
            return Err(TestCaseError::fail("failed to serialize DomainLeasePolicy"));
        };
        let Ok(decoded) = serde_json::from_str::<DomainLeasePolicy>(&json) else {
            return Err(TestCaseError::fail("failed to deserialize DomainLeasePolicy"));
        };
        prop_assert_eq!(decoded, policy);

        let Ok(mut val) = serde_json::to_value(policy) else {
            return Err(TestCaseError::fail("failed to convert DomainLeasePolicy to Value"));
        };
        if let Some(obj) = val.as_object_mut() {
            obj.insert(String::from("unexpected_extra_field"), serde_json::json!(true));
        }
        prop_assert!(serde_json::from_value::<DomainLeasePolicy>(val).is_err());
    }

    #[test]
    fn prop_invalid_domain_policy_rejected_atomically_without_mutation(
        domain in arb_lease_domain(),
        base in arb_valid_domain_policy(),
        kind in 0_u8..6_u8,
        extra in 1_u64..=1_000_000_u64,
    ) {
        let mut table = LeasePolicyTable::default_policy();
        let original = *table.policy_for_domain(domain);

        let (bad, expected_violation) = match kind {
            0 => {
                let mut p = base;
                p.min_ttl_ms = 0;
                (p, PolicyViolation::ZeroMinTtl)
            }
            1 => {
                let mut p = base;
                p.max_ttl_ms = MAX_POLICY_TTL_MS.saturating_add(extra);
                (
                    p,
                    PolicyViolation::MaxTtlExceedsCeiling {
                        max_ttl_ms: p.max_ttl_ms,
                        ceiling_ms: MAX_POLICY_TTL_MS,
                    },
                )
            }
            2 => {
                let mut p = base;
                p.min_renewal_margin_ms = 0;
                (p, PolicyViolation::ZeroRenewalMargin)
            }
            3 => {
                let mut p = base;
                let depth = MAX_POLICY_RENEWAL_DELEGATION_DEPTH
                    .saturating_add(u8::try_from(extra).unwrap_or(1).max(1));
                p.max_renewal_delegation_depth = depth;
                (
                    p,
                    PolicyViolation::DelegationDepthExceedsCeiling {
                        depth,
                        ceiling: MAX_POLICY_RENEWAL_DELEGATION_DEPTH,
                    },
                )
            }
            4 => {
                let mut p = base;
                p.max_batch_size = 0;
                (p, PolicyViolation::ZeroBatchSize)
            }
            _ => {
                let mut p = base;
                let delta = usize::try_from(extra % 1_024).unwrap_or(1).max(1);
                let bad_batch = MAX_POLICY_BATCH_SIZE.saturating_add(delta);
                p.max_batch_size = bad_batch;
                (
                    p,
                    PolicyViolation::BatchSizeExceedsCeiling {
                        max_batch_size: bad_batch,
                        ceiling: MAX_POLICY_BATCH_SIZE,
                    },
                )
            }
        };

        let res = table.set_domain_policy(domain, bad);
        let expected_err = LeasePolicyError::InvalidPolicy {
            domain,
            violation: expected_violation,
        };
        prop_assert_eq!(res, Err(expected_err.clone()));
        prop_assert_eq!(expected_err.code(), "invalid_policy");
        prop_assert_eq!(*table.policy_for_domain(domain), original);
        prop_assert_eq!(table.validate(), Ok(()));
    }

    #[test]
    fn prop_negotiate_for_scope_clamping_and_fail_closed_floor(
        scope in arb_lease_eligible_scope(),
        policy in arb_valid_domain_policy(),
        requested_ttl_ms in prop_oneof![
            Just(None),
            Just(Some(0_u64)),
            Just(Some(1_u64)),
            Just(Some(u64::MAX)),
            any::<u64>().prop_map(Some),
        ],
        renewable in any::<bool>(),
    ) {
        let Ok(domain) = scope.require_lease_domain() else {
            return Err(TestCaseError::fail("lease-eligible scope must map to LeaseDomain"));
        };
        let mut table = LeasePolicyTable::default_policy();
        prop_assert_eq!(table.set_domain_policy(domain, policy), Ok(()));

        let res = table.negotiate_for_scope(scope, requested_ttl_ms, renewable);
        match requested_ttl_ms {
            None => {
                let expected = NegotiatedLeaseTerms {
                    scope,
                    domain,
                    granted_ttl_ms: policy.default_ttl_ms,
                    renewable,
                    max_renew_ttl_ms: if renewable { policy.max_ttl_ms } else { 0 },
                    recommended_renew_after_ms: policy
                        .recommended_renew_after_ms(policy.default_ttl_ms),
                };
                prop_assert_eq!(res, Ok(expected));
            }
            Some(0) => {
                prop_assert_eq!(res, Err(LeasePolicyError::ZeroRequestedTtl));
            }
            Some(req) if req < policy.min_ttl_ms => {
                prop_assert_eq!(
                    res,
                    Err(LeasePolicyError::RequestedTtlBelowMin {
                        domain,
                        requested_ttl_ms: req,
                        min_ttl_ms: policy.min_ttl_ms,
                    })
                );
            }
            Some(req) => {
                let granted = req.min(policy.max_ttl_ms);
                let Ok(terms) = res else {
                    return Err(TestCaseError::fail("expected Ok(NegotiatedLeaseTerms)"));
                };
                prop_assert_eq!(terms.scope, scope);
                prop_assert_eq!(terms.domain, domain);
                prop_assert_eq!(terms.granted_ttl_ms, granted);
                prop_assert!(terms.granted_ttl_ms >= policy.min_ttl_ms);
                prop_assert!(terms.granted_ttl_ms <= policy.max_ttl_ms);
                prop_assert_eq!(terms.renewable, renewable);
                prop_assert_eq!(
                    terms.max_renew_ttl_ms,
                    if renewable { policy.max_ttl_ms } else { 0 }
                );
                prop_assert_eq!(
                    terms.recommended_renew_after_ms,
                    granted.saturating_sub(policy.min_renewal_margin_ms)
                );
                prop_assert!(terms.recommended_renew_after_ms > 0);
            }
        }
    }

    #[test]
    fn prop_validate_batch_size_boundaries(
        scope in arb_lease_eligible_scope(),
        policy in arb_valid_domain_policy(),
        batch_len in 0_usize..=(MAX_POLICY_BATCH_SIZE + 64),
    ) {
        let Ok(domain) = scope.require_lease_domain() else {
            return Err(TestCaseError::fail("lease-eligible scope must map to LeaseDomain"));
        };
        let mut table = LeasePolicyTable::default_policy();
        prop_assert_eq!(table.set_domain_policy(domain, policy), Ok(()));

        let res = table.validate_batch_size(scope, batch_len);
        if (1..=policy.max_batch_size).contains(&batch_len) {
            prop_assert_eq!(res, Ok(()));
        } else {
            let expected = LeasePolicyError::BatchSizeOutOfBounds {
                domain,
                batch_len,
                max_batch_size: policy.max_batch_size,
            };
            prop_assert_eq!(res, Err(expected.clone()));
            prop_assert_eq!(expected.code(), "batch_size_out_of_bounds");
        }
    }

    #[test]
    fn prop_renewal_window_monotonicity_and_saturating_offset(
        policy in arb_valid_domain_policy(),
        granted_ttl_ms in any::<u64>(),
        r_a in any::<u64>(),
        r_b in any::<u64>(),
    ) {
        let (r_lo, r_hi) = if r_a <= r_b { (r_a, r_b) } else { (r_b, r_a) };
        prop_assert_eq!(
            policy.recommended_renew_after_ms(granted_ttl_ms),
            granted_ttl_ms.saturating_sub(policy.min_renewal_margin_ms)
        );
        if policy.is_within_renewal_window(r_hi) {
            prop_assert!(policy.is_within_renewal_window(r_lo));
        }
        prop_assert!(policy.is_within_renewal_window(policy.min_renewal_margin_ms));
        prop_assert!(!policy.is_within_renewal_window(policy.min_renewal_margin_ms + 1));
    }
}

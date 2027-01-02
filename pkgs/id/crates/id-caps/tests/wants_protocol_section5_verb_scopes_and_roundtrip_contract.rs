//! Contract tests for `WANTS_PROTOCOL.md` §5 (`Admission locks` — `Verb::ALL`,
//! `Verb::name()`, `Verb::from_name()`, `Display`, and `Verb::scope()`):
//! - `Verb::ALL` lists the 5 verbs in order: `enter`, `use`, `speak`, `build`, `delegate`
//! - Each verb narrows its documented `WorldScopes` flag (`JOIN`, `INPUT`, `CHAT`,
//!   `BUILDER`, `DELEGATE`)
//! - `Verb::from_name` round-trips every `Verb::ALL` entry and rejects unknown names
//!
//! Refs #2341, #31813.

use id_caps::WorldScopes;
use id_caps::admission_lock::Verb;

#[test]
fn admission_lock_verbs_roundtrip_and_map_to_expected_world_scopes() {
    let expected = [
        (Verb::Enter, "enter", WorldScopes::JOIN),
        (Verb::Use, "use", WorldScopes::INPUT),
        (Verb::Speak, "speak", WorldScopes::CHAT),
        (Verb::Build, "build", WorldScopes::BUILDER),
        (Verb::Delegate, "delegate", WorldScopes::DELEGATE),
    ];

    assert_eq!(Verb::ALL.len(), expected.len());
    for (actual, (verb, name, scope)) in Verb::ALL.into_iter().zip(expected) {
        assert_eq!(actual, verb);
        assert_eq!(actual.name(), name);
        assert_eq!(actual.to_string(), name);
        assert_eq!(Verb::from_name(name), Some(verb));
        assert_eq!(actual.scope(), scope);
    }

    assert_eq!(Verb::from_name(""), None);
    assert_eq!(Verb::from_name("ENTER"), None);
    assert_eq!(Verb::from_name("admin"), None);
}

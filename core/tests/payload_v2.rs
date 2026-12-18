use std::collections::BTreeMap;

use linkee_vault_core::payload::{
    Field, SecretPayload, default_env_name, migrate_secret_payload, validate_secret_payload,
};

fn field(id: &str, key: &str, env: &str) -> Field {
    Field {
        field_id: Some(id.into()),
        key: key.into(),
        value: "test-value".into(),
        env: Some(env.into()),
        hidden: true,
        extra: BTreeMap::new(),
    }
}

fn payload(fields: Vec<Field>) -> SecretPayload {
    SecretPayload {
        schema_version: 2,
        username: None,
        password: None,
        fields,
        notes: None,
        extra: BTreeMap::new(),
    }
}

#[test]
fn default_env_is_predictable_and_safe() {
    assert_eq!(default_env_name("ak"), "AK");
    assert_eq!(default_env_name("access-key.id"), "ACCESS_KEY_ID");
    assert_eq!(default_env_name("1st-key"), "LKV_1ST_KEY");
    assert_eq!(default_env_name("中文"), "LKV_FIELD");
}

#[test]
fn valid_aliyun_group_is_accepted() {
    let value = payload(vec![
        field(&"a".repeat(32), "ak", "ALIBABA_CLOUD_ACCESS_KEY_ID"),
        field(&"b".repeat(32), "sk", "ALIBABA_CLOUD_ACCESS_KEY_SECRET"),
    ]);
    validate_secret_payload(&value).unwrap();
}

#[test]
fn duplicate_folded_key_is_rejected() {
    let value = payload(vec![
        field(&"a".repeat(32), "ak", "AK"),
        field(&"b".repeat(32), "AK", "SK"),
    ]);
    assert!(validate_secret_payload(&value).is_err());
}

#[test]
fn duplicate_or_reserved_env_is_rejected() {
    for envs in [
        ("AK", "AK"),
        ("LKV_ITEM", "SK"),
        ("LKV_USERNAME", "SK"),
        ("LKV_PASSWORD", "SK"),
    ] {
        let value = payload(vec![
            field(&"a".repeat(32), "ak", envs.0),
            field(&"b".repeat(32), "sk", envs.1),
        ]);
        assert!(
            validate_secret_payload(&value).is_err(),
            "accepted {envs:?}"
        );
    }
}

#[test]
fn invalid_field_id_key_and_env_are_rejected() {
    let invalid = [
        payload(vec![field("short", "ak", "AK")]),
        payload(vec![field(&"a".repeat(32), "", "AK")]),
        payload(vec![field(&"a".repeat(32), &"x".repeat(65), "AK")]),
        payload(vec![field(&"a".repeat(32), "ak", "ak")]),
        payload(vec![field(&"a".repeat(32), "ak", "1AK")]),
        payload(vec![field(&"a".repeat(32), "ak", "A-B")]),
        payload(vec![field(&"a".repeat(32), "ak", &"A".repeat(129))]),
        payload(vec![field(&"a".repeat(32), "a\nb", "AK")]),
    ];
    for value in invalid {
        assert!(validate_secret_payload(&value).is_err());
    }
}

#[test]
fn migration_backfills_id_and_env_then_validates() {
    let mut value = payload(vec![field(&"a".repeat(32), "access-key", "AK")]);
    value.schema_version = 1;
    value.fields[0].field_id = None;
    value.fields[0].env = None;
    let migrated = migrate_secret_payload(&value).unwrap();
    assert_eq!(migrated.fields[0].env.as_deref(), Some("ACCESS_KEY"));
    validate_secret_payload(&migrated).unwrap();
}

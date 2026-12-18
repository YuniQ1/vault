use std::collections::BTreeMap;

use ciborium::value::Value;
use linkee_vault_core::payload::{
    Field, SUPPORTED_SECRET_SCHEMA_VERSION, SecretPayload, ensure_supported_secret_payload,
    migrate_secret_payload,
};

fn legacy_payload() -> SecretPayload {
    SecretPayload {
        schema_version: 1,
        username: Some("legacy-user".into()),
        password: Some("legacy-password".into()),
        fields: vec![Field {
            field_id: None,
            key: "ak".into(),
            value: "test-ak".into(),
            env: None,
            hidden: true,
            extra: BTreeMap::new(),
        }],
        notes: Some("legacy-note".into()),
        extra: BTreeMap::new(),
    }
}

#[test]
fn legacy_payload_migrates_once_without_losing_content() {
    let legacy = legacy_payload();
    let migrated = migrate_secret_payload(&legacy).unwrap();
    assert_eq!(migrated.schema_version, SUPPORTED_SECRET_SCHEMA_VERSION);
    assert_eq!(migrated.username, legacy.username);
    assert_eq!(migrated.password, legacy.password);
    assert_eq!(migrated.notes, legacy.notes);
    assert_eq!(migrated.fields[0].value, "test-ak");
    assert_eq!(migrated.fields[0].env.as_deref(), Some("AK"));
    assert_eq!(migrated.fields[0].field_id.as_deref().unwrap().len(), 32);

    let again = migrate_secret_payload(&migrated).unwrap();
    assert_eq!(again.fields[0].field_id, migrated.fields[0].field_id);
    assert_eq!(again.fields[0].env, migrated.fields[0].env);
}

#[test]
fn unknown_payload_and_field_extensions_survive_roundtrip() {
    let mut payload = legacy_payload();
    payload
        .extra
        .insert("future_payload".into(), Value::Text("keep-me".into()));
    payload.fields[0]
        .extra
        .insert("future_field".into(), Value::Integer(42.into()));

    let mut bytes = Vec::new();
    ciborium::into_writer(&payload, &mut bytes).unwrap();
    let decoded: SecretPayload = ciborium::from_reader(bytes.as_slice()).unwrap();
    assert_eq!(
        decoded.extra.get("future_payload"),
        Some(&Value::Text("keep-me".into()))
    );
    assert_eq!(
        decoded.fields[0].extra.get("future_field"),
        Some(&Value::Integer(42.into()))
    );

    let mut second = Vec::new();
    ciborium::into_writer(&decoded, &mut second).unwrap();
    let reparsed: SecretPayload = ciborium::from_reader(second.as_slice()).unwrap();
    assert_eq!(reparsed.extra, decoded.extra);
    assert_eq!(reparsed.fields[0].extra, decoded.fields[0].extra);
}

#[test]
fn newer_schema_is_preserved_but_not_writable() {
    let mut payload = legacy_payload();
    payload.schema_version = SUPPORTED_SECRET_SCHEMA_VERSION + 1;
    assert!(ensure_supported_secret_payload(&payload).is_err());
    assert!(migrate_secret_payload(&payload).is_err());
}

use std::collections::BTreeMap;

use linkee_vault_core::merge::{MergeConflictKind, merge_payloads};
use linkee_vault_core::payload::{Field, MetaPayload, SecretPayload};

fn field(id: &str, key: &str, value: &str, env: &str) -> Field {
    Field {
        field_id: Some(id.into()),
        key: key.into(),
        value: value.into(),
        env: Some(env.into()),
        hidden: true,
        extra: BTreeMap::new(),
    }
}

fn meta(title: &str) -> MetaPayload {
    MetaPayload {
        item_type: "api_key".into(),
        title: title.into(),
        tags: vec!["base".into()],
        urls: vec![],
        note_hint: None,
        conflict_of: None,
        agent_scope: Some("allowed".into()),
    }
}

fn secret(fields: Vec<Field>) -> SecretPayload {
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
fn different_fields_merge_automatically() {
    let base = secret(vec![field("a".repeat(32).as_str(), "ak", "base-ak", "AK")]);
    let local = secret(vec![
        field("a".repeat(32).as_str(), "ak", "local-ak", "AK"),
        field("b".repeat(32).as_str(), "sk", "local-sk", "SK"),
    ]);
    let remote = secret(vec![field("a".repeat(32).as_str(), "ak", "base-ak", "AK")]);
    let mut remote = remote;
    remote.notes = Some("remote-note".into());
    let out = merge_payloads(
        Some((&meta("x"), &base)),
        (&meta("x"), &local),
        (&meta("x"), &remote),
    )
    .unwrap();
    assert!(out.conflicts.is_empty());
    assert_eq!(out.secret.fields.len(), 2);
    assert_eq!(out.secret.fields[0].value, "local-ak");
    assert_eq!(out.secret.notes.as_deref(), Some("remote-note"));
}

#[test]
fn same_field_same_value_deduplicates_but_different_value_conflicts() {
    let base = secret(vec![field("a".repeat(32).as_str(), "ak", "base", "AK")]);
    let local = secret(vec![field("a".repeat(32).as_str(), "ak", "local", "AK")]);
    let remote = secret(vec![field("a".repeat(32).as_str(), "ak", "remote", "AK")]);
    let out = merge_payloads(
        Some((&meta("x"), &base)),
        (&meta("x"), &local),
        (&meta("x"), &remote),
    )
    .unwrap();
    assert_eq!(out.conflicts.len(), 1);
    assert_eq!(out.conflicts[0].kind, MergeConflictKind::ValueConflict);
    assert_eq!(
        out.conflicts[0].local_field.as_ref().unwrap().value,
        "local"
    );
    assert_eq!(
        out.conflicts[0].remote_field.as_ref().unwrap().value,
        "remote"
    );

    let same = merge_payloads(
        Some((&meta("x"), &base)),
        (&meta("x"), &local),
        (&meta("x"), &local),
    )
    .unwrap();
    assert!(same.conflicts.is_empty());
}

#[test]
fn delete_versus_edit_is_never_silent() {
    let base = secret(vec![field("a".repeat(32).as_str(), "ak", "base", "AK")]);
    let local = secret(vec![]);
    let remote = secret(vec![field("a".repeat(32).as_str(), "ak", "remote", "AK")]);
    let out = merge_payloads(
        Some((&meta("x"), &base)),
        (&meta("x"), &local),
        (&meta("x"), &remote),
    )
    .unwrap();
    assert_eq!(out.conflicts.len(), 1);
    assert_eq!(out.conflicts[0].kind, MergeConflictKind::DeleteEdit);
}

#[test]
fn no_base_is_conservative_and_tags_use_three_way_set_merge() {
    let local_secret = secret(vec![field("a".repeat(32).as_str(), "ak", "local", "AK")]);
    let remote_secret = secret(vec![field("a".repeat(32).as_str(), "ak", "remote", "AK")]);
    let mut local_meta = meta("x");
    let mut remote_meta = meta("x");
    local_meta.tags = vec!["base".into(), "local".into()];
    remote_meta.tags = vec!["base".into(), "remote".into()];
    let out = merge_payloads(
        None,
        (&local_meta, &local_secret),
        (&remote_meta, &remote_secret),
    );
    assert!(out.is_err() || !out.unwrap().conflicts.is_empty());

    let out = merge_payloads(
        None,
        (&local_meta, &secret(vec![])),
        (&remote_meta, &secret(vec![])),
    )
    .unwrap();
    assert!(out.conflicts.is_empty());
    assert_eq!(out.meta.tags, vec!["base", "local", "remote"]);
}

#[test]
fn legacy_fields_align_by_key_before_migration() {
    let mut local = secret(vec![field("a".repeat(32).as_str(), "ak", "local", "AK")]);
    let mut remote = secret(vec![field("b".repeat(32).as_str(), "ak", "local", "AK")]);
    local.schema_version = 1;
    remote.schema_version = 1;
    local.fields[0].field_id = None;
    remote.fields[0].field_id = None;
    let out = merge_payloads(None, (&meta("x"), &local), (&meta("x"), &remote)).unwrap();
    assert!(out.conflicts.is_empty());
    assert_eq!(out.secret.fields[0].value, "local");
    assert!(out.secret.fields[0].field_id.is_some());
}

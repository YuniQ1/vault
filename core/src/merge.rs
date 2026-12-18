//! 客户端三方字段合并。输入已解密的 base/local/remote，不依赖设备时钟。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use ciborium::value::Value;
use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::payload::{
    Field, MetaPayload, SecretPayload, migrate_secret_payload, validate_secret_payload,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MergeConflictKind {
    ValueConflict,
    DeleteEdit,
    SchemaUnsupported,
}

/// 冲突候选只存在解锁后的内存/本地加密容器；Debug 自动省略值，避免误写日志。
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct MergeConflict {
    pub selector: String,
    pub kind: MergeConflictKind,
    pub base_text: Option<String>,
    pub local_text: Option<String>,
    pub remote_text: Option<String>,
    pub base_field: Option<Field>,
    pub local_field: Option<Field>,
    pub remote_field: Option<Field>,
}

impl MergeConflict {
    fn text(
        selector: &str,
        base: Option<String>,
        local: Option<String>,
        remote: Option<String>,
    ) -> Self {
        let kind = if local.is_none() || remote.is_none() {
            MergeConflictKind::DeleteEdit
        } else {
            MergeConflictKind::ValueConflict
        };
        Self {
            selector: selector.into(),
            kind,
            base_text: base,
            local_text: local,
            remote_text: remote,
            base_field: None,
            local_field: None,
            remote_field: None,
        }
    }

    fn field(
        selector: String,
        base: Option<Field>,
        local: Option<Field>,
        remote: Option<Field>,
    ) -> Self {
        let kind = if local.is_none() || remote.is_none() {
            MergeConflictKind::DeleteEdit
        } else {
            MergeConflictKind::ValueConflict
        };
        Self {
            selector,
            kind,
            base_text: None,
            local_text: None,
            remote_text: None,
            base_field: base,
            local_field: local,
            remote_field: remote,
        }
    }

    fn opaque(selector: String, kind: MergeConflictKind) -> Self {
        Self {
            selector,
            kind,
            base_text: None,
            local_text: None,
            remote_text: None,
            base_field: None,
            local_field: None,
            remote_field: None,
        }
    }
}

impl fmt::Debug for MergeConflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MergeConflict")
            .field("selector", &self.selector)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct MergeOutcome {
    pub meta: MetaPayload,
    pub secret: SecretPayload,
    pub conflicts: Vec<MergeConflict>,
}

enum ThreeWay<T> {
    Auto(T),
    Conflict {
        base: Option<T>,
        local: T,
        remote: T,
    },
}

fn three_way<T: Clone + PartialEq>(base: Option<T>, local: T, remote: T) -> ThreeWay<T> {
    if local == remote {
        return ThreeWay::Auto(local);
    }
    if let Some(base) = base {
        if local == base {
            return ThreeWay::Auto(remote);
        }
        if remote == base {
            return ThreeWay::Auto(local);
        }
        ThreeWay::Conflict {
            base: Some(base),
            local,
            remote,
        }
    } else {
        ThreeWay::Conflict {
            base: None,
            local,
            remote,
        }
    }
}

fn merge_string(
    base: Option<String>,
    local: String,
    remote: String,
    selector: &str,
    conflicts: &mut Vec<MergeConflict>,
) -> String {
    match three_way(base, local, remote) {
        ThreeWay::Auto(value) => value,
        ThreeWay::Conflict {
            base,
            local,
            remote,
        } => {
            conflicts.push(MergeConflict::text(
                selector,
                base,
                Some(local.clone()),
                Some(remote),
            ));
            local
        }
    }
}

fn merge_optional_string(
    base: Option<Option<String>>,
    local: Option<String>,
    remote: Option<String>,
    selector: &str,
    conflicts: &mut Vec<MergeConflict>,
) -> Option<String> {
    match three_way(base, local, remote) {
        ThreeWay::Auto(value) => value,
        ThreeWay::Conflict {
            base,
            local,
            remote,
        } => {
            let base = base.flatten();
            conflicts.push(MergeConflict::text(selector, base, local.clone(), remote));
            local
        }
    }
}

fn merge_set(base: Option<&Vec<String>>, local: &[String], remote: &[String]) -> Vec<String> {
    let local_set: BTreeSet<String> = local.iter().cloned().collect();
    let remote_set: BTreeSet<String> = remote.iter().cloned().collect();
    let base_set: BTreeSet<String> = base
        .map(|v| v.iter().cloned().collect())
        .unwrap_or_default();
    let mut out = BTreeSet::new();
    if base.is_some() {
        out.extend(local_set.intersection(&remote_set).cloned());
        out.extend(local_set.difference(&base_set).cloned());
        out.extend(remote_set.difference(&base_set).cloned());
    } else {
        out.extend(local_set);
        out.extend(remote_set);
    }
    out.into_iter().collect()
}

fn field_identity(field: &Field) -> String {
    field
        .field_id
        .clone()
        .unwrap_or_else(|| format!("key:{}", field.key.to_lowercase()))
}

fn field_map(fields: &[Field]) -> BTreeMap<String, Field> {
    fields
        .iter()
        .cloned()
        .map(|f| (field_identity(&f), f))
        .collect()
}

fn merge_fields(
    base: Option<&SecretPayload>,
    local: &SecretPayload,
    remote: &SecretPayload,
    conflicts: &mut Vec<MergeConflict>,
) -> Vec<Field> {
    let base_map = base.map(|b| field_map(&b.fields));
    let local_map = field_map(&local.fields);
    let remote_map = field_map(&remote.fields);
    let ids: BTreeSet<String> = base_map
        .iter()
        .flat_map(|m| m.keys().cloned())
        .chain(local_map.keys().cloned())
        .chain(remote_map.keys().cloned())
        .collect();
    let mut out = Vec::new();
    for id in ids {
        let b = base_map.as_ref().map(|m| m.get(&id).cloned());
        let l = local_map.get(&id).cloned();
        let r = remote_map.get(&id).cloned();
        match three_way(b, l, r) {
            ThreeWay::Auto(value) => {
                if let Some(field) = value {
                    out.push(field);
                }
            }
            ThreeWay::Conflict {
                base,
                local,
                remote,
            } => {
                let base = base.flatten();
                conflicts.push(MergeConflict::field(id, base, local.clone(), remote));
                if let Some(field) = local {
                    out.push(field);
                }
            }
        }
    }
    out.sort_by(|a, b| field_identity(a).cmp(&field_identity(b)));
    out
}

fn merge_extras(
    base: Option<&BTreeMap<String, Value>>,
    local: &BTreeMap<String, Value>,
    remote: &BTreeMap<String, Value>,
    prefix: &str,
    conflicts: &mut Vec<MergeConflict>,
) -> BTreeMap<String, Value> {
    let keys: BTreeSet<String> = base
        .into_iter()
        .flat_map(|m| m.keys().cloned())
        .chain(local.keys().cloned())
        .chain(remote.keys().cloned())
        .collect();
    let mut out = BTreeMap::new();
    for key in keys {
        let b = base.map(|m| m.get(&key).cloned());
        let l = local.get(&key).cloned();
        let r = remote.get(&key).cloned();
        match three_way(b, l, r) {
            ThreeWay::Auto(value) => {
                if let Some(value) = value {
                    out.insert(key, value);
                }
            }
            ThreeWay::Conflict { local, .. } => {
                conflicts.push(MergeConflict::opaque(
                    format!("{prefix}{key}"),
                    MergeConflictKind::ValueConflict,
                ));
                if let Some(value) = local {
                    out.insert(key, value);
                }
            }
        }
    }
    out
}

/// 合并一条目的 meta/secret。冲突时返回值以 local 为草稿，调用方不得直接推送。
pub fn merge_payloads(
    base: Option<(&MetaPayload, &SecretPayload)>,
    local: (&MetaPayload, &SecretPayload),
    remote: (&MetaPayload, &SecretPayload),
) -> Result<MergeOutcome> {
    let (local_meta, local_secret) = local;
    let (remote_meta, remote_secret) = remote;
    let mut conflicts = Vec::new();
    let mut meta = local_meta.clone();
    meta.item_type = merge_string(
        base.map(|(m, _)| m.item_type.clone()),
        local_meta.item_type.clone(),
        remote_meta.item_type.clone(),
        "meta:type",
        &mut conflicts,
    );
    meta.title = merge_string(
        base.map(|(m, _)| m.title.clone()),
        local_meta.title.clone(),
        remote_meta.title.clone(),
        "meta:title",
        &mut conflicts,
    );
    meta.agent_scope = merge_optional_string(
        base.map(|(m, _)| m.agent_scope.clone()),
        local_meta.agent_scope.clone(),
        remote_meta.agent_scope.clone(),
        "meta:agent_scope",
        &mut conflicts,
    );
    meta.note_hint = merge_optional_string(
        base.map(|(m, _)| m.note_hint.clone()),
        local_meta.note_hint.clone(),
        remote_meta.note_hint.clone(),
        "meta:note_hint",
        &mut conflicts,
    );
    meta.conflict_of = None;
    meta.tags = merge_set(
        base.map(|(m, _)| &m.tags),
        &local_meta.tags,
        &remote_meta.tags,
    );
    meta.urls = merge_set(
        base.map(|(m, _)| &m.urls),
        &local_meta.urls,
        &remote_meta.urls,
    );

    let mut secret = local_secret.clone();
    secret.schema_version = 2;
    secret.username = merge_optional_string(
        base.map(|(_, s)| s.username.clone()),
        local_secret.username.clone(),
        remote_secret.username.clone(),
        "@username",
        &mut conflicts,
    );
    secret.password = merge_optional_string(
        base.map(|(_, s)| s.password.clone()),
        local_secret.password.clone(),
        remote_secret.password.clone(),
        "@password",
        &mut conflicts,
    );
    secret.notes = merge_optional_string(
        base.map(|(_, s)| s.notes.clone()),
        local_secret.notes.clone(),
        remote_secret.notes.clone(),
        "@notes",
        &mut conflicts,
    );
    secret.fields = merge_fields(
        base.map(|(_, s)| s),
        local_secret,
        remote_secret,
        &mut conflicts,
    );
    secret.extra = merge_extras(
        base.map(|(_, s)| &s.extra),
        &local_secret.extra,
        &remote_secret.extra,
        "extra:",
        &mut conflicts,
    );
    secret = migrate_secret_payload(&secret)?;
    if validate_secret_payload(&secret).is_err() {
        conflicts.push(MergeConflict::opaque(
            "__validation__".into(),
            MergeConflictKind::ValueConflict,
        ));
    }
    Ok(MergeOutcome {
        meta,
        secret,
        conflicts,
    })
}

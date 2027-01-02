//! Items and folders as the provider stores them. Everything here works on ciphertext
//! and on public properties, and never opens one.
use chrono::DateTime;
use serde_json::{Map, Number, Value, json};
use sha2::{Digest as _, Sha256};

use crate::history;

pub type Record = Map<String, Value>;

/// Each item type, beginning with 1, has a property of its own for its content.
pub const KINDS: [&str; 8] = [
    "login",
    "secureNote",
    "card",
    "identity",
    "sshKey",
    "bankAccount",
    "driversLicense",
    "passport",
];

/// The provider computes these values for each reader. They are not content
/// of the item, and a request cannot set them.
const DERIVED: [&str; 5] = [
    "collectionIds",
    "edit",
    "organizationUseTotp",
    "permissions",
    "viewPassword",
];

fn kind(item: &Record) -> Option<&'static str> {
    let index = item.get("type")?.as_u64()?.checked_sub(1)?;
    KINDS.get(usize::try_from(index).ok()?).copied()
}

fn is_empty(value: &Value) -> bool {
    value.is_null() || value.as_array().is_some_and(Vec::is_empty)
}

/// The milliseconds of a date with seconds and a zone, such as
/// `2024-01-02T03:04:05.67Z`.
pub fn instant(text: &str) -> Option<i64> {
    let digits = |range: std::ops::Range<usize>| {
        text.as_bytes()
            .get(range)
            .is_some_and(|part| part.iter().all(u8::is_ascii_digit))
    };
    let (_, after) = text.split_at_checked(19)?;
    let zone = after.strip_prefix('.').map_or(after, |fraction| {
        fraction.trim_start_matches(|c: char| c.is_ascii_digit())
    });
    // A point needs one to nine digits after it.
    let fraction = after.len() - zone.len();
    if !(digits(0..4) && digits(5..7) && digits(8..10) && text.get(10..11) == Some("T"))
        || text.get(17..18) > Some("5")
        || !(fraction == 0 || (2..=10).contains(&fraction))
        || !(zone == "Z" || zone.starts_with(['+', '-']))
    {
        return None;
    }
    let date = DateTime::parse_from_rfc3339(text).ok()?;
    Some(date.timestamp_millis())
}

/// Servers format the same stored date differently and omit or repeat empty
/// values. Ignore those differences alone. The order of every list counts.
///
/// Vault stores digests of this form and compares them with later ones, so an
/// equal item must give the same text in every version.
fn canonical(value: &Value) -> Value {
    match value {
        Value::String(text) => match instant(text) {
            Some(date) => format!("date:{date}").into(),
            None => value.clone(),
        },
        Value::Array(list) => list.iter().map(canonical).collect(),
        // The map sorts its keys.
        Value::Object(record) => record
            .iter()
            .filter(|(_, entry)| !is_empty(entry))
            .map(|(name, entry)| (name.clone(), canonical(entry)))
            .collect(),
        Value::Number(number) => Value::Number(whole(number)),
        Value::Null | Value::Bool(_) => value.clone(),
    }
}

/// JSON does not tell 1 from 1.0, and JavaScript writes only the first.
fn whole(number: &Number) -> Number {
    match number.as_f64() {
        Some(value) if number.is_f64() && value.fract() == 0.0 && value.abs() < 9e15 =>
        {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "a whole number in this range"
            )]
            Number::from(value as i64)
        }
        _ => number.clone(),
    }
}

/// The SHA-256 of a record in lower-case hex.
pub fn digest(value: &Value) -> String {
    let hash = Sha256::digest(canonical(value).to_string());
    hash.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The digest of what the owner has stored in an item, without the properties
/// in `ignored`.
pub fn content_digest(item: &Value, ignored: &[impl AsRef<str>]) -> String {
    let mut item = item.clone();
    if let Some(record) = item.as_object_mut() {
        record.retain(|name, _| {
            !DERIVED.contains(&name.as_str()) && !ignored.iter().any(|other| other.as_ref() == name)
        });
        // Some servers sign a new download link on every read.
        let attachments = record.get_mut("attachments").and_then(Value::as_array_mut);
        for file in attachments.into_iter().flatten() {
            if let Some(file) = file.as_object_mut() {
                file.remove("url");
            }
        }
    }
    digest(&item)
}

/// The digest of an item after a change. The provider sets the revision date itself.
pub fn stored_digest(item: &Record) -> String {
    content_digest(&Value::Object(item.clone()), &["revisionDate"])
}

/// The digest of all folders. The provider can list them in any order.
pub fn folders_digest(mut folders: Vec<Value>) -> String {
    folders.sort_by(|left, right| left["id"].as_str().cmp(&right["id"].as_str()));
    digest(&Value::Array(folders))
}

fn lower_first(name: &str) -> String {
    match name {
        "SSHKey" => return "sshKey".into(),
        "SSN" => return "ssn".into(),
        _ => {}
    }
    let mut rest = name.chars();
    let first = rest.next().map(|c| c.to_ascii_lowercase());
    first.into_iter().chain(rest).collect()
}

fn covers(admitted: &Value, raw: &Value) -> bool {
    match raw {
        _ if is_empty(raw) => true,
        Value::Array(raw) => admitted.as_array().is_some_and(|admitted| {
            raw.len() == admitted.len()
                && raw.iter().zip(admitted).all(|(raw, own)| covers(own, raw))
        }),
        Value::Object(raw) => admitted.as_object().is_some_and(|admitted| {
            raw.iter().all(|(name, raw)| {
                is_empty(raw)
                    || admitted
                        .get(&lower_first(name))
                        .is_some_and(|own| covers(own, raw))
            })
        }),
        // Both come from one answer, so their presence is enough.
        _ => !matches!(admitted, Value::Null | Value::Array(_) | Value::Object(_)),
    }
}

/// Whether the admitted copy of an item carries all that the provider returned.
/// An update replaces the whole item, and would drop every other property.
pub fn is_complete(raw: &Value, admitted: &Value) -> bool {
    let (Some(raw), Some(admitted)) = (raw.as_object(), admitted.as_object()) else {
        return false;
    };
    let Some(kind) = kind(admitted) else {
        return false;
    };
    let top = raw.iter().filter(|(name, _)| {
        let name = lower_first(name);
        name != "object" && name != "data" && !DERIVED.contains(&name.as_str())
    });
    let top = top.map(|(name, value)| (name.clone(), value.clone()));
    let mut known = admitted.clone();
    let mut content = Record::new();
    if let Some(own) = known.get_mut(kind).and_then(Value::as_object_mut) {
        if kind == "login" {
            // Legacy responses repeat the first URI outside the list.
            if let Some(uri) = own.get("uris").and_then(|uris| uris.get(0)?.get("uri")) {
                own.insert("uri".into(), uri.clone());
            }
        }
        rename_fingerprint(kind, own);
        content = own.clone();
    }
    let attachments = known.get_mut("attachments").and_then(Value::as_array_mut);
    for file in attachments.into_iter().flatten() {
        if let Some(file) = file.as_object_mut() {
            file.insert("object".into(), "attachment".into());
        }
    }
    let known = Value::Object(known);
    if !covers(&known, &Value::Object(top.collect())) {
        return false;
    }
    let data = ["data", "Data"]
        .into_iter()
        .filter_map(|name| raw.get(name))
        .find(|data| !is_empty(data));
    let Some(data) = data.filter(|_| admitted.get("data").is_none_or(is_empty)) else {
        return true;
    };
    // An older form of the same item has all values of its type at the top.
    let Value::Object(mut flat) = known else {
        return false;
    };
    flat.append(&mut content);
    let data = data
        .as_str()
        .and_then(|text| serde_json::from_str(text).ok());
    data.is_some_and(|data| covers(&Value::Object(flat), &data))
}

/// The provider's name for an SSH key's fingerprint differs from the SDK's.
fn rename_fingerprint(kind: &str, content: &mut Record) {
    if kind == "sshKey" {
        let fingerprint = content.remove("fingerprint").unwrap_or_default();
        content.insert("keyFingerprint".into(), fingerprint);
    }
}

/// Give the content of a request the names that the provider expects.
pub fn finish(mut request: Record) -> Record {
    if let Some(key) = request.get_mut("sshKey").and_then(Value::as_object_mut) {
        rename_fingerprint("sshKey", key);
    }
    request
}

/// Put newly encrypted entries before those that the item has. Older ones, also
/// those that no longer open, stay exactly as they were.
pub fn with_history(item: &Record, mut entries: Vec<Value>) -> Value {
    let older = item.get("passwordHistory").and_then(Value::as_array);
    entries.extend(older.into_iter().flatten().cloned());
    entries.truncate(history::ENTRIES);
    Value::Array(entries)
}

/// The provider's update of a personal item, built from the encrypted item itself.
/// Whatever `next` does not name keeps its exact stored text.
pub fn update(item: &Record, next: &Record) -> Option<Record> {
    let kind = kind(item)?;
    let own = |name: &str| item.get(name).cloned().unwrap_or_default();
    if !own("organizationId").is_null() {
        return None;
    }
    let mut request = Record::new();
    for (name, source) in [
        ("type", "type"),
        ("folderId", "folderId"),
        ("key", "key"),
        ("lastKnownRevisionDate", "revisionDate"),
        ("archivedDate", "archivedDate"),
    ] {
        request.insert(name.into(), own(source));
    }
    for name in [
        "favorite",
        "reprompt",
        "name",
        "notes",
        kind,
        "fields",
        "passwordHistory",
        "data",
    ] {
        let value = own(name);
        if !is_empty(&value) {
            request.insert(name.into(), value);
        }
    }
    // Providers leave files alone that the request does not name. Old files
    // have no key of their own, and naming one would need a key.
    let files = item.get("attachments").and_then(Value::as_array);
    let files: Record = files
        .into_iter()
        .flatten()
        .filter_map(|file| {
            let text = |name| file.get(name)?.as_str().filter(|text| !text.is_empty());
            let (id, name, key) = (text("id")?, text("fileName")?, text("key")?);
            Some((id.to_owned(), json!({ "fileName": name, "key": key })))
        })
        .collect();
    if !files.is_empty() {
        request.insert("attachments2".into(), files.into());
    }
    request.extend(next.clone());
    Some(finish(request))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[expect(
        clippy::panic,
        reason = "a test value that is not a record is a mistake"
    )]
    fn record(value: Value) -> Record {
        match value {
            Value::Object(record) => record,
            _ => panic!("not a record"),
        }
    }

    const DIGESTS: [(&str, &str); 7] = [
        (
            r#"null"#,
            "74234e98afe7498fb5daf1f36ac2d78acc339464f950703b8c019892f982b90b",
        ),
        (
            r#""2.a|b""#,
            "02f1db1c0e8c2c1584a2a733fe36665b92bc491e2a74b12e05fc90ae81b61882",
        ),
        (
            r#""2024-01-02T03:04:05.67+09:00""#,
            "b9450673a547b20d9ab3459e7a6cc8285c9ebe1e8b32f7699e8da08b3acef2b1",
        ),
        (
            r#"[]"#,
            "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945",
        ),
        (
            r#"[null,"x"]"#,
            "9607afcaf54e76cd72c2b8ab1de18515b83bd70e7f57b4343579adceef4187d5",
        ),
        (
            r#"{"b":1,"a":null,"c":[],"d":{"e":null},"B":[1.5,true,0],"é":" \u0007\n\"\\/😀"}"#,
            "cafe608983d0b7fa423e49ed22cb865a3f591106303dd8ff92271d446f9a1049",
        ),
        (
            r#"{"type":1,"revisionDate":"2024-01-02T03:04:05.1234567Z","login":{"uris":[{"uri":"2.a|b|c","match":null}]}}"#,
            "6e08a8b118e859abc6854af1154a2a890f501fda6cd85e88c5848477f33d1fe9",
        ),
    ];

    #[test]
    fn digests_are_those_of_earlier_versions() {
        // Written by the JavaScript code that this module replaced.
        for (value, expected) in DIGESTS {
            let value: Value = serde_json::from_str(value).unwrap_or_default();
            assert_eq!(digest(&value), expected, "{value}");
        }
    }

    #[test]
    fn only_a_complete_date_counts_as_one() {
        for same in [
            "2024-01-02T03:04:05Z",
            "2024-01-02T03:04:05.000Z",
            "2024-01-02T03:04:05.000999999Z",
            "2024-01-02T04:04:05.0+01:00",
        ] {
            assert_eq!(instant(same), Some(1_704_164_645_000), "{same}");
        }
        for other in [
            "",
            "2024-01-02",
            "2024-01-02T03:04:05",
            "2024-01-02 03:04:05Z",
            "2024-01-02t03:04:05Z",
            "2024-01-02T03:04:05z",
            "2024-01-02T03:04:05.Z",
            "2024-01-02T03:04:05.0000000000Z",
            "2024-01-02T03:04:05+0100",
            "2024-13-02T03:04:05Z",
            "2024-02-30T03:04:05Z",
            "2024-01-02T03:04:60Z",
            " 2024-01-02T03:04:05Z",
            "2024-01-02T03:04:0\u{e9}Z",
        ] {
            assert_eq!(instant(other), None, "{other}");
        }
        assert_eq!(instant("1969-12-31T23:59:59.9999Z"), Some(-1));
    }

    #[test]
    fn what_the_reader_gets_is_no_content() {
        let none: [&str; 0] = [];
        let item = json!({ "id": "a", "name": "2.n", "attachments": [{ "id": "f", "url": "u" }] });
        let same = json!({
            "id": "a", "name": "2.n", "attachments": [{ "id": "f", "url": "v" }], "edit": true,
            "notes": null,
        });
        assert_eq!(content_digest(&item, &none), content_digest(&same, &none));
        let moved = json!({
            "id": "a", "name": "2.n", "attachments": [{ "id": "f" }], "folderId": "b",
        });
        assert_ne!(content_digest(&item, &none), content_digest(&moved, &none));
        assert_eq!(
            content_digest(&item, &none),
            content_digest(&moved, &["folderId"])
        );
    }

    #[test]
    fn folders_have_no_order() {
        let (a, b) = (json!({ "id": "a" }), json!({ "id": "b" }));
        let both = folders_digest(vec![a.clone(), b.clone()]);
        assert_eq!(both, folders_digest(vec![b, a.clone()]));
        assert_ne!(both, folders_digest(vec![a]));
    }

    #[test]
    fn an_unknown_property_makes_an_item_incomplete() {
        let admitted = json!({
            "id": "a", "type": 1, "name": "2.n", "revisionDate": "d",
            "login": { "username": "2.u", "uris": [{ "uri": "2.w", "match": null }] },
            "attachments": [{ "id": "f", "fileName": "2.f" }],
        });
        let raw = json!({
            "object": "cipherDetails", "Id": "a", "type": 1, "Name": "2.n", "revisionDate": "d",
            "edit": true, "permissions": { "delete": true }, "notes": null, "fields": [],
            "login": {
                "uri": "2.w", "username": "2.u", "uris": [{ "Uri": "2.w", "match": null }],
            },
            "attachments": [{ "object": "attachment", "id": "f", "fileName": "2.f" }],
            "data": r#"{"Name":"2.n","Username":"2.u","Uris":[{"Uri":"2.w"}],"Uri":"2.w"}"#,
        });
        assert!(is_complete(&raw, &admitted));
        for (path, value) in [
            ("/newer", json!("2.x")),
            ("/login/newer", json!({ "a": 0 })),
            ("/login/uris/0/newer", json!(false)),
            ("/attachments/0/newer", json!(1)),
            ("/login/uris", json!([{ "uri": "2.w" }, { "uri": "2.v" }])),
            ("/notes", json!("2.n")),
            ("/data", json!(r#"{"Newer":"2.x"}"#)),
            ("/data", json!("no JSON")),
        ] {
            let mut raw = raw.clone();
            let (parent, name) = path.rsplit_once('/').unwrap_or_default();
            if let Some(parent) = raw.pointer_mut(parent).and_then(Value::as_object_mut) {
                parent.insert(name.into(), value);
            }
            assert!(!is_complete(&raw, &admitted), "{path}");
        }
        let key = json!({ "type": 5, "sshKey": { "fingerprint": "2.f", "publicKey": "2.p" } });
        let raw = json!({ "type": 5, "SSHKey": { "keyFingerprint": "2.f", "publicKey": "2.p" } });
        assert!(is_complete(&raw, &key));
        assert!(!is_complete(&json!({ "type": 9 }), &json!({ "type": 9 })));
    }

    #[test]
    fn an_update_keeps_what_it_does_not_name() {
        let item = record(json!({
            "id": "a", "type": 5, "key": "2.k", "name": "2.n", "favorite": true, "reprompt": 1,
            "revisionDate": "d", "fields": [], "edit": true,
            "sshKey": { "privateKey": "2.p", "fingerprint": "2.f" },
            "attachments": [
                { "id": "new", "fileName": "2.a", "key": "2.b", "url": "u" },
                { "id": "old", "fileName": "2.c", "key": null },
            ],
        }));
        let next = record(json!({ "notes": "2.o", "name": "2.m" }));
        assert_eq!(
            update(&item, &next).map(Value::Object),
            Some(json!({
                "type": 5, "folderId": null, "favorite": true, "reprompt": 1, "key": "2.k",
                "lastKnownRevisionDate": "d", "archivedDate": null, "name": "2.m", "notes": "2.o",
                "sshKey": { "privateKey": "2.p", "keyFingerprint": "2.f" },
                "attachments2": { "new": { "fileName": "2.a", "key": "2.b" } },
            }))
        );
        let shared = record(json!({ "type": 1, "organizationId": "o" }));
        assert_eq!(update(&shared, &next), None);
        assert_eq!(update(&record(json!({ "type": 9 })), &next), None);
    }

    #[test]
    fn the_newest_entries_stay() {
        let item = record(json!({ "passwordHistory": [1, 2, 3, 4] }));
        assert_eq!(
            with_history(&item, vec![8.into(), 9.into()]),
            json!([8, 9, 1, 2, 3])
        );
        assert_eq!(with_history(&Record::new(), vec![8.into()]), json!([8]));
    }
}

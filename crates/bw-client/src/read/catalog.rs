//! The catalog for managed Pateat: what each item has, in pages that fit into
//! one reply.

use recludat_core::{error::Denied, item::instant};
use serde::{
    Deserialize, Deserializer,
    de::{SeqAccess, Visitor},
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use wire_types::MAX_PAGE;

/// The most bytes of the items in one page. A reply has room for more, such as
/// the rules for URIs, which the host adds.
const PAGE_BYTES: usize = 1024 * 1024;

/// Pateat fills only from the first four item types and refuses a page with
/// another one. The others hold no login, so its catalog leaves them out.
const TYPES: std::ops::RangeInclusive<u8> = 1..=4;

/// The parts of an encrypted item that its evidence covers, as the provider
/// stores them.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Source {
    r#type: u8,
    data: Option<String>,
    fields: Option<Value>,
    #[serde(default)]
    key: Value,
    #[serde(default)]
    organization_id: Value,
    revision_date: Option<String>,
}

/// What Pateat tells an unchanged item by.
struct Evidence {
    digest: Option<String>,
    revision_date: Option<String>,
}

impl Source {
    /// Pateat compares the value with earlier ones, and the provider package makes the
    /// same one (`packages/provider/src/field-evidence.ts`). The prefix names
    /// the provider and the form, so a later form differs.
    ///
    /// A sealed item has its custom fields inside `data`. The key and the
    /// organization decide how the fields decrypt.
    fn evidence(self) -> Evidence {
        let data = self.data.filter(|data| !data.is_empty());
        let sealed = data.as_ref().map(|data| {
            let content: Result<Value, _> = serde_json::from_str(data);
            content.map(|content| content.get("format_version").is_some())
        });
        let fields = |fields: Option<Value>| fields.unwrap_or_else(|| json!([]));
        let material = match sealed {
            Some(Err(_)) => None,
            Some(Ok(true)) => Some(json!({ "data": data })),
            Some(Ok(false)) | None => Some(json!({ "fields": fields(self.fields) })),
        };
        let digest = material.map(|mut material| {
            if let Some(record) = material.as_object_mut() {
                record.insert("key".into(), self.key);
                record.insert("organizationId".into(), self.organization_id);
            }
            // The keys of an object are sorted.
            let hash = Sha256::digest(material.to_string());
            let hex: String = hash.iter().map(|byte| format!("{byte:02x}")).collect();
            format!("bitwarden-v1:sha256:{hex}")
        });
        Evidence {
            digest,
            revision_date: self.revision_date.filter(|date| instant(date).is_some()),
        }
    }
}

/// The evidence of each item, or `None` for one that the catalog leaves out.
/// It is made while the input is read, so that the ciphertext is not in memory twice.
#[derive(Deserialize)]
struct Sources {
    #[serde(deserialize_with = "evidence")]
    ciphers: Vec<Option<Evidence>>,
}

fn evidence<'de, D: Deserializer<'de>>(input: D) -> Result<Vec<Option<Evidence>>, D::Error> {
    struct List;
    impl<'de> Visitor<'de> for List {
        type Value = Vec<Option<Evidence>>;

        fn expecting(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            out.write_str("a list of items")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<Self::Value, A::Error> {
            let mut found = Vec::new();
            while let Some(source) = list.next_element::<Source>()? {
                found.push(TYPES.contains(&source.r#type).then(|| source.evidence()));
            }
            Ok(found)
        }
    }
    input.deserialize_seq(List)
}

/// The pages of one catalog while its items are opened in order.
pub(super) struct Catalog {
    /// Whether one item alone is too large for a page.
    oversized: bool,
    evidence: std::vec::IntoIter<Option<Evidence>>,
    total: usize,
    offset: usize,
    size: usize,
    page: Vec<Value>,
    pages: Vec<Value>,
}

impl Catalog {
    pub(super) fn new(input: &str) -> Result<Self, Denied> {
        let Sources { ciphers } = serde_json::from_str(input).map_err(|_| Denied)?;
        Ok(Self {
            oversized: false,
            total: ciphers.iter().flatten().count(),
            evidence: ciphers.into_iter(),
            offset: 0,
            size: 0,
            page: Vec::new(),
            pages: Vec::new(),
        })
    }

    /// Add the next item of the account. `describe` is asked only for one that
    /// belongs into the catalog.
    pub(super) fn offer(&mut self, describe: impl FnOnce() -> Value) -> Result<(), Denied> {
        let Some(evidence) = self.evidence.next().ok_or(Denied)? else {
            return Ok(());
        };
        let mut item = describe();
        let record = item.as_object_mut().ok_or(Denied)?;
        for (name, value) in [
            ("evidence", evidence.digest),
            ("revisionDate", evidence.revision_date),
        ] {
            if let Some(value) = value {
                record.insert(name.into(), value.into());
            }
        }
        let size = item.to_string().len();
        self.oversized |= size > PAGE_BYTES;
        if self.page.len() == MAX_PAGE || self.size + size > PAGE_BYTES {
            self.turn();
        }
        self.size += size;
        self.page.push(item);
        Ok(())
    }

    fn turn(&mut self) {
        let items = std::mem::take(&mut self.page);
        let count = items.len();
        self.pages.push(json!({
            "kind": "page", "offset": self.offset, "total": self.total,
            "items": items,
        }));
        self.offset += count;
        self.size = 0;
    }

    /// All pages, or none if an item is too large for one. Only Pateat then goes
    /// without the account. An empty account has one page without an item.
    pub(super) fn finish(mut self) -> Result<Option<Vec<Value>>, Denied> {
        if !self.page.is_empty() || self.pages.is_empty() {
            self.turn();
        }
        (self.evidence.next().is_none() && self.offset == self.total)
            .then(|| (!self.oversized).then_some(self.pages))
            .ok_or(Denied)
    }
}

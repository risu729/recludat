//! Search the readable values of opened items. The input is what the read of an
//! item shows, so a hidden value, a secret link target or an authenticator key
//! is already gone and cannot influence a result. Only the name of such a field
//! takes part.
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::{
    card::CardNumber,
    hidden::Hidden,
    spelling::{Finder, Spellings},
    text::is_space,
    uri,
};

/// The MCP Worker refuses a result over 256 KiB.
const MAX_BYTES: usize = 200 * 1024;

#[derive(Deserialize)]
#[serde(untagged)]
enum OneOrMore {
    One(String),
    More(Vec<String>),
}

impl OneOrMore {
    fn iter(&self) -> impl Iterator<Item = &str> {
        let list = match self {
            Self::One(text) => std::slice::from_ref(text),
            Self::More(list) => list,
        };
        list.iter().map(String::as_str)
    }
}

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
enum QueryMode {
    #[default]
    Literal,
    AllTerms,
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Presence {
    #[default]
    Present,
    Missing,
    Any,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Wanted {
    Boolean(bool),
    Text(OneOrMore),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FieldFilter {
    name: OneOrMore,
    #[serde(default)]
    r#match: Presence,
    value: Option<Wanted>,
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
enum State {
    #[default]
    Active,
    Archived,
    Trash,
    All,
}

/// What an MCP client asks for. The host has checked its limits.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Filter {
    query: Option<OneOrMore>,
    #[serde(default)]
    query_mode: QueryMode,
    #[serde(default)]
    fields: Vec<FieldFilter>,
    favorite: Option<bool>,
    /// Null asks for items without a folder.
    #[serde(default, deserialize_with = "nullable")]
    folder_id: Option<Option<String>>,
    #[serde(default)]
    state: State,
    kind: Option<String>,
    #[serde(default = "usual_limit")]
    limit: usize,
}

fn nullable<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<Option<Option<String>>, D::Error> {
    Option::deserialize(input).map(Some)
}

fn usual_limit() -> usize {
    100
}

/// A readable value of a custom field, or what is told about a withheld one.
pub enum Content<'a> {
    Text(Option<&'a str>),
    Boolean(Option<bool>),
    Hidden(Option<&'a Hidden>),
}

pub struct Field<'a> {
    pub r#type: &'static str,
    pub name: Option<&'a str>,
    pub content: Content<'a>,
}

pub struct Passkey<'a> {
    pub rp_id: &'a str,
    pub rp_name: Option<&'a str>,
    pub user_name: Option<&'a str>,
    pub user_display_name: Option<&'a str>,
}

pub struct Item<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub r#type: u8,
    pub kind: &'static str,
    pub folder_id: Option<&'a str>,
    pub favorite: bool,
    pub revision_date: &'a str,
    pub archived: bool,
    pub deleted: bool,
    pub username: Option<&'a str>,
    /// As they are stored, without one for an authenticator key.
    pub uris: Vec<&'a str>,
    pub has_totp: bool,
    pub card_number: Option<&'a CardNumber>,
    pub notes: Option<&'a str>,
    pub fields: Vec<Field<'a>>,
    /// The readable properties of the item's own type, unless it is a login.
    pub own: Option<&'a Map<String, Value>>,
    pub passkeys: Vec<Passkey<'a>>,
}

/// At most this many UTF-16 units, as JavaScript counts a length. A pair that
/// the cut would split ends in the replacement character.
fn clip(text: &str, length: usize) -> String {
    let mut left = length;
    let mut clipped = String::new();
    for c in text.chars() {
        if c.len_utf16() > left {
            if left > 0 {
                clipped.push(char::REPLACEMENT_CHARACTER);
            }
            break;
        }
        left -= c.len_utf16();
        clipped.push(c);
    }
    clipped
}

/// A long text can still match as a whole. Only its start is shown.
fn shorten(row: &mut Map<String, Value>, content: &Content<'_>) {
    let value = match content {
        Content::Hidden(hidden) => {
            row.insert("hidden".into(), json!(hidden));
            return;
        }
        Content::Boolean(value) => json!(value),
        Content::Text(Some(text)) if text.encode_utf16().nth(300).is_some() => {
            row.insert("truncated".into(), true.into());
            clip(text, 300).into()
        }
        Content::Text(text) => json!(text),
    };
    row.insert("value".into(), value);
}

/// A value outside the summary, with the spellings of the texts to search.
struct Place<'a> {
    r#in: &'static str,
    name: Option<&'a str>,
    content: Content<'a>,
    forms: Vec<Spellings>,
}

impl<'a> Place<'a> {
    fn text(r#in: &'static str, name: Option<&'a str>, text: &'a str, searched: &str) -> Self {
        Self {
            r#in,
            name,
            content: Content::Text(Some(text)),
            forms: vec![Spellings::new(searched)],
        }
    }

    fn row(&self) -> Value {
        let mut row = Map::new();
        row.insert("in".into(), self.r#in.into());
        row.insert("name".into(), json!(self.name.map(|name| clip(name, 300))));
        shorten(&mut row, &self.content);
        row.into()
    }
}

fn holds(forms: &[Spellings], term: &Finder) -> bool {
    forms.iter().any(|form| term.finds(form))
}

fn without_scheme(uri: &str) -> &str {
    ["https://", "http://"]
        .into_iter()
        .find(|scheme| uri::has_scheme(uri, scheme) && !uri.starts_with(is_space))
        .and_then(|scheme| uri.get(scheme.len()..))
        .unwrap_or(uri)
}

fn places<'a>(item: &'a Item<'a>, uris: &'a [String]) -> Vec<Place<'a>> {
    let fields = item.fields.iter().map(|field| {
        let (text, content) = match field.content {
            Content::Text(text) => (text, Content::Text(text)),
            Content::Boolean(value) => (None, Content::Boolean(value)),
            Content::Hidden(hidden) => (None, Content::Hidden(hidden)),
        };
        Place {
            r#in: "field",
            name: field.name,
            content,
            forms: [field.name, text]
                .into_iter()
                .flatten()
                .map(Spellings::new)
                .collect(),
        }
    });
    // A term does not cross lines, and one line is enough to show.
    let lines = item.notes.into_iter().flat_map(|notes| {
        notes
            .split(['\r', '\n'])
            .map(|line| Place::text("notes", None, line, line))
    });
    let uris = uris
        .iter()
        .map(|uri| Place::text("uri", None, uri, without_scheme(uri)));
    let own = item.own.into_iter().flatten().filter_map(|(name, value)| {
        let value = value.as_str()?;
        Some(Place::text(item.kind, Some(name), value, value))
    });
    let passkeys = item.passkeys.iter().flat_map(|passkey| {
        [
            ("rpId", Some(passkey.rp_id)),
            ("rpName", passkey.rp_name),
            ("userName", passkey.user_name),
            ("userDisplayName", passkey.user_display_name),
        ]
        .into_iter()
        .filter_map(|(name, value)| Some(Place::text("passkey", Some(name), value?, value?)))
    });
    fields
        .chain(lines)
        .chain(uris)
        .chain(own)
        .chain(passkeys)
        .collect()
}

/// Each alternative is a list of terms to find. `None` is a search without a
/// query, which every item passes.
fn find_query(
    item: &Item<'_>,
    uris: &[String],
    hosts: &[String],
    queries: Option<&[Vec<Finder>]>,
) -> Option<Vec<Value>> {
    let Some(queries) = queries else {
        return Some(Vec::new());
    };
    let summary: Vec<_> = [item.name, item.username.unwrap_or_default()]
        .into_iter()
        .chain(hosts.iter().map(String::as_str))
        .map(Spellings::new)
        .collect();
    let others = places(item, uris);
    let found = |term: &Finder| {
        holds(&summary, term) || others.iter().any(|place| holds(&place.forms, term))
    };
    let mut matching = queries
        .iter()
        .filter(|terms| terms.iter().all(found))
        .peekable();
    matching.peek()?;
    // A URI adds nothing if the summary already explains the match.
    let explained: Vec<Vec<usize>> = matching
        .flatten()
        .map(|term| {
            let known = holds(&summary, term);
            let explains =
                |place: &Place<'_>| holds(&place.forms, term) && !(place.r#in == "uri" && known);
            let places = others.iter().enumerate();
            let explaining = places.filter(|(_, place)| explains(place));
            explaining.map(|(at, _)| at).collect()
        })
        .collect();
    // Show one place for each term before a second one for any.
    let mut chosen = Vec::new();
    let first = explained.iter().filter_map(|places| places.first());
    for at in first.chain(explained.iter().flatten()) {
        if !chosen.contains(at) {
            chosen.push(*at);
        }
    }
    let shown = chosen.iter().take(5).filter_map(|&at| others.get(at));
    Some(shown.map(Place::row).collect())
}

enum Accepts {
    Anything,
    Boolean(bool),
    Text(Vec<Finder>),
}

impl Accepts {
    fn accepts(&self, content: &Content<'_>) -> bool {
        match (self, content) {
            (Self::Anything, _) => true,
            (Self::Boolean(wanted), Content::Boolean(value)) => *value == Some(*wanted),
            (Self::Text(terms), Content::Text(Some(text))) => {
                let form = Spellings::new(text);
                terms.iter().any(|term| term.finds(&form))
            }
            _ => false,
        }
    }
}

struct FieldFinder {
    names: Vec<Spellings>,
    presence: Presence,
    value: Accepts,
}

impl FieldFinder {
    fn new(filter: &FieldFilter) -> Self {
        Self {
            names: filter.name.iter().map(Spellings::new).collect(),
            presence: filter.r#match,
            value: match &filter.value {
                None => Accepts::Anything,
                Some(Wanted::Boolean(value)) => Accepts::Boolean(*value),
                Some(Wanted::Text(texts)) => {
                    let terms = texts.iter().map(Spellings::new);
                    Accepts::Text(terms.map(Finder::new).collect())
                }
            },
        }
    }

    /// The positions of the matching fields, or `None` if the item fails.
    fn find(&self, fields: &[Field<'_>], names: &[Option<Spellings>]) -> Option<Vec<usize>> {
        let mut named = fields
            .iter()
            .zip(names)
            .enumerate()
            .filter(|(_, (_, name))| {
                name.as_ref()
                    .is_some_and(|name| self.names.iter().any(|wanted| wanted.is_same(name)))
            });
        if self.presence == Presence::Missing {
            return named.next().is_none().then(Vec::new);
        }
        let found: Vec<_> = named
            .filter(|(_, (field, _))| self.value.accepts(&field.content))
            .map(|(at, _)| at)
            .collect();
        (self.presence == Presence::Any || !found.is_empty()).then_some(found)
    }
}

fn find_fields(fields: &[Field<'_>], finders: &[FieldFinder]) -> Option<Vec<Value>> {
    if finders.is_empty() {
        return Some(Vec::new());
    }
    let names: Vec<_> = fields
        .iter()
        .map(|field| field.name.map(Spellings::new))
        .collect();
    let mut found = Vec::new();
    for finder in finders {
        for at in finder.find(fields, &names)? {
            if !found.contains(&at) {
                found.push(at);
            }
        }
    }
    let shown = found.iter().take(20).filter_map(|&at| fields.get(at));
    let rows = shown.map(|field| {
        let mut row = Map::new();
        row.insert("type".into(), field.r#type.into());
        row.insert("name".into(), json!(field.name.map(|name| clip(name, 300))));
        shorten(&mut row, &field.content);
        row.into()
    });
    Some(rows.collect())
}

/// One search over the items of a page, which are offered one after another.
/// Nothing of an item that does not match is kept.
pub struct Search<'a> {
    filter: &'a Filter,
    queries: Option<Vec<Vec<Finder>>>,
    finders: Vec<FieldFinder>,
    rows: Vec<Value>,
    bytes: usize,
    scanned: usize,
    full: bool,
}

pub struct Found {
    pub rows: Vec<Value>,
    /// How many items the next call need not see again.
    pub scanned: usize,
}

impl<'a> Search<'a> {
    pub fn new(filter: &'a Filter) -> Self {
        let queries = filter.query.as_ref().map(|queries| {
            let alternatives = queries.iter().map(|text| {
                let terms: Vec<_> = match filter.query_mode {
                    QueryMode::AllTerms => text.split(is_space).collect(),
                    QueryMode::Literal => vec![text],
                };
                terms
                    .into_iter()
                    .map(Spellings::new)
                    .filter(|term| !term.is_empty())
                    .map(Finder::new)
                    .collect()
            });
            alternatives.collect()
        });
        Self {
            finders: filter.fields.iter().map(FieldFinder::new).collect(),
            filter,
            queries,
            rows: Vec::new(),
            bytes: 0,
            scanned: 0,
            full: false,
        }
    }

    /// Count an item that does not open.
    pub fn skip(&mut self) {
        if !self.full {
            self.scanned += 1;
        }
    }

    pub fn offer(&mut self, item: &Item<'_>) {
        if self.full {
            return;
        }
        if let Some(row) = self.find(item) {
            self.bytes += row.to_string().len();
            // Stop before this item, so that the next call starts with it.
            self.full = self.rows.len() == self.filter.limit
                || (!self.rows.is_empty() && self.bytes > MAX_BYTES);
            if self.full {
                return;
            }
            self.rows.push(row);
        }
        self.scanned += 1;
    }

    pub fn finish(self) -> Found {
        Found {
            rows: self.rows,
            scanned: self.scanned,
        }
    }

    fn find(&self, item: &Item<'_>) -> Option<Value> {
        let filter = self.filter;
        let state = match item {
            Item { deleted: true, .. } => State::Trash,
            Item { archived: true, .. } => State::Archived,
            _ => State::Active,
        };
        if (filter.state != State::All && filter.state != state)
            || filter.kind.as_ref().is_some_and(|kind| kind != item.kind)
            || filter
                .favorite
                .is_some_and(|wanted| wanted != item.favorite)
            || filter
                .folder_id
                .as_ref()
                .is_some_and(|folder| folder.as_deref() != item.folder_id)
        {
            return None;
        }
        let fields = find_fields(&item.fields, &self.finders)?;
        let mut hosts = Vec::new();
        for host in item.uris.iter().filter_map(|uri| uri::host(uri)) {
            if !hosts.contains(&host) {
                hosts.push(host);
            }
        }
        let uris: Vec<_> = item
            .uris
            .iter()
            .filter_map(|uri| uri::visible(uri))
            .collect();
        let matches = find_query(item, &uris, &hosts, self.queries.as_deref())?;
        // These cuts keep one row far below the size limit, whatever the item has.
        let hosts: Vec<_> = hosts.iter().take(100).map(|host| clip(host, 253)).collect();
        Some(json!({
            "id": item.id,
            "name": clip(item.name, 1000),
            "type": item.r#type,
            "folderId": item.folder_id,
            "favorite": item.favorite,
            "revisionDate": item.revision_date,
            "username": item.username.map(|name| clip(name, 1000)),
            "hasTotp": item.has_totp,
            "cardNumber": item.card_number,
            "state": state,
            "hosts": hosts,
            "matches": matches,
            "fields": fields,
        }))
    }
}

//! Searches over opened items, written as the JSON that the read of an item has.
use recludat_core::{
    card::CardNumber,
    hidden::Hidden,
    search::{Content, Field, Filter, Found, Item, Passkey, Search},
};
use serde_json::{Value, json};

const KINDS: [&str; 4] = ["login", "note", "card", "identity"];

fn merged(mut base: Value, patch: Value) -> Value {
    if let (Some(base), Value::Object(patch)) = (base.as_object_mut(), patch) {
        base.extend(patch);
    }
    base
}

fn at(value: &Value, path: &str) -> Value {
    value.pointer(path).cloned().unwrap_or_default()
}

fn item(index: usize, patch: Value) -> Value {
    let base = json!({
        "id": index, "name": format!("Service {index}"), "type": 1, "folderId": null,
        "favorite": false, "archived": false, "deleted": false, "username": null, "uris": [],
        "number": null, "notes": null, "fields": [], "own": null, "passkeys": [],
    });
    merged(base, patch)
}

fn text(name: &str, value: &str) -> Value {
    json!({"type": "text", "name": name, "value": value})
}

#[expect(clippy::panic, reason = "A wrong filter is a mistake in the test.")]
fn parsed(filter: Value) -> Filter {
    match serde_json::from_value(filter) {
        Ok(filter) => filter,
        Err(error) => panic!("{error}"),
    }
}

fn offer(search: &mut Search<'_>, item: &Value) {
    let list = |name: &str| item[name].as_array().into_iter().flatten();
    let withheld: Vec<_> = list("fields")
        .map(|field| Hidden::new(field["value"].as_str(), true))
        .collect();
    let fields = list("fields").zip(&withheld).map(|(field, withheld)| {
        let (r#type, content) = match field["type"].as_str() {
            Some("hidden") => ("hidden", Content::Hidden(withheld.as_ref())),
            Some("boolean") => ("boolean", Content::Boolean(field["value"].as_bool())),
            _ => ("text", Content::Text(field["value"].as_str())),
        };
        let name = field["name"].as_str();
        Field {
            r#type,
            name,
            content,
        }
    });
    let passkeys = list("passkeys").map(|passkey| Passkey {
        rp_id: passkey["rpId"].as_str().unwrap_or_default(),
        rp_name: passkey["rpName"].as_str(),
        user_name: None,
        user_display_name: None,
    });
    let number = item["type"].as_u64().unwrap_or_default() as u8;
    let kind = KINDS.into_iter().zip(1..).find(|(_, at)| *at == number);
    search.offer(&Item {
        id: &item["id"].to_string(),
        name: item["name"].as_str().unwrap_or_default(),
        r#type: number,
        kind: kind.map_or("", |(kind, _)| kind),
        folder_id: item["folderId"].as_str(),
        favorite: item["favorite"] == true,
        revision_date: "2026-12-17T00:00:00Z",
        archived: item["archived"] == true,
        deleted: item["deleted"] == true,
        username: item["username"].as_str(),
        uris: list("uris").filter_map(Value::as_str).collect(),
        has_totp: false,
        card_number: item["number"].as_str().and_then(CardNumber::new).as_ref(),
        notes: item["notes"].as_str(),
        fields: fields.collect(),
        own: item["own"].as_object(),
        passkeys: passkeys.collect(),
    });
}

fn find(items: &[Value], filter: Value) -> Found {
    let filter = parsed(filter);
    let mut search = Search::new(&filter);
    for item in items {
        offer(&mut search, item);
    }
    search.finish()
}

fn column(items: &[Value], filter: Value, name: &str) -> Value {
    let rows = find(items, filter).rows;
    rows.iter().map(|row| row[name].clone()).collect()
}

/// The numbers of the items that were found.
fn found(items: &[Value], filter: Value) -> Vec<usize> {
    let rows = find(items, filter).rows;
    rows.iter()
        .filter_map(|row| row["id"].as_str()?.parse().ok())
        .collect()
}

#[test]
fn one_query_covers_every_readable_value_and_names_where_it_was_found() {
    let boolean = json!({"type": "boolean", "name": "京都", "value": true});
    let unnamed = json!({"type": "text", "name": null, "value": "大阪"});
    let uri = "https://shop.example.test/area?place=京都";
    let rows = [
        json!({"fields": [text("住所", "京都市"), text("Region", "west")]}),
        json!({"notes": "first line\nsent to 京都 office\r\nlast"}),
        json!({"uris": [uri]}),
        json!({"type": 4, "own": {"city": "京都市", "state": null}}),
        json!({"type": 3, "own": {"brand": null, "cardholderName": "京都 花子"}}),
        json!({"passkeys": [{"rpId": "example.test", "rpName": "京都"}]}),
        json!({"name": "京都銀行"}),
        json!({"fields": [boolean]}),
        json!({"name": "Other", "fields": [unnamed]}),
    ];
    let rows: Vec<_> = (1..).zip(rows).map(|(at, row)| item(at, row)).collect();
    assert_eq!(find(&rows, json!({"query": "京都"})).scanned, rows.len());
    assert_eq!(
        column(&rows, json!({"query": "京都"}), "matches"),
        json!([
            [{"in": "field", "name": "住所", "value": "京都市"}],
            [{"in": "notes", "name": null, "value": "sent to 京都 office"}],
            [{"in": "uri", "name": null, "value": uri}],
            [{"in": "identity", "name": "city", "value": "京都市"}],
            [{"in": "card", "name": "cardholderName", "value": "京都 花子"}],
            [{"in": "passkey", "name": "rpName", "value": "京都"}],
            [],
            [{"in": "field", "name": "京都", "value": true}],
        ])
    );
    // A list finds any of its spellings.
    assert_eq!(found(&rows, json!({"query": ["大阪", "west"]})), [1, 9]);
    // All terms may occur in different values, but one term stays in one value.
    let terms = |query| json!({"queryMode": "allTerms", "query": query});
    assert_eq!(found(&rows, terms("  west\t京都 ")), [1]);
    assert_eq!(found(&rows, terms("west\u{3000}京都")), [1]);
    for query in ["west 大阪", "west .*"] {
        assert!(found(&rows, terms(query)).is_empty(), "{query}");
    }
    for query in ["west 京都", "line sent", "https"] {
        assert!(found(&rows, json!({"query": query})).is_empty(), "{query}");
    }
    // The host is in the row already, so its URI is not shown as a match.
    let host = json!({"query": "shop.example"});
    assert_eq!(column(&rows, host, "matches"), json!([[]]));
}

#[test]
fn each_term_shows_a_place_before_one_term_fills_the_list() {
    let many: Vec<_> = (0..6).map(|at| text(&format!("F{at}"), "京都")).collect();
    let busy = [item(1, json!({"fields": many, "notes": "tel 075"}))];
    let filter = json!({"queryMode": "allTerms", "query": "京都 075"});
    let matches = column(&busy, filter, "matches");
    assert_eq!(at(&matches, "/0").as_array().map(Vec::len), Some(5));
    assert_eq!(at(&matches, "/0/1/in"), "notes");
}

#[test]
fn field_filters_list_values_and_items_without_the_field() {
    let checked = |value| json!({"type": "boolean", "name": "確認済み", "value": value});
    let unnamed = json!({"type": "text", "name": null, "value": "京都"});
    let rows = [
        json!([text("住所", "京都市"), text("電話", "090-1234-5678")]),
        json!([text("住 所", "東京都"), text("住所", "大阪")]),
        json!([text("旧住所", "京都")]),
        json!([unnamed, checked(Some(true))]),
        json!([checked(None)]),
    ];
    let rows: Vec<_> = (1..)
        .zip(rows)
        .map(|(at, fields)| item(at, json!({"fields": fields})))
        .collect();
    let by = |filter| json!({"fields": [filter]});
    assert_eq!(
        column(
            &rows,
            by(json!({"name": "住所", "value": "京都"})),
            "fields"
        ),
        json!([[text("住所", "京都市")], [text("住 所", "東京都")]])
    );
    assert_eq!(found(&rows, by(json!({"name": "住所"}))), [1, 2]);
    let missing = by(json!({"name": "住所", "match": "missing"}));
    assert_eq!(found(&rows, missing.clone()), [3, 4, 5]);
    assert_eq!(column(&rows, missing, "fields"), json!([[], [], []]));
    let any = by(json!({"name": ["住所", "旧住所"], "match": "any"}));
    let lengths = find(&rows, any).rows;
    let lengths = lengths
        .iter()
        .map(|row| row["fields"].as_array().map(Vec::len));
    let wanted = [1, 2, 1, 0, 0].map(Some);
    assert_eq!(lengths.collect::<Vec<_>>(), wanted);
    let confirmed = |value: bool| by(json!({"name": "確認済み", "value": value}));
    assert_eq!(found(&rows, confirmed(true)), [4]);
    assert!(found(&rows, confirmed(false)).is_empty());
    // A value that cannot be read still means that the field is there.
    assert_eq!(found(&rows, by(json!({"name": "確認済み"}))), [4, 5]);
    let both = json!({"fields": [
        {"name": "住所", "value": ["Kyoto", "京都"]},
        {"name": "電話", "match": "missing"},
    ]});
    assert_eq!(found(&rows, both.clone()), [2]);
    assert_eq!(found(&rows, merged(both, json!({"query": "大阪"}))), [2]);
}

#[test]
fn withheld_values_cannot_influence_a_search_but_their_names_can() {
    let secret = json!({"type": "hidden", "name": "第2パスワード", "value": "needle12"});
    let rows = [
        item(1, json!({"uris": ["https://owner:needle@example.test/"]})), // betterleaks:allow synthetic test vector
        item(2, json!({"type": 3, "number": "4111 1111 1111 9876"})),
        item(3, json!({"fields": [secret]})),
    ];
    for query in ["needle", "owner", "9876", "411111", "digits", "length"] {
        assert!(found(&rows, json!({"query": query})).is_empty(), "{query}");
    }
    assert_eq!(
        column(&rows, json!({"kind": "card"}), "cardNumber"),
        json!([{"first6": "411111", "last4": "9876"}])
    );
    let told = json!({"length": 8, "characters": ["lowercase", "digits"]});
    assert_eq!(
        column(&rows, json!({"query": "第2パス"}), "matches"),
        json!([[{"in": "field", "name": "第2パスワード", "hidden": told}]])
    );
    let by = |rest| json!({"fields": [merged(json!({"name": "第２ぱすわーど"}), rest)]});
    assert_eq!(
        column(&rows, by(json!({})), "fields"),
        json!([[{"type": "hidden", "name": "第2パスワード", "hidden": told}]])
    );
    assert_eq!(found(&rows, by(json!({"match": "missing"}))), [1, 2]);
    assert_eq!(found(&rows, by(json!({"match": "any"}))), [1, 2, 3]);
    for value in [json!("needle"), json!("8"), json!("digits"), json!(true)] {
        assert!(found(&rows, by(json!({"value": value}))).is_empty());
    }
}

#[test]
fn a_uri_is_found_and_shown_without_its_credentials() {
    let first = "https://owner:needle@example.test/a"; // betterleaks:allow synthetic test vector
    let uris = json!([first, "ftp://files.test", "http://second.test/b"]);
    let rows = [item(1, json!({"uris": uris}))];
    let rows = find(&rows, json!({"query": "example.test/a"})).rows;
    let row = json!(rows);
    assert_eq!(at(&row, "/0/hosts"), json!(["example.test", "second.test"]));
    assert_eq!(
        at(&row, "/0/matches"),
        json!([{"in": "uri", "name": null, "value": "https://example.test/a"}])
    );
}

#[test]
fn favorites_folders_states_and_kinds_combine() {
    let mut rows = Vec::new();
    for state in ["active", "archived", "trash"] {
        let (starred, other) = (rows.len() + 1, rows.len() + 2);
        for (index, favorite) in [(starred, true), (other, false)] {
            let (archived, deleted) = (state == "archived", state == "trash");
            let patch = json!({"favorite": favorite, "archived": archived, "deleted": deleted});
            rows.push(item(index, patch));
        }
        let filter = |favorite| json!({"state": state, "favorite": favorite});
        assert_eq!(found(&rows, json!({"state": state})), [starred, other]);
        assert_eq!(found(&rows, filter(true)), [starred]);
        assert_eq!(found(&rows, filter(false)), [other]);
        assert_eq!(column(&rows, filter(true), "state"), json!([state]));
    }
    rows.push(item(7, json!({"folderId": "a", "type": 2})));
    rows.push(item(8, json!({"archived": true, "deleted": true})));
    assert_eq!(found(&rows, json!({})), [1, 2, 7]);
    assert_eq!(found(&rows, json!({"folderId": null})), [1, 2]);
    assert_eq!(found(&rows, json!({"folderId": "a"})), [7]);
    assert_eq!(found(&rows, json!({"kind": "note"})), [7]);
    assert_eq!(found(&rows, json!({"state": "trash"})), [5, 6, 8]);
    assert_eq!(found(&rows, json!({"state": "all"})).len(), 8);
}

#[test]
fn a_search_stops_at_its_limit_and_names_where_to_continue() {
    let name = |at| if at % 2 == 1 { "Odd" } else { "Even" };
    let rows: Vec<_> = (0..300)
        .map(|at| item(at, json!({"name": name(at)})))
        .collect();
    assert_eq!(find(&rows, json!({})).rows.len(), 100);
    let first = find(&rows, json!({"query": "odd", "limit": 10}));
    // Items between two matches are not scanned again.
    assert_eq!((first.rows.len(), first.scanned), (10, 21));
    // No further call is needed when nothing else matches.
    let all = find(&rows, json!({"query": "odd", "limit": 150}));
    assert_eq!((all.rows.len(), all.scanned), (150, 300));
    // An item that does not open counts as scanned, until the page is full.
    let filter = parsed(json!({"limit": 1}));
    let mut search = Search::new(&filter);
    for row in rows.iter().take(3) {
        search.skip();
        offer(&mut search, row);
    }
    assert_eq!(search.finish().scanned, 3);
}

#[test]
fn one_item_always_fits_and_many_stay_within_the_size() {
    let long = "x".repeat(1000);
    let large: Vec<_> = (0..300).map(|at| item(at, json!({"name": long}))).collect();
    let page = find(&large, json!({"limit": 500}));
    assert!(page.rows.len() > 100 && page.scanned == page.rows.len());
    assert!(json!(page.rows).to_string().len() <= 201 * 1024);
    // A search could never pass an item that is too large.
    let wide = "京".repeat(3000);
    let host = "a".repeat(60);
    let uris: Vec<_> = (0..1000)
        .map(|at| format!("https://{host}{at}.test/"))
        .collect();
    let fields = vec![text(&format!("Memo{}", " ".repeat(1000)), &wide); 30];
    let giant = json!({"name": wide, "username": wide, "uris": uris, "fields": fields});
    let filter = json!({"query": "京", "fields": [{"name": "Memo"}]});
    let rows = json!(find(&[item(1, giant)], filter).rows);
    assert!(rows.to_string().len() < 100 * 1024);
    assert_eq!(at(&rows, "/0/name"), "京".repeat(1000));
}

#[test]
fn a_long_value_matches_as_a_whole_and_shows_its_start() {
    let read = |value: &str| {
        let filter = json!({"query": "tail", "fields": [{"name": "memo"}]});
        let fields = json!({"fields": [text("Memo", value)]});
        let rows = json!(find(&[item(1, fields)], filter).rows);
        json!([at(&rows, "/0/matches/0"), at(&rows, "/0/fields/0")])
    };
    let shown = |value: Value| {
        let named = merged(json!({"name": "Memo"}), value);
        json!([
            merged(json!({"in": "field"}), named.clone()),
            merged(json!({"type": "text"}), named)
        ])
    };
    let whole = format!("{}tail", "x".repeat(296));
    assert_eq!(read(&whole), shown(json!({"value": whole})));
    let cut = "x".repeat(300);
    let long = format!("{cut}{cut}tail");
    assert_eq!(read(&long), shown(json!({"value": cut, "truncated": true})));
    // A length counts UTF-16 units, and half a pair becomes a replacement.
    let cut = format!("x{}\u{fffd}", "😀".repeat(149));
    let long = format!("x{} tail", "😀".repeat(150));
    assert_eq!(read(&long), shown(json!({"value": cut, "truncated": true})));
}

#[test]
fn a_filter_has_only_the_known_conditions() {
    for filter in [
        json!({"hidden": true}),
        json!({"fields": [{}]}),
        json!({"fields": [{"name": "a", "hidden": true}]}),
        json!({"queryMode": "regex"}),
        json!({"limit": -1}),
    ] {
        assert!(serde_json::from_value::<Filter>(filter).is_err());
    }
}

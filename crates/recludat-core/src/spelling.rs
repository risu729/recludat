//! Compare text as a person reads it. Two spellings of the same name, address
//! or number should match, and a match always shows the stored text.
use unicode_normalization::UnicodeNormalization;

use crate::text::is_space;

/// Older or variant characters, each followed by its usual form. NFKC keeps
/// these apart. Characters that also distinguish common words stay out.
const USUAL: &str = "髙高﨑崎碕崎嵜崎濵浜濱浜邉辺邊辺齋斎齊斉澤沢廣広德徳國国櫻桜嶋島嶌島冨富眞真龍竜條条鐵鉄圓円榮栄學学縣県區区藏蔵關関瀨瀬瀧滝渕淵淺浅惠恵壽寿寳宝寶宝濟済驒騨柗松舘館應応會会澁渋靜静禮礼與与豐豊";
const KANJI: &str = "一二三四五六七八九";

/// Characters without a shape of their own: the format characters and the
/// variation selectors of Unicode 17.
fn is_ignored(c: char) -> bool {
    matches!(c,
        '\u{ad}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}' | '\u{70f}'
        | '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
        | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206f}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{110bd}'
        | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}' | '\u{e0001}' | '\u{e0020}'..='\u{e007f}'
        | '\u{e0100}'..='\u{e01ef}')
}

/// The dash punctuation of Unicode 17.
fn is_dash(c: char) -> bool {
    matches!(c,
        '-' | '\u{58a}' | '\u{5be}' | '\u{1400}' | '\u{1806}' | '\u{2010}'..='\u{2015}'
        | '\u{2e17}' | '\u{2e1a}' | '\u{2e3a}'..='\u{2e3b}' | '\u{2e40}' | '\u{2e5d}'
        | '\u{301c}' | '\u{3030}' | '\u{30a0}' | '\u{fe31}'..='\u{fe32}' | '\u{fe58}'
        | '\u{fe63}' | '\u{ff0d}' | '\u{10d6e}' | '\u{10ead}')
}

/// The script Han of Unicode 17.
fn is_han(c: char) -> bool {
    matches!(c,
        '\u{2e80}'..='\u{2e99}' | '\u{2e9b}'..='\u{2ef3}' | '\u{2f00}'..='\u{2fd5}' | '\u{3005}'
        | '\u{3007}' | '\u{3021}'..='\u{3029}' | '\u{3038}'..='\u{303b}' | '\u{3400}'..='\u{4dbf}'
        | '\u{4e00}'..='\u{9fff}' | '\u{f900}'..='\u{fa6d}' | '\u{fa70}'..='\u{fad9}'
        | '\u{16fe2}'..='\u{16fe3}' | '\u{16ff0}'..='\u{16ff6}' | '\u{20000}'..='\u{2a6df}'
        | '\u{2a700}'..='\u{2b81d}' | '\u{2b820}'..='\u{2cead}' | '\u{2ceb0}'..='\u{2ebe0}'
        | '\u{2ebf0}'..='\u{2ee5d}' | '\u{2f800}'..='\u{2fa1d}' | '\u{30000}'..='\u{3134a}'
        | '\u{31350}'..='\u{33479}')
}

fn is_kana(c: char) -> bool {
    matches!(c, 'ァ'..='ヺ' | 'ー')
}

fn is_mark(c: char) -> bool {
    is_space(c) || is_dash(c) || matches!(c, '−' | '~' | '〜' | '・' | '(' | ')' | ',' | '、')
}

fn is_digit(c: char) -> bool {
    c.is_ascii_digit()
}

/// A text with a position, for rules that look at what is around it.
#[derive(Clone, Copy)]
struct Place<'a> {
    text: &'a [char],
    at: usize,
}

impl Place<'_> {
    fn after(self, count: usize) -> Self {
        Self {
            at: self.at + count,
            ..self
        }
    }

    fn is(self, test: impl Fn(char) -> bool) -> bool {
        self.text.get(self.at).is_some_and(|&c| test(c))
    }

    fn starts(self, word: &str) -> bool {
        let rest = self.text.get(self.at..).unwrap_or_default();
        rest.len() >= word.chars().count() && word.chars().zip(rest).all(|(a, &b)| a == b)
    }

    fn earlier(self) -> impl Iterator<Item = char> {
        let before = self.text.get(..self.at).unwrap_or_default();
        before.iter().rev().copied()
    }

    /// Whether the character before this place passes.
    fn follows(self, test: impl Fn(char) -> bool) -> bool {
        self.earlier().next().is_some_and(test)
    }

    /// How many characters from here on pass.
    fn run(self, test: impl Fn(char) -> bool) -> usize {
        let rest = self.text.get(self.at..).unwrap_or_default();
        rest.iter().take_while(|&&c| test(c)).count()
    }
}

/// Replace from left to right. The rule gives the length of a match, which is
/// at least one, and its replacement. It always sees the unchanged text. Most
/// rules match nothing in most texts, which then stay where they are.
fn replace(text: Vec<char>, rule: impl Fn(Place<'_>) -> Option<(usize, String)>) -> Vec<char> {
    let mut changed: Option<Vec<char>> = None;
    let mut at = 0;
    while let Some(&c) = text.get(at) {
        if let Some((length, new)) = rule(Place { text: &text, at }) {
            let before = text.get(..at).unwrap_or_default();
            let changed = changed.get_or_insert_with(|| before.to_vec());
            changed.extend(new.chars());
            at += length;
        } else {
            if let Some(changed) = &mut changed {
                changed.push(c);
            }
            at += 1;
        }
    }
    changed.unwrap_or(text)
}

fn drop_if(found: bool, length: usize) -> Option<(usize, String)> {
    found.then(|| (length, String::new()))
}

fn plain(text: &str) -> Vec<char> {
    if text.is_ascii() {
        return text.chars().map(|c| c.to_ascii_lowercase()).collect();
    }
    let lower = text.nfkc().collect::<String>().to_lowercase();
    lower.chars().filter(|&c| !is_ignored(c)).collect()
}

/// Leave out marks and spaces, except that a single hyphen separates the
/// numbers of an address, a phone number or a date.
fn compact(text: Vec<char>) -> Vec<char> {
    let hiragana = |c: char| match c {
        'ァ'..='ヶ' => char::from_u32(u32::from(c) - 0x60).unwrap_or(c),
        _ => c,
    };
    let text: Vec<_> = text.into_iter().map(hiragana).collect();
    // 1,234 is 1234.
    let text = replace(text, |place| {
        let thousands = place.is(|c| c == ',') && place.after(1).run(is_digit) == 3;
        drop_if(thousands && place.follows(is_digit), 1)
    });
    replace(text, |place| {
        let marks = place.run(is_mark);
        if marks == 0 {
            return None;
        }
        let between = place.follows(is_digit) && place.after(marks).is(is_digit);
        Some((marks, if between { "-" } else { "" }.to_owned()))
    })
}

fn kanji_digit(c: char) -> Option<usize> {
    KANJI.chars().position(|digit| digit == c).map(|at| at + 1)
}

/// A number up to 99 in kanji and its length, the longest first.
fn kanji_numbers(place: Place<'_>) -> impl Iterator<Item = (usize, usize)> {
    let digit = |at| {
        place
            .text
            .get(place.at + at)
            .and_then(|&c: &char| kanji_digit(c))
    };
    let ten = |at| place.after(at).is(|c| c == '十');
    let first = digit(0);
    let tens = match first {
        Some(tens) if ten(1) => Some((2, tens * 10)),
        None if ten(0) => Some((1, 10)),
        _ => None,
    };
    let whole = tens.and_then(|(length, tens)| Some((length + 1, tens + digit(length)?)));
    [whole, tens, first.map(|digit| (1, digit))]
        .into_iter()
        .flatten()
}

/// Whether a block number can start here, as after 二丁目 or 二丁目三番.
fn in_address(place: Place<'_>) -> bool {
    let mut before = place.earlier();
    let (last, second) = (before.next(), before.next());
    if (last, second) == (Some('目'), Some('丁')) {
        return true;
    }
    let skipped = match (last, second) {
        (Some('番'), _) => 1,
        (Some('地'), Some('番')) => 2,
        _ => return false,
    };
    let before: Vec<_> = place.earlier().skip(skipped).take(5).collect();
    (1..=3).any(|between| {
        let (number, rest) = before.split_at_checked(between).unwrap_or_default();
        !number.is_empty()
            && number.iter().all(|&c| !is_space(c) && c != '番')
            && rest.starts_with(&['目', '丁'])
    })
}

/// 二 in 二丁目, and 三 and 四 in 二丁目三番四号
fn chome(place: Place<'_>) -> Option<(usize, String)> {
    let found = kanji_numbers(place)
        .find(|(length, _)| place.after(*length).starts("丁目"))
        .or_else(|| {
            let ends = |length| place.after(length).is(|c| matches!(c, '番' | '号'));
            kanji_numbers(place).find(|(length, _)| ends(*length) && in_address(place))
        });
    found.map(|(length, number)| (length, number.to_string()))
}

/// +81 90 and +81 (0)90 are 090.
fn country_code(place: Place<'_>) -> Option<(usize, String)> {
    let is_separator = |c| is_space(c) || is_dash(c);
    if !place.starts("+81") {
        return None;
    }
    let number = place.after(3);
    let number = number.after(number.run(is_separator));
    let open = number.after(number.run(|c| c == '(').min(1));
    let trunk = open.is(|c| c == '0').then(|| {
        let zero = open.after(1);
        let close = zero.after(zero.run(|c| c == ')').min(1));
        close.after(close.run(is_separator))
    });
    let end = trunk
        .filter(|end| end.is(is_digit))
        .or_else(|| number.is(is_digit).then_some(number))?;
    Some((end.at - place.at, "0".to_owned()))
}

/// 3ヶ月 and 三箇月 are 3か月 and 三か月.
fn counter(place: Place<'_>) -> Option<(usize, String)> {
    let counted = |c| is_digit(c) || KANJI.contains(c) || matches!(c, '十' | '何' | '数');
    let found = place.is(|c| matches!(c, 'ヶ' | 'ケ' | 'ヵ' | 'カ' | '箇'))
        && place.follows(counted)
        && place.after(1).is(|c| "月所国年条".contains(c));
    found.then(|| (1, "か".to_owned()))
}

/// 霞ヶ関 and 霞ケ関 are 霞が関.
fn genitive(place: Place<'_>) -> Option<(usize, String)> {
    let han_next = place.after(1).is(is_han);
    let is_last = place.at + 1 == place.text.len();
    let small = place.is(|c| c == 'ヶ') && (han_next || (is_last && place.follows(is_han)));
    let large = place.is(|c| c == 'ケ')
        && han_next
        && place.follows(|c| is_han(c) || matches!(c, 'ぁ'..='ん'));
    (small || large).then(|| (1, "が".to_owned()))
}

/// 1丁目2, 1番地の2 and 1の2 are 1-2.
fn separator(place: Place<'_>) -> Option<(usize, String)> {
    if !place.follows(is_digit) {
        return None;
    }
    let unit = ["丁目", "番地", "番", "号"]
        .into_iter()
        .find(|unit| place.starts(unit))
        .map_or(0, |unit| unit.chars().count());
    let length = unit + place.after(unit).run(|c| c == 'の').min(1);
    if length == 0 {
        return None;
    }
    let length = length + place.after(length).run(is_space);
    let found = place.after(length).is(is_digit);
    found.then(|| (length, "-".to_owned()))
}

/// Whether the number before this place follows a hyphen, as 3 in 1-2-3.
fn after_part(place: Place<'_>) -> bool {
    let digits = place.earlier().take_while(|&c| is_digit(c)).count();
    digits > 0 && place.earlier().nth(digits) == Some('-')
}

/// The usual spelling of a whole text. 1丁目2番3号 is 1-2-3 and not 123.
fn usual_spelling(plain: &[char]) -> Vec<char> {
    // Each character has three bytes, so a pair starts at every sixth.
    let usual = |c: char| {
        let mut places = USUAL.match_indices(c).map(|(at, _)| at);
        let pair = places.find(|at| at % 6 == 0);
        let form = pair.and_then(|at| USUAL.get(at + 3..)?.chars().next());
        form.unwrap_or(c)
    };
    let text: Vec<_> = plain
        .iter()
        .map(|&c| if is_han(c) { usual(c) } else { c })
        .collect();
    let text = replace(text, country_code);
    let text = replace(text, counter);
    let text = replace(text, genitive);
    let text = replace(text, chome);
    let text = replace(text, |place| {
        let found =
            place.is(|c| c == 'ー') && place.follows(is_digit) && place.after(1).is(is_digit);
        found.then(|| (1, "-".to_owned()))
    });
    let text = replace(text, |place| {
        // Look back first. Counting from every place of a long gap is slow.
        if !place.follows(is_kana) {
            return None;
        }
        let gap = place.run(|c| is_space(c) || c == '・');
        drop_if(gap > 0 && place.after(gap).is(is_kana), gap)
    });
    // サーバー is サーバ, but キー is not キ, and メール is not める.
    let text = replace(text, |place| {
        let long = place.earlier().take(3).filter(|&c| is_kana(c)).count() == 3;
        drop_if(
            long && place.is(|c| c == 'ー') && !place.after(1).is(is_kana),
            1,
        )
    });
    let text = compact(replace(text, separator));
    let text = replace(text, |place| {
        if place.starts("号室") && place.follows(is_digit) {
            return drop_if(true, 2);
        }
        drop_if(place.starts("号") && after_part(place), 1)
    });
    replace(text, |place| {
        let two = place.earlier().take(2).filter(|&c| is_digit(c)).count() == 2;
        if place.starts("番地") && (two || after_part(place)) {
            return drop_if(true, 2);
        }
        drop_if(place.starts("番") && after_part(place), 1)
    })
}

/// The spellings under which a text is found.
///
/// The usual spelling depends on what is around a word. タワー is タワー alone
/// but part of パークタワ. So also keep the text almost as it is, which holds
/// every part of it.
#[derive(Clone, Debug)]
pub struct Spellings {
    usual: String,
    light: String,
}

impl Spellings {
    pub fn new(text: &str) -> Self {
        let plain = plain(text);
        Self {
            usual: usual_spelling(&plain).into_iter().collect(),
            light: compact(plain).into_iter().collect(),
        }
    }

    /// Text of marks alone, such as "-", would be found everywhere.
    pub fn is_empty(&self) -> bool {
        self.usual.is_empty() || self.light.is_empty()
    }

    pub fn is_same(&self, other: &Self) -> bool {
        self.usual == other.usual || self.light == other.light
    }
}

/// A term that is prepared once and tested against many texts.
pub struct Finder {
    term: Spellings,
    /// A long number without its hyphens.
    number: Option<String>,
    /// 本町1- for 本町1丁目.
    block: Option<String>,
}

fn joined(text: &str) -> String {
    let text: Vec<_> = text.chars().collect();
    let parts = replace(text, |place| {
        let hyphen = place.is(|c| c == '-') && place.follows(is_digit);
        drop_if(hyphen && place.after(1).is(is_digit), 1)
    });
    parts.into_iter().collect()
}

impl Finder {
    pub fn new(term: Spellings) -> Self {
        // People write a long number, such as a phone number, with or without
        // hyphens. In a short one they matter. 12-3 is not 1-23.
        let long = term.usual.chars().filter(|&c| is_digit(c)).count() >= 7;
        let number = long.then(|| joined(&term.usual));
        // 本町1丁目 is also the start of 本町1-2-3, but not of 本町11-2.
        let block = term
            .usual
            .strip_suffix("丁目")
            .filter(|block| !long && block.ends_with(is_digit))
            .map(|block| format!("{block}-"));
        Self {
            term,
            number,
            block,
        }
    }

    pub fn finds(&self, text: &Spellings) -> bool {
        if text.usual.contains(&self.term.usual) || text.light.contains(&self.term.light) {
            return true;
        }
        if let Some(number) = &self.number {
            return joined(&text.usual).contains(number);
        }
        self.block.as_ref().is_some_and(|block| {
            let starts = text.usual.char_indices().filter(|(at, _)| {
                text.usual
                    .get(*at..)
                    .is_some_and(|rest| rest.starts_with(block.as_str()))
            });
            let whole = |at| {
                let before = text.usual.get(..at).unwrap_or_default();
                !block.starts_with(is_digit) || !before.ends_with(is_digit)
            };
            starts.map(|(at, _)| at).any(whole)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finds(text: &str, term: &str) -> bool {
        Finder::new(Spellings::new(term)).finds(&Spellings::new(text))
    }

    fn is_same(a: &str, b: &str) -> bool {
        Spellings::new(a).is_same(&Spellings::new(b))
    }

    #[test]
    fn spelling_differences_of_the_same_text_match() {
        for (text, term) in [
            ("京都市", "京都"),
            ("Cafe\u{301}", "CAFÉ"),
            ("東京都", "京都"),
            ("Ｋｙｏｔｏ", "kyoto"),
            ("きょうと", "キョウト"),
            ("ｷｮｳﾄ", "きょうと"),
            ("サーバー", "サーバ"),
            ("090-1234-5678", "09012345678"),
            ("09012345678", "０９０−１２３４−５６７８"),
            ("(075) 123 4567", "075-123-4567"),
            ("1丁目2番3号", "1-2-3"),
            ("本町1-2-3", "本町一丁目2番3号"),
            ("本町1ー2ー3", "1丁目2番地の3"),
            ("本町十二丁目3", "12-3"),
            ("本町二十丁目", "20丁目"),
            ("霞ヶ関", "霞が関"),
            ("霞ケ関", "霞ヶ関"),
            ("髙橋", "高橋"),
            ("渡邉", "渡辺"),
            ("㈱例", "(株)例"),
            ("中央区1-2-3 ABCビル501", "中央区1丁目2番3号 ABCビル501号室"),
            ("中央区1丁目2番3号 ABCビル501", "中央区1-2-3 ABCビル501"),
            ("本町1-2-3-101", "本町1丁目2番3号101号室"),
            ("中央区1-2-3 501", "中央区1丁目2番3号501号室"),
            ("本町二丁目三番十四号", "本町2-3-14"),
            ("本町1-2-3", "本町1丁目"),
            ("本町1丁目", "本町1丁目"),
            ("本町12-3", "本町12番の3"),
            ("桜ヶ丘", "桜ヶ"),
            ("3ヶ月", "3か月"),
            ("葛\u{e0100}城市", "葛城市"),
            ("サーバールーム", "サーバー"),
            ("メールアドレス", "メール"),
            ("1,234円", "1234"),
            ("e-mail", "email"),
            // The surroundings of a word change its usual spelling.
            ("パスキー", "キー"),
            ("パークタワー12階", "タワー"),
            ("ABCビル201号室", "201号"),
            ("本町12番3号", "本町12番"),
            ("本町1-2-3 5号棟", "5号棟"),
            ("霞ヶ関", "ヶ関"),
            ("ヒルズタワー", "ヒルズ タワー"),
            ("つつじヶ丘", "つつじが丘"),
            ("つつじケ丘", "つつじヶ丘"),
            ("ユーカリヶ丘", "ユーカリが丘"),
            ("三ヶ月", "三か月"),
            ("本町488", "本町488番地"),
            ("+81 90-1234-5678", "090-1234-5678"),
            ("+81 (0)90-1234-5678", "09012345678"),
            ("서울 특별시", "서울특별시"),
        ] {
            assert!(finds(text, term), "{text} / {term}");
        }
        for (text, term) in [
            ("京都", "東京都"),
            ("1-2-3", "1-3"),
            // A chome alone is not any number that contains its digit.
            ("2-1", "1丁目"),
            ("本町11-2", "1丁目"),
            ("21番", "1丁目2"),
            // The hyphens of a short number matter.
            ("090-1234-5678", "1-2-3"),
            ("9123456", "1-2-3"),
            ("1-23", "12-3"),
            ("1-2-3", "123"),
            // A long vowel mark distinguishes words.
            ("契約をやめる", "メール"),
            ("届くかどうか確認", "カード"),
            ("きょうと", "キー"),
            ("ビール", "ビル"),
        ] {
            assert!(!finds(text, term), "{text} / {term}");
        }
        assert!(is_same("ＴＥＬ", "tel"));
        assert!(is_same("セキュリティ キー", "セキュリティキー"));
        assert!(!is_same("電話番号", "電話"));
    }

    #[test]
    fn every_part_of_a_text_finds_it() {
        for text in [
            "〒604-8571 京都市中京区寺町通御池上る上本能寺前町488番地",
            "渋谷区桜ヶ丘町1丁目12番3号 パークタワー1205号室",
            "髙橋 花子 +81 90-1234-5678",
            "https://shop.example.test/a-b/12-3?x=1",
        ] {
            let all: Vec<_> = text.chars().collect();
            let forms = Spellings::new(text);
            for start in 0..all.len() {
                for length in 1..=all.len() - start {
                    let part: String = all.iter().skip(start).take(length).collect();
                    let term = Spellings::new(&part);
                    assert!(
                        term.is_empty() || Finder::new(term).finds(&forms),
                        "{text} / {part}"
                    );
                }
            }
        }
    }

    #[test]
    fn marks_alone_have_no_spelling() {
        for text in ["", " ", " \u{3000}\t", "-", "・、", "\u{200b}\u{fe0f}"] {
            assert!(Spellings::new(text).is_empty(), "{text:?}");
        }
        assert!(!Spellings::new("ー").is_empty());
    }
}

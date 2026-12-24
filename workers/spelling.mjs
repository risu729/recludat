// Compare text as a person reads it. Two spellings of the same name, address
// or number should match, and a match always shows the stored text.

// Older or variant characters, each followed by its usual form. NFKC keeps
// these apart. Characters that also distinguish common words stay out.
const pairs =
  "髙高﨑崎碕崎嵜崎濵浜濱浜邉辺邊辺齋斎齊斉澤沢廣広德徳國国櫻桜嶋島嶌島冨富眞真龍竜條条鐵鉄圓円榮栄學学縣県區区藏蔵關関瀨瀬瀧滝渕淵淺浅惠恵壽寿寳宝寶宝濟済驒騨柗松舘館應応會会澁渋靜静禮礼與与豐豊";
const usual = new Map(pairs.match(/../gu).map(([variant, form]) => [variant, form]));

const kanji = "一二三四五六七八九";
function number(text) {
  if (!text.includes("十")) return String(kanji.indexOf(text) + 1);
  const [tens, ones] = text.split("十").map((digit) => kanji.indexOf(digit) + 1);
  return String((text.startsWith("十") ? 1 : tens) * 10 + (text.endsWith("十") ? 0 : ones));
}

const kana = "ァ-ヺー";
// 二 in 二丁目, and 三 and 四 in 二丁目三番四号
const chome =
  /(?:[一二三四五六七八九]?十[一二三四五六七八九]?|[一二三四五六七八九])(?=丁目)|(?<=丁目|丁目[^\s番]{1,3}番地?)(?:[一二三四五六七八九]?十[一二三四五六七八九]?|[一二三四五六七八九])(?=番|号)/gu;

const marks = String.raw`\s\p{Pd}−~〜・(),、`;
const betweenDigits = new RegExp(`(?<=\\d)[${marks}]+(?=\\d)`, "gu");
const elsewhere = new RegExp(`(?!(?<=\\d)-(?=\\d))[${marks}]`, "gu");

function plain(text) {
  return text
    .normalize("NFKC")
    .toLowerCase()
    .replace(/[\p{Cf}\p{Variation_Selector}]+/gu, "");
}

// Leave out marks and spaces, except that a single hyphen separates the
// numbers of an address, a phone number or a date.
function compact(text) {
  return text
    .replace(/[ァ-ヶ]/gu, (letter) => String.fromCharCode(letter.charCodeAt(0) - 0x60))
    .replace(/(?<=\d),(?=\d{3}(?!\d))/gu, "")
    .replace(betweenDigits, "-")
    .replace(elsewhere, "");
}

// The usual spelling of a whole text. 1丁目2番3号 is 1-2-3 and not 123.
function usualSpelling(text) {
  return compact(
    plain(text)
      .replace(/\p{sc=Han}/gu, (character) => usual.get(character) ?? character)
      // +81 90 is 090.
      .replace(/\+81[\s\p{Pd}]*(?:\(?0\)?)?[\s\p{Pd}]*(?=\d)/gu, "0")
      // 3ヶ月 and 三箇月 are 3か月 and 三か月. 霞ヶ関 and 霞ケ関 are 霞が関.
      .replace(/(?<=[\d一二三四五六七八九十何数])[ヶケヵカ箇](?=[月所国年条])/gu, "か")
      .replace(/ヶ(?=\p{sc=Han})|(?<=[\p{sc=Han}ぁ-ん])ケ(?=\p{sc=Han})|(?<=\p{sc=Han})ヶ$/gu, "が")
      .replace(chome, number)
      .replace(/(?<=\d)ー(?=\d)/gu, "-")
      // サーバー is サーバ, but キー is not キ, and メール is not める.
      .replace(new RegExp(`(?<=[${kana}])[\\s・]+(?=[${kana}])`, "gu"), "")
      .replace(new RegExp(`(?<=[${kana}]{3})ー(?![${kana}])`, "gu"), "")
      .replace(/(?<=\d)(?:(?:丁目|番地?|号)の?|の)\s*(?=\d)/gu, "-"),
  )
    .replace(/(?<=\d)号室|(?<=-\d+)号/gu, "")
    .replace(/(?<=-\d+|\d\d)番地|(?<=-\d+)番/gu, "");
}

// The usual spelling depends on what is around a word. タワー is タワー alone
// but part of パークタワ. So also keep the text almost as it is, which holds
// every part of it.
export function spellings(text) {
  return [usualSpelling(text), compact(plain(text))];
}

export function sameSpelling(a, b) {
  const other = spellings(b);
  return spellings(a).some((form, index) => form === other[index]);
}

const joined = (text) => text.replace(/(?<=\d)-(?=\d)/gu, "");

// Prepare a term once and test it against the spellings of many texts.
export function finder(term) {
  const [usualTerm, light] = spellings(term);
  const holds = ([text, lightText]) => text.includes(usualTerm) || lightText.includes(light);
  // People write a long number, such as a phone number, with or without
  // hyphens. In a short one they matter. 12-3 is not 1-23.
  if ((usualTerm.match(/\d/gu) ?? []).length >= 7) {
    const long = joined(usualTerm);
    return (forms) => holds(forms) || joined(forms[0]).includes(long);
  }
  // 本町1丁目 is also the start of 本町1-2-3, but not of 本町11-2.
  if (!/\d丁目$/u.test(usualTerm)) return holds;
  const start = usualTerm.slice(0, -2) + "-";
  return (forms) => {
    if (holds(forms)) return true;
    const [text] = forms;
    for (let at = text.indexOf(start); at !== -1; at = text.indexOf(start, at + 1))
      if (!/^\d/u.test(start) || !/\d/u.test(text[at - 1] ?? "")) return true;
    return false;
  };
}

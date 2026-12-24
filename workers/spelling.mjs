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

// One spelling for all common ones. Marks and spaces are left out, except that
// a single hyphen separates the numbers of an address, a phone number or a
// date. So 1丁目2番3号 is 1-2-3 and not 123.
export function spelling(text) {
  return (
    text
      .normalize("NFKC")
      .toLowerCase()
      .replace(/[\p{Cf}\p{Variation_Selector}]+/gu, "")
      .replace(/\p{sc=Han}/gu, (character) => usual.get(character) ?? character)
      // 霞ヶ関, 霞ケ関 and 霞が関 are one place. 3ヶ月 is 3か月.
      .replace(/(?<=\p{sc=Han})[ヶケ](?=\p{sc=Han}|$)/gu, "が")
      .replace(/(?<=\d)[ヶケヵカ箇](?=[月所国年条])/gu, "か")
      .replace(chome, number)
      .replace(/(?<=\d)ー(?=\d)/gu, "-")
      // サーバー is サーバ, but キー is not キ, and メール is not める.
      .replace(new RegExp(`(?<=[${kana}]{3})ー(?![${kana}])`, "gu"), "")
      .replace(/[ァ-ヶ]/gu, (letter) => String.fromCharCode(letter.charCodeAt(0) - 0x60))
      .replace(/(?<=\d),(?=\d{3}(?!\d))/gu, "")
      .replace(/(?<=\d)(?:(?:丁目|番地?|号)の?|の)\s*(?=\d)/gu, "-")
      .replace(/(?<=\d)[\s\p{Pd}−~〜・(),、]+(?=\d)/gu, "-")
      .replace(/(?!(?<=\d)-(?=\d))[\s\p{Pd}−~〜・(),、]/gu, "")
      // The last number of an address may lack its unit.
      .replace(/(?<=\d)号室|(?<=-\d+)(?:番地?|号)/gu, "")
  );
}

export function sameSpelling(a, b) {
  return spelling(a) === spelling(b);
}

const joined = (text) => text.replace(/(?<=\d)-(?=\d)/gu, "");

// Prepare a term once and test it against the spellings of many texts.
export function finder(term) {
  const plain = spelling(term);
  // People write a long number, such as a phone number, with or without
  // hyphens. In a short one they matter. 12-3 is not 1-23.
  if ((plain.match(/\d/gu) ?? []).length >= 7) {
    const number = joined(plain);
    return (text) => text.includes(plain) || joined(text).includes(number);
  }
  // 本町1丁目 is also the start of 本町1-2-3, but not of 本町11-2.
  const start = /\d丁目$/u.test(plain) ? plain.slice(0, -2) + "-" : null;
  return (text) => {
    if (text.includes(plain)) return true;
    if (start === null) return false;
    for (let at = text.indexOf(start); at !== -1; at = text.indexOf(start, at + 1))
      if (!/^\d/u.test(start) || !/\d/u.test(text[at - 1] ?? "")) return true;
    return false;
  };
}

// Compare text as a person reads it. Two spellings of the same name, address
// or number should match, and a match always shows the stored text.

// Older or variant characters, each followed by its usual form. NFKC keeps
// these apart. Characters that also distinguish common words stay out.
const pairs =
  "髙高﨑崎碕崎嵜崎濵浜濱浜邉辺邊辺齋斎齊斉澤沢廣広德徳國国櫻桜嶋島嶌島冨富眞真龍竜條条鐵鉄圓円榮栄學学縣県區区藏蔵關関瀨瀬瀧滝渕淵淺浅惠恵壽寿寳宝寶宝濟済驒騨柗松舘館應応會会澁渋靜静禮礼與与豐豊";
const usual = new Map(pairs.match(/../gu).map(([variant, form]) => [variant, form]));

const digits = "〇一二三四五六七八九";
function number(text) {
  const [tens, ones] = text.includes("十") ? text.split("十") : ["", text];
  const ten = text.includes("十") ? String(tens ? digits.indexOf(tens) : 1) : "";
  return ten + (ones ? String(digits.indexOf(ones)) : ten ? "0" : "");
}

function base(text) {
  return (
    text
      .normalize("NFKC")
      .toLowerCase()
      .replace(/[\s\p{Cf}]+/gu, "")
      .replace(/\p{sc=Han}/gu, (character) => usual.get(character) ?? character)
      // 霞ヶ関, 霞ケ関 and 霞が関 are one place.
      .replace(/(?<=\p{sc=Han})[ヶケ](?=\p{sc=Han})/gu, "が")
      .replace(/[ァ-ヶ]/gu, (kana) => String.fromCharCode(kana.charCodeAt(0) - 0x60))
      .replace(/(?:[一二三四五六七八九]?十)?[一二三四五六七八九]?(?=丁目)/gu, (text) =>
        text ? number(text) : "",
      )
  );
}

// The first form drops marks that people add or leave out, such as hyphens
// in a phone number. The second keeps the parts of a street address apart,
// so that 1丁目2番3号 is 1-2-3 and not 123. It is null without a digit.
export function spellings(text) {
  const plain = base(text);
  const joined = plain.replace(/[\p{Pd}−ー~〜・(),、]+/gu, "");
  if (!/\d/u.test(plain)) return [joined, null];
  const address = plain
    .replace(/(?<=\d)(?:丁目|番地の?|番|号|の(?=\d)|[\p{Pd}−ー])/gu, "-")
    .replace(/-+/gu, "-");
  return [joined, address];
}

export function sameSpelling(a, b) {
  const [joined, address] = spellings(a);
  const [otherJoined, otherAddress] = spellings(b);
  return joined === otherJoined || (address !== null && address === otherAddress);
}

// Prepare a term once and test it against many texts.
export function finder(term) {
  const [joined, address] = spellings(term);
  // 1-2-3号 must find 1-2-3, but 1丁目 must not find every 1.
  const inner = address && /\d-.*-$/u.test(address) ? address.slice(0, -1) : address;
  return ([text, textAddress]) =>
    text.includes(joined) ||
    (inner !== null && textAddress !== null && textAddress.includes(inner));
}

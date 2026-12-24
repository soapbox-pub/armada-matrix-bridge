// Generates vectors for what a message's text and tags draw (code, named links,
// shared times, custom emoji and files) and which reactions are shown, read by
// Armada's own code. Deterministic, so a rerun changes only what Armada changed.
//
//   bun tools/vectors/text.ts > crates/concord/tests/vectors/text.json
//
// ARMADA points at a checkout of the Armada client (default ~/Projects/armada).

import { homedir } from "node:os";

const ARMADA = process.env.ARMADA ?? `${homedir()}/Projects/armada`;
// Vite injects this at build time; some transitive imports read it.
(globalThis as any).__ARMADA_BUILD_CONFIG__ = {};
const lib = (m: string) => import(`${ARMADA}/src/${m}.ts`);

const { splitMarkdownLinks, withoutCode } = await lib("lib/markdown");
const spans = await lib("lib/textSpans/spans");
const emoji = await lib("concord/lib/emojiSet");
const { attachmentImetas, withEditedAttachments } = await lib("lib/editedAttachments");
const { isTextSpanTag, withTextSpanTags } = await lib("lib/textSpans/tags");
const { isSupportedEncryption, parseImetaMap } = await lib("lib/imeta");
const { isRenderableReaction } = await lib("concord/lib/reactionContent");

// A small seeded generator (mulberry32): random cases, the same ones each run.
let state = 0x5eed;
const random = () => {
  state = (state + 0x6d2b79f5) | 0;
  let t = Math.imul(state ^ (state >>> 15), 1 | state);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
};
const pick = <T>(from: readonly T[]): T => from[Math.floor(random() * from.length)];
const some = <T>(from: readonly T[], most: number): T[] => Array.from({ length: Math.floor(random() * (most + 1)) }, () => pick(from));

// ---- code -------------------------------------------------------------------
const CODE = ["`", "``", "```", "````", "~~~", "~~", "\n", "\n", "\\", "\\\\", " ", "a", "js", "js\n", "~~~\n", "```\n", "\n~~~", "\n```", "é", "🌈", "\uFEFF", "\u0085", "\r"];
const code = [
  "",
  "`a`",
  "``a``",
  "\\`a`",
  "\\\\`a`",
  "```js\ncode\n```",
  "```js code```",
  "```\n```",
  "``` ```",
  "~~~\ncode\n~~~",
  "~~~\n~~~",
  "~~~\n~~~\n~~~",
  "x ~~~\ncode\n~~~",
  "~~~js\ncode\n~~~ x\n~~~",
  "``` a\n~~~\n```\n~~~\nb\n~~~",
  ...Array.from({ length: 400 }, () => some(CODE, 14).join("")),
].map((text) => ({ text, without: withoutCode(text) }));

// ---- times ------------------------------------------------------------------
const UNIX = [0, -1, 59, 60, 951782399, 951782400, 951868800, 1618953600, 1618953630, 4102444799, -2203891200, -62167219200, -62167219201, -62162035200, 253402300799, 253402300800];
const utc = [...UNIX, ...Array.from({ length: 150 }, () => Math.floor(random() * 315569519999) - 62167219200)].map((unix) => [unix, spans.timeFallback(unix) ?? null]);

const TIMES = ["<t:1618953600>", "<t:1618953630:R>", "<t:-1:t>", "<t:-0>", "<t:007:D>", "<t:9:x>", "<t:9:>", "<t:>", "<t:-:f>", "<t:253402300800>", "<t:1234567890123>", "<t:5:RR>", "<t:", ">", "`", "```", "\n", " ", "at", "é", "🌈", ":R>"];
const sent = [
  "`<t:5:R>` <t:253402300800:D> <t:9:x>",
  Array.from({ length: 70 }, (_, i) => `<t:${i}>`).join(""),
  ...Array.from({ length: 200 }, () => some(TIMES, 8).join("")),
].map((text) => {
  const { plain, spans: found } = spans.extractTextSpans(text);
  return { text, plain, tags: spans.textSpanTags(found) };
});

const at = (from: number | string, to: number | string, unix: number | string, style: string, ...rest: string[]) => ["time", String(from), String(to), String(unix), style, ...rest];
const T = spans.timeFallback(1618953600) as string; // 20 characters
const S = spans.timeFallback(1618953630) as string; // 23 characters
const received = [
  { content: `🌈 ${T} é ${S}`, tags: [at(25, 48, 1618953630, "R"), at(2, 22, 1618953600, "F")] },
  { content: T, tags: [at(0, 20, 1618953600, "F"), at(0, 20, 1618953600, "R")] },
  { content: T, tags: [at(0, 20, 1618953601, "F")] },
  { content: T, tags: [at(0, 19, 1618953600, "F")] },
  { content: T, tags: [at(1, 21, 1618953600, "F")] },
  { content: T, tags: [at("+0", 20, 1618953600, "F")] },
  { content: T, tags: [at("0000000000", 20, 1618953600, "F")] },
  { content: T, tags: [at("00000000000", 20, 1618953600, "F")] },
  { content: T, tags: [at("", 20, 1618953600, "F")] },
  { content: T, tags: [at(0, 20, "+1618953600", "F")] },
  { content: T, tags: [at(0, 20, "0000000001618953600", "F")] },
  { content: T, tags: [at(0, 20, "00000000001618953600", "F")] },
  { content: T, tags: [at(0, 20, 1618953600, "x")] },
  { content: T, tags: [at(0, 20, 1618953600, "")] },
  { content: T, tags: [at(0, 20, 1618953600, "FF")] },
  { content: T, tags: [at(0, 20, 1618953600, "F", "more")] },
  { content: T, tags: [["time", "0", "20", "1618953600"]] },
  { content: T, tags: [["color", "0", "20", "rainbow"], at(0, 20, 1618953600, "F")] },
  { content: `\`${T}\``, tags: [at(1, 21, 1618953600, "F")] },
  { content: "", tags: [at(0, 0, 0, "f")] },
].map(({ content, tags }) => ({
  content,
  tags,
  read: spans.readTextSpans(tags, content).filter((s: any) => s.kind === "time").map((s: any) => [s.from, s.to, s.unix, s.style]),
}));

// ---- emoji ------------------------------------------------------------------
const hex = (n: number, len: number) => n.toString(16).padStart(len, "a");
const url = (n: number) => `https://blossom.example/${n}`;
const imeta = (n: number, fields: Record<string, string | undefined> = {}) => [
  "imeta",
  ...Object.entries({
    url: url(n), m: "image/png", "encryption-algorithm": "aes-gcm", "decryption-key": hex(n, 64), "decryption-nonce": hex(n, 32), ox: hex(n, 64), ...fields,
  }).flatMap(([name, value]) => (value === undefined ? [] : [`${name} ${value}`])),
];
const TAGS: string[][] = [
  ...["a", "b", "c-d", "e_f"].flatMap((name) => [1, 2, 3, 4].map((n) => ["emoji", name, url(n)])),
  ["emoji", "bad code", url(1)],
  ["emoji", "x".repeat(33), url(2)],
  ["emoji", "", url(1)],
  ["emoji", "a"],
  ["emoji", "a", ""],
  ["emoji", "b", `https://blossom.example/${"u".repeat(2048)}`],
  imeta(1),
  imeta(1),
  imeta(2, { m: "image/gif" }),
  imeta(2, { m: "image/svg+xml" }),
  imeta(3),
  imeta(3, { ox: undefined }),
  imeta(3, { "decryption-key": hex(3, 64).toUpperCase() }),
  imeta(4, { "encryption-algorithm": undefined }),
  ["imeta", ...imeta(4).slice(1), "url https://second.example/ignored", "m text/plain"],
  ["imeta", "nospace", " leading", ...imeta(4).slice(1)],
  ["imeta", "m image/png"],
  ["p", "someone"],
  ["e", "target"],
];
const TEXT = [":a:", ":b:", ":c-d:", ":e_f:", ":", "::", ":a", "b:", " ", "x", "é"];
// One past what a reader takes from a message.
const many = Array.from({ length: 65 }, (_, i) => [["emoji", `m${i}`, url(100 + i)], imeta(100 + i)]).flat();
// Cases name their tags by where they are in `pool`, or a tag it lacks by itself.
const pool = [...TAGS, ...many];
const place = new Map(pool.map((t, i) => [JSON.stringify(t), i]));
const named = (tags: string[][]) => tags.map((t) => place.get(JSON.stringify(t)) ?? t);
const rumors = [many, ...Array.from({ length: 300 }, () => some(TAGS, 8))].map((tags) => {
  const { sealed, plain, rejected } = emoji.readRumorEmoji(tags);
  return {
    tags: named(tags),
    sealed: named([...sealed.values()].flatMap((e: any) => emoji.emojiTags({ shortcode: e.shortcode, image: e.pointer, m: e.m }))),
    plain: named([...plain].map(([code, at]) => ["emoji", code, at])),
    rejected: [...rejected],
    attached: named(attachmentImetas(tags)),
  };
});
const edited = [
  { original: many, edit: [["emoji", "a", url(1)], imeta(1)], text: many.filter((t) => t[0] === "emoji").map((t) => `:${t[1]}:`).join("") },
  ...Array.from({ length: 300 }, () => ({ original: some(TAGS, 8), edit: some(TAGS, 6), text: some(TEXT, 7).join("") })),
];

// ---- named links ------------------------------------------------------------
const LINKS = ["[", "[", "[é", "]", "(", ")", "](https://x.example/a)", "](https://x.example/b)", "](<https://x.example/(c>)", "[d](https://x.example/", "(e)", "\\", "\\\\", "!", "\n", " ", "🌈"];
// Each as `<name|address>`, and an image as its address alone.
const links = [
  "[a](https://x.example)[b](https://x.example/(c)))d",
  "\\![a](https://x.example/) \\\\![a](https://x.example/) !\\[a](https://x.example/)",
  "[a [b](https://x.example/) [](https://x.example/) [c](<https://x.example/(>) [d](ftp://x.example)",
  ...Array.from({ length: 400 }, () => some(LINKS, 12).join("")),
].map((text) => ({
  text,
  shown: splitMarkdownLinks(text).map((part: any) => (part.type === "text" ? part.value : `<${part.text}|${part.url}>`)).join(""),
}));

// ---- files ------------------------------------------------------------------
const base64 = (n: number, bytes: number) => Buffer.from(hex(n, bytes * 2), "hex").toString("base64");
const FIELDS = [
  "url https://x.example/1", "url https://x.example/2", "url ", "url", "m image/png", "m text/plain; charset=utf-8", "name a b.png", "name ", "name",
  "content-warning", "content-warning ", "content-warning gore, sorry", "content-warnings x", "alt a cat", "dim 3x4",
  "encryption-algorithm aes-gcm", "encryption-algorithm AES-GCM", "encryption-algorithm aes-gcm", "encryption-algorithm chacha20", "encryption-algorithm ", "encryption-algorithm",
  `decryption-key ${hex(1, 64)}`, `decryption-key ${hex(2, 64).toUpperCase()} `, `decryption-key ${base64(3, 32)}`, `decryption-key ${base64(4, 32).replace(/=+$/, "").replaceAll("+", "-").replaceAll("/", "_")}`,
  `decryption-key ${hex(5, 62)}`, "decryption-key ", "decryption-key not a key",
  `decryption-nonce ${hex(1, 32)}`, `decryption-nonce ${hex(2, 24)}`, `decryption-nonce ${base64(3, 16)}`, `decryption-nonce ${base64(4, 12)}`, `decryption-nonce ${hex(5, 16)}`, "decryption-nonce ?",
  `ox ${hex(1, 64)}`, `ox ${hex(2, 64).toUpperCase()}`, "ox 12",
];
// Each as its address, type, name, whether it is covered, and the key it opens with:
// "" when it is encrypted but can't be opened.
const files = [
  ["url https://x.example/1", "encryption-algorithm aes-gcm", `decryption-key ${hex(1, 64)}`, `decryption-nonce ${hex(1, 32)}`, `ox ${hex(2, 64).toUpperCase()}`],
  ["url https://x.example/1", "encryption-algorithm AES-GCM", `decryption-key ${base64(3, 32)}`, `decryption-nonce ${base64(4, 12)}`, "content-warning"],
  ...Array.from({ length: 300 }, () => ["url https://x.example/3", ...some(FIELDS, 14)]),
].map((fields) => {
  const [file] = parseImetaMap([["imeta", ...fields]]).values();
  if (!file) return { fields };
  const key = isSupportedEncryption(file.encryption) ? `${file.encryption.key}:${file.encryption.nonce}` : file.encryption && "";
  return { fields, read: [file.url, file.mime ?? null, file.name ?? null, file.spoiler ?? false, key ?? null, file.encryption?.ox ?? null] };
});

// ---- reactions --------------------------------------------------------------
const REACTIONS = ["+", "-", ":", "a", "Z", "9", "_", "~", " ", "\u00a0", "\u200b", "👍", "\uFE0F", "👩‍🚀", "://", "\n", "é", "x".repeat(11), "x".repeat(45)];
// A Channel also drops one that says nothing.
const reactions = [
  "", "+", "-", ":a:", "::", ":a", ":é:", ":a b:", `:${"x".repeat(48)}:`, `:${"x".repeat(49)}:`, "x".repeat(12), "x".repeat(13), "👍".repeat(12), "👍".repeat(13), "http://x", "a\u0085b", "\uFEFF",
  ...Array.from({ length: 200 }, () => some(REACTIONS, 5).join("")),
].map((content) => [content, content !== "" && isRenderableReaction(content)]);

// ---- edits ------------------------------------------------------------------
// One that names no attachment may still say that there are none.
const NONE = [["imeta"], ["imeta"], ["imeta", ""], ["imeta", "url"], ["imeta", "url "]];
const SPANS = [["color", "0", "1", "rainbow"], ["color", "1", "3", "solid", "#ff0000"], ["time", "0", "2", "0", "R"], ["time"]];
const edits = [
  ...edited,
  ...Array.from({ length: 150 }, () => ({ original: some(TAGS, 8), edit: [...some(TAGS, 2), ...some(NONE, 2)], text: some(TEXT, 7).join("") })),
  ...Array.from({ length: 50 }, () => ({ original: [...some(SPANS, 3), ...some(TAGS, 3)], edit: [...some(SPANS, 3), ...some(TAGS, 2)], text: some(TEXT, 7).join("") })),
].map(({ original, edit, text }) => ({
  original: named(original),
  edit: named(edit),
  text,
  tags: named(withTextSpanTags(emoji.withEditedEmoji(withEditedAttachments(original, edit), edit, text), edit.filter(isTextSpanTag))),
}));

const line = (v: unknown) => `    ${JSON.stringify(v)}`;
const list = (name: string, cases: unknown[]) => `  ${JSON.stringify(name)}: [\n${cases.map(line).join(",\n")}\n  ]`;
console.log(`{\n${[list("code", code), list("utc", utc), list("sent", sent), list("received", received), list("pool", pool), list("rumors", rumors), list("edits", edits), list("links", links), list("files", files), list("reactions", reactions)].join(",\n")}\n}`);

// Generates vectors for how Armada reads a message's markdown: its blocks, the styles,
// code and links in each, and what its spoilers hide. Read by Armada's own code, put
// together as its `ChatContent` does. Deterministic, so a rerun changes only what
// Armada changed.
//
//   bun tools/vectors/markdown.ts > crates/concord/tests/vectors/markdown.json
//
// ARMADA points at a checkout of the Armada client (default ~/Projects/armada).

import { homedir } from "node:os";

const ARMADA = process.env.ARMADA ?? `${homedir()}/Projects/armada`;
// Vite injects this at build time; some transitive imports read it.
(globalThis as any).__ARMADA_BUILD_CONFIG__ = {};
const lib = (m: string) => import(`${ARMADA}/src/${m}.ts`);

const { cutSpoilers, isIcannHost, parseInlineRun, splitInlineCode, splitMarkdownBlocks, splitMarkdownLinks } = await lib("lib/markdown");
const { LINK_TOKEN_PATTERN, linkAddress, trackStyles } = await lib("lib/linkPattern");
const { HASHTAG_PATTERN } = await lib("lib/hashtag");
const nip19 = await import(`${ARMADA}/node_modules/nostr-tools/lib/esm/nip19.js`);
const { bech32, bech32m } = await import(`${ARMADA}/node_modules/@scure/base/index.js`);

// ---- how `ChatContent` reads a run of text ----------------------------------
type Part = string | { atom: string[] };
const TOKEN = new RegExp(
  `!\\[[^[\\]]*\\]\\((https?:\\/\\/[^\\s)]+)\\)|(${LINK_TOKEN_PATTERN})|(?:nostr:|@)?((?:npub1|note1|nprofile1|nevent1|naddr1)[023456789acdefghjklmnpqrstuvwxyz]+)|(${HASHTAG_PATTERN})`,
  "giu",
);
const isId = (id: string) => {
  try {
    return !!nip19.decode(id);
  } catch {
    return false;
  }
};

function tokens(segment: string, styles: Set<string>): Part[] {
  const out: Part[] = [];
  let last = 0;
  const text = (value: string) => {
    trackStyles(styles, value);
    out.push(value);
  };
  for (const m of segment.matchAll(TOKEN)) {
    text(segment.slice(last, m.index));
    if (m[3] || m[4]) {
      // An id that says nothing is text.
      out.push(m[4] ? { atom: ["hashtag", m[4]] } : isId(m[3]) ? { atom: ["url", m[0]] } : m[0]);
      last = m.index + m[0].length;
      continue;
    }
    const url = m[1] ?? linkAddress(m[2], styles);
    const end = m.index + (m[1] ? m[0].length : url.length);
    if (!/^(?:https?|wss?):\/\//i.test(url) && !isIcannHost(url.slice(0, url.indexOf("/")).toLowerCase())) {
      out.push(url);
      last = end;
      continue;
    }
    const bracketed = !m[1] && m.index > last && segment[m.index - 1] === "<" && segment[end] === ">";
    if (bracketed) out.push((out.pop() as string).slice(0, -1));
    out.push({ atom: ["url", url] });
    last = end + (bracketed ? 1 : 0);
  }
  text(segment.slice(last));
  return out;
}

function parts(run: string): Part[] {
  const styles = new Set<string>();
  return splitInlineCode(run).flatMap((seg: any): Part[] => {
    if (seg.code) return [{ atom: ["code", seg.value] }];
    return splitMarkdownLinks(seg.value).flatMap((part: any): Part[] => {
      if (part.type === "link") return [{ atom: ["link", part.text, part.url] }];
      if (part.type === "spoof") return ["[", ...tokens(part.text, styles), "](", { atom: ["url", part.url] }, ")"];
      return tokens(part.value, styles);
    });
  });
}

// ---- how it finds the spoilers around more than text (`liftSpoilers`) ----------
type Shape = string | number | null | Shape[];
/** A block of lines: the runs in it, in order, and its shape once theirs are known. */
interface Block {
  type: string;
  runs: Token[][];
  shape: (runs: Shape[][]) => Shape;
}
interface Spoiler {
  hidden: Token[];
}
type Token = Part | Block | Spoiler;
const isBlock = (token: Token): token is Block => typeof token !== "string" && "runs" in token;
const isSpoiler = (token: Token): token is Spoiler => typeof token !== "string" && "hidden" in token;

/** A `||` its own run doesn't pair, which is known by being this one. */
const BARS = { atom: ["||"] };
/** How many of `tokens`, and of those in the blocks among them, are one of `which`. */
const countIn = (tokens: Token[], ...which: unknown[]): number =>
  tokens.reduce((sum, t) => sum + (which.includes(t) ? 1 : 0) + (isBlock(t) ? t.runs.reduce((n, run) => n + countIn(run, ...which), 0) : 0), 0);
const isBlank = (token: Token) => typeof token === "string" && token.trim() === "";

/** Whether a message has any that goes on past its own run, without which its tokens stay. */
let lifted = false;

/** Each run's own pairs, and `BARS` for each mark left over. */
function cut(tokens: Token[]): Token[] {
  const out: Token[] = [];
  let run: Part[] = [];
  const endRun = () => {
    out.push(...cutSpoilers(run).map((part: any) => (part.bars ? BARS : part)));
    run = [];
  };
  for (const token of tokens) {
    if (!isBlock(token)) {
      run.push(token as Part);
      continue;
    }
    endRun();
    const within = (run: Token[]) => (token.type === "quote" ? pair(cut(run)) : token.type === "table" ? cut(run).map((t) => (t === BARS ? "||" : t)) : cut(run));
    out.push({ ...token, runs: token.runs.map(within) });
  }
  endRun();
  return out;
}

/** The last spoiler in another run than the last of the `BARS`, and after it. */
function lastSpoilerApart(message: Token[]): Token | undefined {
  let last: Token | undefined;
  let apart = false;
  const scan = (tokens: Token[]) => {
    for (const token of tokens) {
      if (token === BARS) {
        last = undefined;
        apart = false;
      } else if (isSpoiler(token)) {
        if (apart) last = token;
      } else if (isBlock(token)) {
        apart = true;
        for (const run of token.type === "table" ? [] : token.runs) {
          scan(run);
          apart = true;
        }
      }
    }
  };
  scan(message);
  return last;
}

/** The marks left over, two by two. */
function pair(message: Token[]): Token[] {
  let left = countIn(message, BARS);
  const last = lastSpoilerApart(message);
  let open: { at: Token[]; index: number; hides: boolean } | undefined;
  const walk = (tokens: Token[], opens: boolean): Token[] => {
    const out: Token[] = [];
    let hidden: Token[] = [];
    const endHidden = () => {
      const hides = !!open && !hidden.every(isBlank);
      if (hides) {
        lifted = true;
        open!.hides = true;
        open!.at[open!.index] = "";
      }
      out.push(...(hides ? [{ hidden }] : hidden));
      hidden = [];
    };
    for (const token of tokens) {
      if (token === BARS) {
        endHidden();
        left--;
        if (open) {
          if (!open.hides) out.push(BARS);
          open = undefined;
          opens = true;
        } else if (opens && (left > 0 || last)) {
          open = { at: out, index: out.push("||") - 1, hides: false };
        } else {
          out.push(BARS);
        }
      } else if (isBlock(token) && countIn([token], BARS, last) > 0) {
        endHidden();
        out.push({ ...token, runs: token.runs.map((run) => walk(run, false)) });
      } else if (open) {
        hidden.push(...(isSpoiler(token) ? token.hidden : [token]));
        if (token !== last) continue;
        endHidden();
        open = undefined;
      } else {
        out.push(token);
      }
    }
    endHidden();
    return out;
  };
  return walk(message, true);
}

// ---- what is read, as the test has it ----------------------------------------
// Text is without its white space, which is dropped here and there around blocks, and
// a spoiler around blocks is one around each run in them.
function add(out: Shape[], shape: Shape) {
  if (typeof shape === "string" && typeof out.at(-1) === "string") out.push((out.pop() as string) + shape);
  else if (shape !== "") out.push(shape);
}

function inline(nodes: any[]): Shape[] {
  const out: Shape[] = [];
  for (const node of nodes) {
    if (node.type === "text") add(out, node.value.replace(/\s+/g, ""));
    else if (node.type === "atom") node.atom === BARS.atom ? add(out, "||") : out.push(node.atom);
    else out.push([node.type, ...inline(node.children)]);
  }
  return out;
}

/** `shapes`, all of which are hidden, without the spoilers in them. */
function uncovered(shapes: Shape[]): Shape[] {
  const out: Shape[] = [];
  for (const shape of shapes) {
    if (!Array.isArray(shape) || !["spoiler", "strong", "em", "u", "s"].includes(shape[0] as string)) add(out, shape);
    else if (shape[0] === "spoiler") uncovered(shape.slice(1)).forEach((inner) => add(out, inner));
    else out.push([shape[0], ...uncovered(shape.slice(1))]);
  }
  return out;
}

/** The shapes of a list of tokens: of the blocks in it, and of the runs between. */
function shapes(tokens: Token[], hidden = false): Shape[] {
  const out: Shape[] = [];
  let run: Part[] = [];
  const said = () => {
    const said = inline(parseInlineRun(run.map((part) => (part === BARS ? "||" : part))));
    run = [];
    return hidden && said.length > 0 ? [["spoiler", ...uncovered(said)]] : said;
  };
  const flush = () => {
    const text = said();
    if (text.length > 0) out.push(["text", ...text]);
  };
  const read = (tokens: Token[], covered: boolean) => {
    for (const token of tokens) {
      if (isBlock(token)) {
        flush();
        const all = covered || hidden;
        if (token.type === "code" && all) out.push(["text", ["spoiler", ...((token.shape([]) as Shape[])[2] as string).split("\n").filter((line) => line.trim()).map((line) => ["code", line])]]);
        else if (token.type === "quote") out.push(token.shape([shapes(token.runs[0], all)]));
        else out.push(token.shape(token.runs.map((run) => shapes(run, all).flatMap((text) => (text as Shape[]).slice(1)))));
      } else if (isSpoiler(token)) {
        // The runs of it that say something, each as one atom of the run it is in.
        let part: Token[] = [];
        const endPart = () => {
          if (!part.every(isBlank)) run.push({ atom: ["spoiler", ...uncovered(inline(parseInlineRun(part)))] as string[] });
          part = [];
        };
        for (const inner of token.hidden) {
          if (!isBlock(inner)) {
            part.push(inner);
            continue;
          }
          endPart();
          read([inner], true);
        }
        endPart();
      } else {
        run.push(token as Part);
      }
    }
  };
  read(tokens, false);
  flush();
  return out;
}

const line = (type: string, text: string): Block => ({ type, runs: [parts(text)], shape: ([said]) => [type, ...said] });

function listOf(l: any): Block {
  const items = l.items.map((item: string, i: number) => ({ run: parts(item) as Token[], under: l.children?.[i] && listOf(l.children[i]) }));
  return {
    type: "list",
    runs: items.flatMap((item: any) => [item.run, ...(item.under?.runs ?? [])]),
    shape: (runs) => {
      const rest = [...runs];
      return ["list", l.ordered ? l.start : null, ...items.map((item: any) => [rest.shift()!, ...(item.under ? [item.under.shape(rest.splice(0, item.under.runs.length))] : [])])];
    },
  };
}

function tokensOf(blocks: any[]): Token[] {
  return blocks.flatMap((block): Token[] => {
    switch (block.type) {
      // One text goes on in the next.
      case "text":
        return parts(block.text);
      case "quote":
        return [{ type: "quote", runs: [tokensOf(block.blocks)], shape: ([said]) => ["quote", ...said] }];
      case "heading":
        return [line(`h${block.level}`, block.text)];
      case "subtext":
        return [line("subtext", block.text)];
      case "list":
        return [listOf(block)];
      case "table": {
        const rows: string[][] = [block.header, ...block.rows];
        const width = block.header.length;
        return [{ type: "table", runs: rows.flat().map(parts), shape: (cells) => ["table", ...rows.map((_, r) => cells.slice(r * width, (r + 1) * width))] }];
      }
      case "code":
        return [{ type: "code", runs: [], shape: () => ["code", block.lang ?? "", block.code] }];
      default:
        return [{ type: "rule", runs: [], shape: () => ["rule"] }];
    }
  });
}

function read(text: string): Shape[] {
  const tokens = tokensOf(splitMarkdownBlocks(text));
  lifted = false;
  const out = pair(cut(tokens));
  return shapes(lifted ? out : tokens);
}

// ---- cases --------------------------------------------------------------------
// A small seeded generator (mulberry32): random cases, the same ones each run.
let state = 0x5eed;
const random = () => {
  state = (state + 0x6d2b79f5) | 0;
  let t = Math.imul(state ^ (state >>> 15), 1 | state);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
};
const some = (from: readonly string[], most: number) => Array.from({ length: 1 + Math.floor(random() * most) }, () => from[Math.floor(random() * from.length)]).join("");

// A pubkey's id, and others as `kind length value`, whole or not.
const KEY = "11".repeat(32);
const id = (name: string, hex: string, code = bech32) => code.encode(name, code.toWords(Buffer.from(hex, "hex")), 10_000);
const NPUB = id("npub", KEY);
const wrong = (text: string) => text.slice(0, -1) + (text.endsWith("q") ? "p" : "q");
const RELAY = `01ff${"61".repeat(255)}`;
const IDS = [
  NPUB, wrong(NPUB), NPUB.toUpperCase(), `${NPUB.slice(0, 9)}${NPUB.slice(9).toUpperCase()}`, id("npub", KEY, bech32m), id("npub", "11"), id("note", ""), "npub1qqqqqq", "npub1qq",
  id("nprofile", `0020${KEY}`), id("nprofile", `0020${KEY}${RELAY.repeat(4)}`), id("nprofile", `0020${KEY}${RELAY.repeat(12)}`), id("nprofile", `0020${KEY}0000`), id("nprofile", `00000020${KEY}`),
  id("nprofile", `0020${KEY}00`), id("nprofile", `0020${KEY}0105`), id("nprofile", `0021${KEY}00`), id("nprofile", `01026161`), id("nprofile", ""),
  id("nevent", `0020${KEY}`), id("nevent", `0020${KEY}0220${KEY}030400000001`), id("nevent", `0020${KEY}0202aaaa`), id("nevent", `0020${KEY}030101`), id("nevent", `0020${KEY}ff00`),
  id("naddr", `00000220${KEY}030400007530`), id("naddr", `0220${KEY}030400007530`), id("naddr", `0001610220${KEY}`), id("naddr", `000161030400007530`), id("naddr", `0001610220${KEY}03020001`),
  bech32.encode("npub", [...bech32.toWords(Buffer.from(KEY, "hex")), 0], 100), bech32.encode("npub", bech32.toWords(Buffer.from(KEY, "hex")).with(-1, 1), 100),
];

const BLOCKS = [
  "\n", "\n", "\n", "\n", "\n\n", "\n- ", "\n  - ", "\n    - ", "\n1. ", "\n  2) ", "\n\t* ", "\n> ", "\n> > ", "\n>>> ", ">", "\n# ", "\n### ", " ##", "\n#", "\n-# ", "\n---", "\n===", "\n* * *",
  "\n|a|b|\n|-|:-:|\n", "\n|", "|", "-|", "\\|", "```", "```js\n", "\n```", "\n~~~\n", "~~~", "`", "``", "a", "b", "1", " ", " ", "**", "||", "_", "~~", "[a](https://x.co/", ")", "https://x.co/a", "\r", "\u2028", "\ufeff", "\x85",
];
const STYLES = ["*", "*", "**", "**", "***", "_", "_", "__", "__", "~~", "~~", "||", "||", "||", "|", "`", "\\", "a", "b", "é", "1", " ", " ", " ", "\n", ".", "\ufeff", "\x85"];
const LINKS = [
  "[", "[", "](https://x.co/c)", "](https://x.co/c)", "](<https://x.co/(d>)", "https://x.co/a", "https://x.co/a_b_", "x.co/b", "package.json/x", "https://y.co/", "¯\\_(ツ)_/¯", "¯\\\\_(ツ)_/¯",
  "*", "**", "_", "__", "~~", "||", "`", "\\", "\\\\", "a", " ", " ", ".", "!", "![", "(", ")", "]", "<", ">", "#a", "#é-_b", "\ufeff", "\x85", `nostr:${NPUB}`, `@${wrong(NPUB)}`,
];
const cases = [
  "|||a|||",
  "||a|||",
  "||a\n\nb||",
  "\\||a||",
  "||a **b|| c**",
  "||a||_b_",
  "||_a_||",
  "| a || b |\n|-|-|",
  "``` ```\n===",
  "||a\n# ``` ```b||",
  "https://x.co/```js\n```js",
  "~~~\n \n~~~\n~~~\n``` ~~~\n- a",
  "`` `a` ``",
  "2*3*4 snake_case_x __init__ **a*b**",
  "[x.co](https://y.co/) [x.co/a](https://x.co/) [package.json](https://x.co/) [http://package.json](https://x.co/)",
  "[https://y.co/](<https://x.co/(d>) __.x.co/b_ -a.x.co/b",
  "**https://x.co/a** _https://x.co/b_ (https://x.co/c_(d)) https://x.co/e_.",
  "a\n---\nb\n\n---\n1. a\n- b\n   - c\n     1) d\n- e",
  `${"> ".repeat(10)}a`,
  Array.from({ length: 8 }, (_, i) => `${"  ".repeat(i)}- a`).join("\n"),
  `|${"a|".repeat(33)}\n|${"-|".repeat(33)}`,
  `|${"a|".repeat(32)}\n|${"-|".repeat(32)}${"\n|b|".repeat(64)}`,
  "- a\r\n- b\r\n-  \u2028\n-  \r\n-  \ufeff\n# a\u2028b\n-#\x85a\n-#\ufeffa",
  "![a![b](https://x.co/a) ![a]b](https://x.co/b)",
  "a ||b\n- c\n- d|| e\n- f",
  "||\n# a\n> - **b** ||c||\n\n||\nd",
  "||```js\na\n\n  b\n```|| c || d",
  "||\n|a|\\|\\|b\\|\\||\n|-|-|\n|c||\n||\nd",
  "**a ||b** c|| ||d||",
  "- a || b\n\nc || d",
  "> a ||\n>\n> - || b\n\nc || d",
  "> a ||b\n>\n> - c|| d || e\n\nf || g",
  "a ||\n\n|| b\n- c|| d",
  "a || b\n- c ||d|| e",
  "||a\n- b|| c || d",
  "||a\n- b|| ||c\n- d|| e",
  "||a\n> b|| c\n> - d|| e",
  "> - a || b\n> ||c\n> - d|| e\n\n> - ||f|| g",
  "> a ||b\n> - ||c|| d\n\n- e ||f|| g",
  "a || b *||c||* d\n|e|\n|-|\n|\\|\\|f\\|\\||\ng",
  "**||*~~a||b||~~***||c",
  "[a](https://x.co/a\ufeffb) https://x.co/a\ufeffb https://x.co/a\x85b",
  ...IDS.map((id) => `nostr:${id} *a*${id}_b_ @${id}`),
  ...[BLOCKS, STYLES, LINKS].flatMap((from) => Array.from({ length: 400 }, () => some(from, 14))),
].map((text) => ({ text, read: read(text) }));

console.log(`[\n${cases.map((c) => `  ${JSON.stringify(c)}`).join(",\n")}\n]`);

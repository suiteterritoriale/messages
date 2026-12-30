import { describe, expect, it } from "vitest";
import {
  ANY,
  DIGIT,
  DOT,
  either,
  findFirst,
  INLINE_SPACE,
  LINE_END,
  LINE_START,
  maybe,
  NON_SPACE,
  pattern,
  patternIgnoringCase,
  some,
  SPACE,
  text,
} from "./matcher";
import { findReplyHeader } from "./constants";

describe("findFirst", () => {
  const CASES = [
    [pattern(text("ab")), /ab/],
    [pattern(text("a", "ab"), text("c")), /(a|ab)c/],
    [patternIgnoringCase(text("é"), text("ß")), /éß/i],
    [pattern(LINE_START, text("a"), LINE_END), /^a$/m],
    [pattern(LINE_START, some(INLINE_SPACE, 0, 2), text("a")), /^[^\S\r\n]{0,2}a/m],
    [pattern(text("a"), some(DOT, 1, 3), text("b")), /a.{1,3}b/],
    [pattern(text("a"), some(ANY, 1, 3), text("b")), /a[\s\S]{1,3}b/],
    [pattern(text("a"), some(SPACE, 0, Infinity), text("b")), /a\s*b/],
    [pattern(some(NON_SPACE, 2, 3), text(" "), some(DIGIT, 2)), /\S{2,3} \d{2}/],
    [pattern(text("a"), maybe(text("b"), some(DIGIT)), text("a")), /a(b\d)?a/],
    [pattern(either([text("a"), some(DOT)], [text("b")]), text("1")), /(a.|b)1/],
  ] as const;

  it("finds what the equivalent regular expression does", () => {
    const alphabet = ["a", "b", "c", "A", "é", "É", "ß", "1", "2", " ", "\t", "\n", "\r", "\u2028", "\u00a0"];
    let seed = 1;
    const random = (max: number) => {
      seed = (seed * 48271) % 2147483647;
      return seed % max;
    };
    let found = 0;
    for (let round = 0; round < 3000; round += 1) {
      const value = Array.from({ length: random(14) }, () => alphabet[random(alphabet.length)]).join("");
      for (const [steps, regex] of CASES) {
        const expected = value.search(regex);
        if (expected !== -1) found += 1;
        expect(findFirst([steps], value), `${regex} in ${JSON.stringify(value)}`).toBe(expected);
      }
    }
    expect(found).toBeGreaterThan(1000);
  });

  it("gives the first match of all the patterns", () => {
    expect(findFirst([pattern(text("c")), pattern(text("b")), pattern(text("x"))], "abc")).toBe(1);
    expect(findFirst([pattern(text("x"))], "abc")).toBe(-1);
    expect(findFirst([pattern(text("x"))], "")).toBe(-1);
  });
});

describe("findReplyHeader", () => {
  it.each([
    "On Mon, 8 Jun 2026 at 14:30, Alice <alice@example.com> wrote:",
    "> in a message dated 1/2/2026, Alice SENT :",
    "Le lun. 8 juin 2026 à 14:30, Alice <alice@example.com> a écrit :",
    "El lun, 8 jun 2026 a las 14:30, Alice (<alice@example.com>) escribió:",
    "Il giorno lun 8 giu 2026 alle 14:30 Alice ha scritto:",
    "Em seg., 8 de jun. de 2026 às 14:30, Alice escreveu:",
    "Am Mo., 8. Juni 2026 um 14:30 Uhr schrieb Alice <alice@example.com>:",
    "Op ma 8 jun. 2026 om 14:30 schreef Alice\u00a0<alice@example.com>:",
    "W dniu 8.06.2026 o 14:30, Alice pisze:",
    "dnia 8 czerwca 2026 14:30 Alice napisał(a):",
    'Den mån 8 juni 2026 kl 14:30 skrev "Alice" <alice@example.com>:',
    "Vào Th 2, 8 thg 6, 2026 đã viết Alice <alice@example.com>:",
    "pe 8. kesäk. 2026 klo 14.30 Alice (alice@example.com) kirjoitti:",
    "在 2026年6月8日，14:30，Alice 写道：",
    "Alice <alice@example.com> skrev følgende den 8. juni 2026 14:30:",
    "Dne 8.6.2026 14:30, Alice <alice@example.com> napsal(a):",
    '8 июня 2026 г., 14:30, пользователь "Alice" <alice@example.com> написал:',
    "8. 6. 2026 o 14:30 používateľ Alice (<alice@example.com>) napísal:",
    'Den 8 juni 2026 14:30 skrev "Alice" <alice@example.com> följande:',
    '"Alice" <alice@example.com>, 8 Haz 2026 Pzt, 14:30 tarihinde şunu yazdı:',
    "2026. jún. 8. 14:30 időpontban Alice <alice@example.com> ezt írta:",
    "Alice <alice@example.com> schrieb:",
    "Alice on Monday at 14:30 wrote:",
    "From: Alice <alice@example.com>",
    "De : Alice\n<alice@example.com>",
    "2026. 6. 8. 14:30, Alice 작성:",
    "2026/06/08 14:30、Aliceのメッセージ:",
    "2026-06-08 14:30 GMT+02:00 Alice <alice@example.com>:",
    '08.06.2026 14:30 "Alice" <alice@example.com>:',
    '14:30, 8 June 2026, "Alice" <alice@example.com>:',
    "8.6.2026 14:30 Alice alice@example.com:",
    "8/6/2026 14:30 Alice alice@example.com:",
    "Mon, 8 Jun 2026 14:30:51 +0200 Alice <alice@example.com>:",
    "-----Original Message-----",
    ">  ---- Ursprüngliche Nachricht ----",
  ])("finds %j", (header) => {
    // Some patterns begin with the line break before.
    expect([7, 8]).toContain(findReplyHeader(`Hello,\n\n${header}\n`));
  });

  it.each([
    "\n_____\n", "\n  -----  \n", "\r\n> quoted\r\n",
    "\nFrom: Alice\nSent: Monday\nTo: Bob\nSubject: Hello\n",
  ])("finds the separator %j", (separator) => {
    expect(findReplyHeader(`Hello${separator}`)).toBe(5);
  });

  it.each([
    "Hello", "On Monday, we wrote a letter.", "On Monday at noon\nBob\nwrote:", "The words --- original message", "a > b",
    "From: Alice", "See 8/6/2026 for alice@example.com", `On ${"x".repeat(1100)} wrote:`,
  ])("finds nothing in %j", (value) => {
    expect(findReplyHeader(value)).toBe(-1);
  });

  // Each made a regular expression backtrack.
  it.each([
    ["on ", 60_000], ["on a wrote ", 20_000], ["am a schrieb <a> ", 12_000], ["in a message dated a\n", 10_000],
    ['den a skrev "a" <a> ', 10_000], ["1/1/1 a@", 25_000], ["a@a", 60_000], ["1", 200_000], ["\n", 200_000],
    [" ", 200_000], ["-", 200_000], ["\n>", 100_000], ["From: a\nSent: a\nTo: a\n", 9_000], ["在", 200_000],
    ["aaa, 1 aaa 2026 1:11 @", 9_000], ["2026-01-01 11:11 GMT a@", 9_000], ['11:11 2026 "<> ', 13_000],
  ])("reads %j repeated %d times without freezing", (unit, count) => {
    const start = performance.now();
    findReplyHeader(`x${unit.repeat(count)}`);
    expect(performance.now() - start).toBeLessThan(3000);
  });
});

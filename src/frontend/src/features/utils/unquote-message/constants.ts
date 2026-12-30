import {
  ANY,
  DASH,
  DIGIT,
  DOT,
  either,
  findFirst,
  GREATER_THAN,
  IN_LINE,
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
  UNDERSCORE,
} from "./matcher";

/**
 * Patterns for detecting forwarded messages in different languages
 * These indicate the content is a forward rather than a reply
 */
export const FORWARD_PATTERNS = [
  // English
  /^>?-*\s*forwarded\s+message/i,
  /^>?\s*begin\s+forwarded\s+message/i,
  /^>?\s*fwd:/i,
  // French
  /^>?\s*début\s+du\s+message\s+réexpédié/i,
  /^>?-*\s*message\s+transféré/i,
  /^>?\s*tr:/i,
  // German
  /^>?-*\s*weitergeleitete\s+nachricht/i,
  /^>?\s*wg:/i,
  // Spanish
  /^>?-*\s*mensaje\s+reenviado/i,
  /^>?\s*rv:/i,
  // Italian
  /^>?-*\s*messaggio\s+inoltrato/i,
  // Portuguese
  /^>?-*\s*mensagem\s+encaminhada/i,
  // Dutch
  /^>?-*\s*doorgestuurd\s+bericht/i,
  // Polish
  /^>?-*\s*wiadomość\s+przekazana/i,
  // Russian
  /^>?-*\s*пересланное\s+сообщение/i,
  // Japanese
  /^>?-*\s*転送されたメッセージ/i,
  // Chinese
  /^>?-*\s*转发的邮件/i,
];

const space = some(SPACE);
const spaces = some(SPACE, 1, Infinity);
const optionalSpace = some(SPACE, 0, 1);
const optionalSpaces = some(SPACE, 0, Infinity);
const indent = some(INLINE_SPACE, 0, 20);
// A name, a date or an address, on one line.
const words = some(DOT, 1, 500);
const optionalWords = some(DOT, 0, 500);
const char = some(DOT);
const digits = (count: number) => some(DIGIT, count);
const newline = either([text("\r\n")], [text("\n")]);
const opening = text("[", "|", "<");
const closing = text("]", "|", ">");

/** `NAME DATE, NAME verb:`, as "On Monday, Bob wrote:" */
const introduction = (first: string[], verbs: string[]) =>
  patternIgnoringCase(
    LINE_START, some(GREATER_THAN, 0, Infinity), some(DASH, 0, Infinity), indent,
    text(...first), space, words, space, words, text(...verbs), optionalSpaces, text(":"),
  );
const separator = (chars: number) =>
  pattern(newline, indent, some(chars, 5, Infinity), optionalSpaces, newline);
const clock = [some(DIGIT, 1, 2), text(":"), digits(2)];

/**
 * Standard reply patterns in different languages
 * These patterns match common email reply headers
 * Ported from Python unquotemail library
 */
const REPLY_PATTERNS = [

  // ==================== Main Language Patterns ====================
  // English - On DATE, NAME <EMAIL> wrote:
  introduction(["on", "in a message dated"], ["wrote", "sent"]),
  // French - Le DATE, NAME a écrit:
  introduction(["le"], ["écrit"]),
  // Spanish - El DATE, NAME escribió:
  introduction(["el"], ["escribió"]),
  // Italian - Il DATE, NAME scritto:
  introduction(["il"], ["scritto"]),
  // Portuguese - Em DATE, NAME escreveu:
  introduction(["em"], ["escreveu"]),
  // German - Am DATE schrieb NAME <EMAIL>:
  patternIgnoringCase(
    LINE_START, indent, text("am"), space, words, space, text("schrieb"), words,
    optionalSpace, text("[", "<"), words, text("]:", ">:"),
  ),
  // Dutch - Op DATE, schreef NAME <EMAIL>:
  patternIgnoringCase(
    LINE_START, indent, text("op"), space, some(ANY, 1, 500), text("schreef", "verzond", "geschreven"),
    some(IN_LINE, 1, Infinity), text(":"),
  ),
  // Polish - W dniu DATE, NAME pisze|napisał:
  patternIgnoringCase(
    LINE_START, indent, either([text("w"), space, text("dniu")], [text("dnia")]), space, some(ANY, 1, 500),
    text("pisze:", "napisał:", "napisał(a):"),
  ),
  // Swedish/Danish - Den DATE skrev NAME <EMAIL>:
  patternIgnoringCase(
    LINE_START, indent, maybe(either([text("den")], [text("d"), char])), optionalSpace, words, optionalSpace,
    text("skrev"), optionalSpace, text('"'), words, text('"'), indent, opening, words, closing, optionalSpace, text(":"),
  ),
  // Vietnamese - Vào DATE đã viết NAME <EMAIL>:
  patternIgnoringCase(
    LINE_START, indent, text("vào"), space, words, space, text("đã viết"), space, words, text(":"),
  ),
  // Finnish - pe DATE NAME <EMAIL> kirjoitti:
  patternIgnoringCase(LINE_START, indent, text("pe"), space, words, space, words, text("kirjoitti:")),
  // Chinese - 在 DATE, TIME, NAME 写道：
  pattern(LINE_START, text("在"), some(ANY, 1, 500), text("写道：")),

  // ==================== Outlook 2019 Patterns ====================
  // Outlook 2019 (Norwegian)
  pattern(
    LINE_START, optionalSpace, words, indent, opening, words, closing, optionalSpace, text("skrev følgende den"),
    optionalSpace, words, optionalSpace, text(":"),
  ),
  // Outlook 2019 (Czech)
  patternIgnoringCase(
    LINE_START, optionalSpace, text("dne"), optionalSpace, words, text(","), optionalSpace, words, optionalSpaces,
    opening, words, closing, optionalSpace, text("napsal(a)"), optionalSpace, text(":"),
  ),
  // Outlook 2019 (Russian)
  patternIgnoringCase(
    LINE_START, optionalSpace, words, optionalSpace, text("пользователь"), optionalSpace, text('"'), words, text('"'),
    optionalSpaces, opening, words, closing, optionalSpace, text("написал"), optionalSpace, text(":"),
  ),
  // Outlook 2019 (Slovak)
  patternIgnoringCase(
    LINE_START, optionalSpace, words, optionalSpace, text("používateľ"), optionalSpace, words, optionalSpaces,
    text("("), opening, words, closing, text(")"), optionalSpace, text("napísal"), optionalSpace, text(":"),
  ),
  // Outlook 2019 (Swedish)
  pattern(
    optionalSpace, text("Den"), optionalSpace, words, optionalSpace, text("skrev"), optionalSpace, text('"'), words,
    text('"'), optionalSpaces, opening, words, closing, optionalSpace, text("följande"), optionalSpace, text(":"),
  ),
  // Outlook 2019 (Turkish)
  patternIgnoringCase(
    LINE_START, optionalSpace, text('"'), words, text('"'), optionalSpaces, opening, words, closing, text(","),
    optionalSpace, words, optionalSpace, text("tarihinde şunu yazdı"), optionalSpace, text(":"),
  ),
  // Outlook 2019 (Hungarian)
  patternIgnoringCase(
    LINE_START, optionalSpace, words, optionalSpace, text("időpontban"), optionalSpace, words, optionalSpaces,
    text("[", "|", "<", "("), words, text("]", "|", ">", ")"), optionalSpace, text("ezt írta"), optionalSpace, text(":"),
  ),

  // ==================== Additional Patterns ====================
  // NAME <EMAIL> schrieb:
  patternIgnoringCase(
    LINE_START, words, space, text("<"), words, text(">"), space, text("schrieb"), optionalSpace, text(":"),
  ),
  // NAME on DATE wrote:
  patternIgnoringCase(
    LINE_START, words, space, text("on"), optionalWords, text("at"), optionalWords, text("wrote:"),
  ),
  // "From: NAME <EMAIL>" (multiple languages)
  patternIgnoringCase(
    LINE_START, indent, text("from", "van", "de", "von", "da"), optionalSpace, text(":"), words, optionalSpace,
    maybe(text("\n")), indent, text("[", "<"), words, text("]", ">"),
  ),

  // ==================== Date Starting Patterns ====================
  // Korean - DATE TIME NAME 작성:
  pattern(LINE_START, text("20"), digits(2), text("."), words, space, text("작성:"), LINE_END),
  // Japanese - DATE TIME、NAME のメッセージ:
  pattern(LINE_START, text("20"), digits(2), text("/"), words, text("のメッセージ:")),
  // ISO Date format - 20YY-MM-DD HH:II GMT+01:00 NAME <EMAIL>:
  pattern(
    LINE_START, text("20"), digits(2), text("-"), digits(2), char, digits(2), char, digits(2), text(":"), digits(2),
    maybe(text("\n")), optionalWords, text(">:"),
  ),
  // European Date format - DD.MM.20YY HH:II NAME <EMAIL>
  pattern(
    LINE_START, digits(2), char, digits(2), char, text("20"), digits(2), optionalWords, digits(2), char, digits(2),
    optionalWords, text('"'), optionalSpaces, text("<"), optionalWords, text(">"), optionalSpaces, text(":"),
  ),
  // Time first format - HH:II, DATE, NAME <EMAIL>:
  pattern(
    LINE_START, digits(2), text(":"), digits(2), optionalWords, digits(4), optionalWords, text('"'), optionalSpaces,
    text("<"), optionalWords, text(">"), optionalSpaces, text(":"),
  ),
  // Russian format - 02.04.2012 14:20 пользователь "bob@example.com" <bob@xxx.mailgun.org> написал:
  ...["/", "."].map((mark) => pattern(
    some(DIGIT, 1, Infinity), text(mark), some(DIGIT, 1, Infinity), text(mark), some(DIGIT, 1, Infinity),
    some(IN_LINE, 0, 500), space, some(NON_SPACE, 1, Infinity), text("@"), some(NON_SPACE, 1, Infinity), text(":"),
  )),
  // ISO 8601 with timezone - 2014-10-17 11:28 GMT+03:00 Bob <bob@example.com>:
  patternIgnoringCase(
    digits(4), text("-"), digits(2), text("-"), digits(2), spaces, digits(2), text(":"), digits(2), spaces, text("GMT"),
    some(IN_LINE, 0, 500), space, some(NON_SPACE, 1, Infinity), text("@"), some(NON_SPACE, 1, Infinity), text(":"),
  ),
  // RFC 2822 format - Thu, 26 Jun 2014 14:00:51 +0400 Bob <bob@example.com>:
  pattern(
    some(NON_SPACE, 3, 10), text(","), spaces, some(DIGIT, 1, 2), spaces, some(NON_SPACE, 3, 10), spaces,
    text("20"), digits(2), maybe(text(",")), spaces, ...clock, maybe(text(":"), digits(2)),
    some(IN_LINE, 0, 200), text("@"), some(NON_SPACE, 1, Infinity), text(":"),
  ),

  // ==================== Dash Delimiter Patterns ====================
  // Original Message delimiter (multi-language)
  patternIgnoringCase(
    LINE_START, some(GREATER_THAN, 0, 1), indent, some(DASH, 3, 12), optionalSpaces,
    text(
      "original message",
      "reply message",
      "original text",
      "message d'origine",
      "original email",
      "ursprüngliche nachricht",
      "original meddelelse",
      "original besked",
      "original meddelande",
      "originalbericht",
      "originalt meddelande",
      "originalt melding",
      "alkuperäinen viesti",
      "originalna poruka",
      "originalna správa",
      "originálna správa",
      "originální zpráva",
      "původní zpráva",
      "antwort nachricht",
      "oprindelig besked",
      "oprindelig meddelelse",
    ),
    optionalSpaces, some(DASH, 3, 12),
  ),
  // Generic separators
  separator(UNDERSCORE),
  separator(DASH),
  // Quote markers with ">" at line start
  pattern(newline, indent, some(GREATER_THAN, 1, Infinity), optionalSpaces, words, newline),
  // Legacy patterns for backward compatibility
  patternIgnoringCase(
    newline, indent, text("From:"), spaces, words, newline, optionalSpaces, text("Sent:"), spaces, words, newline,
    optionalSpaces, text("To:"), spaces, words, newline, optionalSpaces, text("Subject:"), spaces, words, newline,
  ),
];

// Bounds the time taken. The quote of a longer message is shown, not folded.
const MAX_SEARCHED = 200_000;

/** The index of the first header of a quoted message in `content`, or -1. */
export const findReplyHeader = (content: string): number =>
  findFirst(REPLY_PATTERNS, content.slice(0, MAX_SEARCHED));

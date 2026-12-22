/**
 * Takes the URLs a browser would load out of CSS, reading it as browsers do
 * (https://www.w3.org/TR/css-syntax-3/#tokenization), in one pass.
 */

const TAB = 0x09, LF = 0x0a, FF = 0x0c, CR = 0x0d, SPACE = 0x20;
const DOUBLE_QUOTE = 0x22, HASH = 0x23, SINGLE_QUOTE = 0x27, OPEN = 0x28, CLOSE = 0x29;
const DASH = 0x2d, SLASH = 0x2f, LESS_THAN = 0x3c, AT = 0x40, BACKSLASH = 0x5c, UNDERSCORE = 0x5f;

const BLOCKED_URL = '"data:,"';
// Take URLs as strings, which `var()` may also give them. Under another name,
// the browser drops the declaration.
const STRING_URL_FUNCTIONS = new Set(["image-set", "-webkit-image-set", "image", "src"]);
const BLOCKED_FUNCTION = "blocked";

const isNewline = (code: number) => code === LF || code === CR || code === FF;
const isSpace = (code: number) => code === SPACE || code === TAB || isNewline(code);
const isDigit = (code: number) => code >= 0x30 && code <= 0x39;
const isHexDigit = (code: number) => isDigit(code) || (code >= 0x41 && code <= 0x46) || (code >= 0x61 && code <= 0x66);
// A NUL is read as U+FFFD, so as part of a name.
const isNameChar = (code: number) =>
    (code >= 0x61 && code <= 0x7a) || (code >= 0x41 && code <= 0x5a) || isDigit(code)
    || code === DASH || code === UNDERSCORE || code >= 0x80 || code === 0;

/** Whether a backslash at `index` escapes what follows, in a name or a URL. */
const isEscape = (css: string, index: number) =>
    css.charCodeAt(index) === BACKSLASH && !isNewline(css.charCodeAt(index + 1));

/** The character escaped at `index`, a valid escape, and where it ends. */
function readEscape(css: string, index: number): { char: string; end: number } {
    let end = index + 1;
    if (end >= css.length) return { char: "\ufffd", end };
    while (end < index + 7 && isHexDigit(css.charCodeAt(end))) end += 1;
    if (end === index + 1) {
        const char = String.fromCodePoint(css.codePointAt(end)!);
        return { char, end: end + char.length };
    }
    const code = parseInt(css.slice(index + 1, end), 16);
    const char = code === 0 || code > 0x10ffff ? "\ufffd" : String.fromCodePoint(code);
    if (css.charCodeAt(end) === CR && css.charCodeAt(end + 1) === LF) end += 2;
    else if (isSpace(css.charCodeAt(end))) end += 1;
    return { char, end };
}

/** The name at `index`, unescaped, and where it ends. */
function readName(css: string, index: number): { value: string; end: number } {
    const pieces: string[] = [];
    let start = index;
    let end = index;
    for (;;) {
        if (end < css.length && isNameChar(css.charCodeAt(end))) {
            end += 1;
        } else if (isEscape(css, end)) {
            const escape = readEscape(css, end);
            pieces.push(css.slice(start, end), escape.char);
            start = end = escape.end;
        } else {
            pieces.push(css.slice(start, end));
            return { value: pieces.join(""), end };
        }
    }
}

/** The string whose quote is at `index`, unescaped, and where it ends. */
function readString(css: string, index: number): { value: string; end: number } {
    const quote = css.charCodeAt(index);
    const pieces: string[] = [];
    let start = index + 1;
    let end = start;
    while (end < css.length) {
        const code = css.charCodeAt(end);
        if (code === quote || isNewline(code)) break;
        if (code !== BACKSLASH) {
            end += 1;
            continue;
        }
        pieces.push(css.slice(start, end));
        if (isEscape(css, end)) {
            const escape = readEscape(css, end);
            pieces.push(escape.char);
            end = escape.end;
        } else {
            // A line continuation.
            end += css.charCodeAt(end + 1) === CR && css.charCodeAt(end + 2) === LF ? 3 : 2;
        }
        start = end;
    }
    pieces.push(css.slice(start, end));
    // A line break ends a string without being part of it.
    return { value: pieces.join(""), end: css.charCodeAt(end) === quote ? end + 1 : end };
}

/** The unquoted URL at `index`, unescaped, and where its ")" is. */
function readUnquotedUrl(css: string, index: number): { value: string; end: number } {
    const pieces: string[] = [];
    let start = index;
    let end = index;
    while (end < css.length && css.charCodeAt(end) !== CLOSE) {
        if (isEscape(css, end)) {
            const escape = readEscape(css, end);
            pieces.push(css.slice(start, end), escape.char);
            start = end = escape.end;
        } else {
            end += 1;
        }
    }
    pieces.push(css.slice(start, end));
    return { value: pieces.join(""), end };
}

/**
 * Whether `url` loads nothing: a data: URL, or a fragment. Read as the URL
 * parser does: leading C0 controls and spaces, tabs and newlines left out.
 */
export function isInlineUrl(url: string): boolean {
    let start = 0;
    while (start < url.length && url.charCodeAt(start) <= SPACE) start += 1;
    return /^(?:data:|#)/i.test(url.slice(start, start + 100).replace(/[\t\n\r]/g, ""));
}

/**
 * `css`, a style sheet or the value of a style attribute, with each URL that
 * is not inline (`isInlineUrl`) replaced by an empty one.
 */
export function blockCssUrls(css: string): string {
    if (!css.includes("(")) return css;
    const pieces: string[] = [];
    let copied = 0;
    const replace = (start: number, end: number, replacement: string) => {
        pieces.push(css.slice(copied, start), replacement);
        copied = end;
    };

    let index = 0;
    while (index < css.length) {
        const code = css.charCodeAt(index);
        if (code === SLASH && css[index + 1] === "*") {
            const end = css.indexOf("*/", index + 2);
            index = end === -1 ? css.length : end + 2;
        } else if (code === DOUBLE_QUOTE || code === SINGLE_QUOTE) {
            index = readString(css, index).end;
        } else if (code === HASH || code === AT) {
            // The name of a color, an id or an at-rule is not one of a function.
            index = readName(css, index + 1).end;
        } else if (code === LESS_THAN && css.startsWith("<!--", index)) {
            index += 4;
        } else if (isNameChar(code) || isEscape(css, index)) {
            // Or a number with its unit, which has the name of no function.
            const { value, end } = readName(css, index);
            if (css.charCodeAt(end) !== OPEN) {
                index = end;
                continue;
            }
            const name = value.toLowerCase();
            if (STRING_URL_FUNCTIONS.has(name)) replace(index, end, BLOCKED_FUNCTION);
            index = end + 1;
            if (name !== "url") continue;
            while (isSpace(css.charCodeAt(index))) index += 1;
            const first = css.charCodeAt(index);
            const url = first === DOUBLE_QUOTE || first === SINGLE_QUOTE
                ? readString(css, index)
                : readUnquotedUrl(css, index);
            if (!isInlineUrl(url.value)) replace(index, url.end, BLOCKED_URL);
            index = url.end;
        } else {
            index += 1;
        }
    }
    pieces.push(css.slice(copied));
    return pieces.join("");
}

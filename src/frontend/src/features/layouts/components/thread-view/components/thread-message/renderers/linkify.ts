/**
 * Linkifier for rendered message bodies.
 *
 * Detects bare URLs living in text nodes (text that is not already wrapped
 * in a link) and turns them into anchor elements so they become clickable.
 * It must run AFTER sanitization: it only ever adds anchors whose href comes
 * from an http(s) URL matched in plain text.
 *
 * Only URLs rspamd 4.3.4 extracts with the same host are linked, so every
 * host a reader can follow was checked by the spam filter. Where unsure,
 * the URL stays text: rspamd drops a URL followed by a lone ">" and reads
 * text in the next element as part of it (``<b>https://a.example</b>x.test``
 * is host ``a.examplex.test`` to it). A tag the browser drops (``h<td>ttps://``
 * outside a table) ends the text for rspamd, so a URL is linked only when the
 * source shows it whole (``htmlSource``).
 */

import { escapeUnreadEntities, JOINT } from "./unread-entities";

// From a scheme or "www." to white space, "<", ">" or a quote.
const URL_PATTERN = /(?:https?:\/\/|www\.)[^\s<>"']+/gi;

// The host and port linked: labels of ASCII letters, digits and "-", not
// starting with "-", and a port from 1 to 65535 (rspamd drops the URL
// otherwise). No userinfo, backslash, percent-encoding or IDN, which readers
// may resolve to other hosts.
const AUTHORITY_PATTERN = /^[a-z0-9][a-z0-9-]*(?:\.[a-z0-9][a-z0-9-]*)*\.?(?::(\d{1,5}))?$/i;

// An IPv4 address in decimal, without leading zeros.
const IPV4_PATTERN = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

// Punctuation rspamd leaves out of a host ending a URL. Not after a port:
// rspamd drops "https://a.example:80;". Nor "’", "»" or dots: it keeps those
// ("a.example.." is its host).
const AFTER_HOST = new Set([",", ";", "!", ")", "]", "}"]);

// What rspamd extracts a "www." URL after (or at the start of the text).
const BEFORE_WWW = /[ \t\n\f ("'<[]/;

// What may follow a URL for rspamd to extract it whole. A ">" may too,
// when a "<" opens the URL.
const AFTER_URL = /[ \t\n\r\f\v"']/;

// Where rspamd may start a URL. It ends its path at white space only, so at
// none of "<", quotes and no-break spaces.
const URL_START = /(?:https?|s?ftp|file|news|nntp|telnet|webcal|h323|sip):|(?:www|ftp)\./i;

const MAX_URL_START_LENGTH = 7;

// A URL it reads on past line breaks, up to a ">" or other white space.
const BRACKETED_URL_START = new RegExp(`<(?:${URL_START.source})`, "i");

const LINE_BREAKS = /[\r\n]+/y;

// What rspamd reads as the host of an email address, no-break spaces included.
const ADDRESS_HOST_CHARACTER = /[\w.\\\-\u0080-\uFFFF]/;

// Characters rspamd drops before it looks for URLs.
const DROPPED_CHARACTERS = /[\u00AD\u200B-\u200D\uFEFF]/g;

// The tags rspamd 4.3.4 ends the text at, when not displayed inline. Not
// <li>, <dt> or <dd>: it joins the text around those. Attributes it could
// read otherwise ("<", ">", "&" or a backslash in a value) do not match.
const BREAK_PATTERN = /^<(?:[bh]r|(\/?)(p|div|ul|ol|dl|blockquote|h[1-6]|table|tbody|thead|tfoot|tr|td|th|pre|center|section|article|header|footer|main|address))(?:[ \t\r\n]+[a-z-]+(?:=(?:"[^"<>&\\]*"|'[^'<>&\\]*'|[^\s"'<>&\\=`/]+))?)*[ \t\r\n]*\/?>$/i;
const LINE_BREAK_PATTERN = /^<[bh]r[ \t\r\n/>]/i;
const MAX_BREAK_TAG_LENGTH = 2000;

// Elements whose content rspamd leaves out of the text.
const DROPPED_CONTENT_PATTERN = /^<(title|style|script)[\s/>]/i;

// Markup every reader ends at the same place: a comment not starting with
// ">" or "->", or a tag with its quotes around values only. Not elements
// whose content is markup to some readers only.
const COMMENT_PATTERN = /^<!--(?!-?>)[\s\S]*-->$/;
const DOCTYPE_PATTERN = /^<!doctype(?:[^"'<>]|"[^"<>]*"){0,100}>$/i;
const TAG_PATTERN = /^<\/?(?!(?:textarea|iframe|xmp|noembed|noframes|noscript|template|plaintext)[\s/>])[a-z][a-z0-9:-]*(?:[ \t\r\n]+[^\s"'<>/=]+(?:[ \t\r\n]*=[ \t\r\n]*(?:"[^"]*"|'[^']*'|[^\s"'<>=`]+))?)*[ \t\r\n]*\/?>$/i;
const MAX_TAG_LENGTH = 1_000_000;

// Elements whose content is text to browsers and to rspamd.
const RAW_CONTENT_PATTERN = /^<(iframe|noembed)[\s/>]/i;

// Text content of those elements must never be linkified.
// Raw text elements too: an element in them would read as text.
const SKIPPED_TAGS = new Set([
    "A", "STYLE", "SCRIPT", "TEXTAREA", "TITLE", "BUTTON", "SELECT", "OPTION", "NOSCRIPT", "CODE", "PRE",
    "XMP", "NOEMBED", "NOFRAMES", "PLAINTEXT", "IFRAME", "TEMPLATE",
]);

const HTML_NAMESPACE = "http://www.w3.org/1999/xhtml";

// Punctuation following a URL in a sentence is not part of the URL itself.
const TRAILING_PUNCTUATION = new Set([".", ",", ";", ":", "!", "?", "'", '"', "”", "’", "»", ")", "]", "}"]);

/**
 * Whether text in ``element`` is never linked: in a skipped element, or in
 * SVG or MathML, where an anchor added would read as one of theirs (a
 * MathML element with an href, which the sanitizer removes). Memoized in
 * ``skipped``, for one pass over the tree.
 */
function isSkipped(element: Element | null, skipped: Map<Element, boolean>): boolean {
    // Up to the first known answer, then down: no recursion, however deep.
    const path: Element[] = [];
    let result = false;
    for (let current = element; current; current = current.parentElement) {
        const known = skipped.get(current);
        if (known !== undefined) {
            result = known;
            break;
        }
        path.push(current);
    }
    for (const current of path.reverse()) {
        result = result || current.namespaceURI !== HTML_NAMESPACE || SKIPPED_TAGS.has(current.tagName);
        skipped.set(current, result);
    }
    return result;
}

/**
 * Strip sentence punctuation stuck to the end of a matched URL.
 * Closing parentheses are kept as long as they balance an opening
 * one inside the URL (e.g. wikipedia.org/wiki/Test_(unit)).
 */
function trimTrailingPunctuation(url: string): string {
    // Counted once: only ")" of them leave with the punctuation.
    const openCount = (url.match(/\(/g) ?? []).length;
    let closeCount = (url.match(/\)/g) ?? []).length;
    let end = url.length;
    while (end > 0) {
        const char = url[end - 1];
        if (!TRAILING_PUNCTUATION.has(char)) {
            break;
        }
        if (char === ")") {
            if (closeCount <= openCount) {
                break;
            }
            closeCount -= 1;
        }
        end -= 1;
    }
    return url.slice(0, end);
}

function createAnchor(doc: Document, url: string): HTMLAnchorElement {
    const anchor = doc.createElement("a");
    anchor.setAttribute("href", /^https?:\/\//i.test(url) ? url : `https://${url}`);
    anchor.setAttribute("target", "_blank");
    anchor.setAttribute("rel", "noopener noreferrer");
    anchor.textContent = url;
    return anchor;
}

/**
 * Whether ``word`` ends with a URL cut after the ":" of its user name, as
 * rspamd reads it: "https://a.example:".
 */
function endsWithUserName(word: string): boolean {
    if (!word.endsWith(":")) {
        return false;
    }
    let slashesEnd = word.length;
    while (slashesEnd > 0 && !"/\\?#".includes(word[slashesEnd - 1])) {
        slashesEnd -= 1;
    }
    let slashesStart = slashesEnd;
    while (slashesStart > 0 && "/\\".includes(word[slashesStart - 1])) {
        slashesStart -= 1;
    }
    const scheme = word.slice(Math.max(0, slashesStart - 10), slashesStart);
    return URL_START.test(word.slice(slashesEnd)) || (scheme.endsWith(":") && URL_START.test(scheme));
}

/**
 * Characters between white space as rspamd reads it, by their place in a
 * text. White space is not when it follows a line of a URL opened by "<", or
 * starts a password.
 */
type Run = {
    /** Where the first URL rspamd may read starts, -1 for none. */
    firstUrl: number;
    /** Where the last "@" is, -1 for none. */
    lastAt: number;
};

/** Where the URL rspamd reads first in ``word`` starts, -1 for none. */
function firstUrlIndex(word: string): number {
    let index = word.replace(DROPPED_CHARACTERS, "").search(URL_START);
    if (index < 0) {
        return -1;
    }
    for (const { index: dropped } of word.matchAll(DROPPED_CHARACTERS)) {
        if (dropped > index) {
            break;
        }
        index += 1;
    }
    return index;
}

/** Whether a URL starts in the first ``length`` characters of ``text``, its scheme or "www." ending after them. */
function hasSplitUrlStart(text: string, length: number): boolean {
    const starts = text.slice(0, length + MAX_URL_START_LENGTH).matchAll(new RegExp(URL_START, "gi"));
    return Array.from(starts).some(({ index, 0: start }) => index < length && index + start.length > length);
}

/** Gives the run of ``text`` holding an index, for indexes in ascending order. */
function runFinder(text: string): (index: number) => Run {
    const words = text.matchAll(/[^ \t\n\r\f\v]+/g);
    let end = 0;
    let run: Run = { firstUrl: -1, lastAt: -1 };
    let next = words.next();
    // The last word read, after the end of the one before when rspamd removes
    // the line break between them: "h\rttps://a.example" is a URL to it.
    let joined = "";
    // Reads one word. Whether a URL opened by "<" is still open after it.
    const readWord = (word: RegExpExecArray, isOpen: boolean): boolean => {
        const [content] = word;
        const gap = text.slice(end, word.index);
        const tail = isRemovedBreak(text, end, gap) ? joined.slice(-MAX_URL_START_LENGTH) : "";
        joined = tail + content.replace(DROPPED_CHARACTERS, "");
        const firstUrl = tail && hasSplitUrlStart(joined, tail.length) ? 0 : firstUrlIndex(content);
        const lastAt = content.lastIndexOf("@");
        if (run.firstUrl < 0 && firstUrl >= 0) {
            run.firstUrl = word.index + firstUrl;
        }
        if (lastAt >= 0) {
            run.lastAt = word.index + lastAt;
        }
        end = word.index + content.length;
        next = words.next();
        const closing = content.lastIndexOf(">");
        // ``joined``: a "<" ending the line before opens the URL too.
        return (isOpen && closing < 0)
            || BRACKETED_URL_START.test(joined.slice(joined.lastIndexOf(">") + 1));
    };
    return (index) => {
        while (index >= end && !next.done) {
            run = { firstUrl: -1, lastAt: -1 };
            let isOpen = readWord(next.value, false);
            while (!next.done && (
                (isOpen && isRemovedBreak(text, end, text.slice(end, next.value.index)))
                || (next.value[0].includes("@") && endsWithUserName(joined))
            )) {
                isOpen = readWord(next.value, isOpen);
            }
        }
        return run;
    };
}

/**
 * Whether rspamd removes the "\n" at ``lineEnd`` of a plain text: when its line
 * has a "<" with no ">" or "\r" after it. It keeps a space for "\r\n".
 */
function isJoinedToNextLine(text: string, lineEnd: number): boolean {
    if (lineEnd === 0 || text[lineEnd - 1] === "\r") {
        return false;
    }
    const line = text.slice(text.lastIndexOf("\n", lineEnd - 1) + 1, lineEnd);
    return line.lastIndexOf("<") > Math.max(line.lastIndexOf(">"), line.lastIndexOf("\r"));
}

/** Whether ``gap``, the white space at ``index`` of ``text``, is line breaks rspamd removes. */
function isRemovedBreak(text: string, index: number, gap: string): boolean {
    return /^\r+$/.test(gap) || (/^\n\r*$/.test(gap) && isJoinedToNextLine(text, index));
}

/** Whether a "<" opens the URL at ``index`` for rspamd, past what it removes between them. */
function isAfterBracket(text: string, index: number): boolean {
    let start = index;
    while (start > 0 && /[\r\n\u00AD\u200B-\u200D\uFEFF]/.test(text[start - 1])) {
        start -= 1;
    }
    return start > 0 && text[start - 1] === "<";
}

/** Whether rspamd reads what is before ``index`` as an email address. */
function isAfterAddress(text: string, index: number): boolean {
    let start = index;
    while (start > 0 && ADDRESS_HOST_CHARACTER.test(text[start - 1])) {
        start -= 1;
    }
    return start > 0 && text[start - 1] === "@";
}

/**
 * Whether rspamd extracts the URL matched as ``raw`` at ``index`` of
 * ``text``, in ``run``, with the host a browser opens.
 */
function isLinkable(text: string, index: number, raw: string, run: Run): boolean {
    const previous = index > 0 ? text[index - 1] : "";
    const next = text[index + raw.length] ?? "";
    // Read as the path of the URL before: "https:a/https://evil.example".
    if (run.firstUrl >= 0 && run.firstUrl < index) {
        return false;
    }
    if (/^www\./i.test(raw) && (
        (previous && !BEFORE_WWW.test(previous))
        || !/^www\.[a-z\d]/i.test(raw)
        || (previous === "\n" && text[index - 2] !== "<" && isJoinedToNextLine(text, index - 1))
        || (previous === "\u00A0" && isAfterAddress(text, index))
    )) {
        return false;
    }
    if (next && !AFTER_URL.test(next) && !(next === ">" && previous === "<")) {
        return false;
    }
    // From ``raw``: "https://a.example: x" has no port, and rspamd drops it.
    const rest = raw.replace(/^https?:\/\//i, "");
    let authority = rest.split(/[/?#]/, 1)[0];
    // A user name to rspamd: "https://a.example'@b.example".
    if (authority === rest && run.lastAt > index) {
        return false;
    }
    // The next line is part of the host: "<https://a.example\n.b.example".
    if (authority === rest && /[\r\n]/.test(next) && isAfterBracket(text, index)) {
        const end = index + raw.length;
        LINE_BREAKS.lastIndex = end;
        if (isRemovedBreak(text, end, LINE_BREAKS.exec(text)![0])) {
            return false;
        }
    }
    if (authority === rest && !authority.includes(":")) {
        let end = authority.length;
        while (end > 0 && AFTER_HOST.has(authority[end - 1])) {
            end -= 1;
        }
        authority = authority.slice(0, end);
    }
    // rspamd drops "https://a.example:80'" too: only white space ends a port,
    // but a vertical tab.
    if (authority === rest && authority.includes(":") && next && !/[ \t\n\r\f]/.test(next)) {
        return false;
    }
    const match = AUTHORITY_PATTERN.exec(authority);
    if (match === null || (match[1] !== undefined && (Number(match[1]) < 1 || Number(match[1]) > 65535))) {
        return false;
    }
    // A host ending in a number, decimal or "0x" hex, is an IPv4 address to
    // browsers, which read "0x7f" as 0.0.0.127 and "1.2.3.010" as 1.2.3.8:
    // only one written as they open it is linked.
    const host = authority.split(":", 1)[0].replace(/\.$/, "");
    return !/(^|\.)(\d+|0x[0-9a-f]*)$/i.test(host) || IPV4_PATTERN.test(host);
}

/** The text a message part was rendered from. */
export type LinkSource = {
    /** Each tag and comment a line break: no URL matched in it spans one. */
    text: string;
    /** As rspamd joins it: a line break only at the tags it ends the text at. Empty when unknown. */
    joined: string;
    /** Of an HTML part, with no break at tags: the text of elements the sanitizer drops, too. */
    glued?: string;
};

/**
 * Where the comment or tag at ``start`` of ``html`` ends. A tag runs to ">"
 * out of quotes, and to the end after an unclosed quote.
 */
function markupEnd(html: string, start: number): number {
    const endAfter = (closing: string, from: number) => {
        const index = html.indexOf(closing, from);
        return index < 0 ? html.length : index + closing.length;
    };
    if (html.startsWith("<!--", start)) {
        return endAfter("-->", start + 4);
    }
    // A loop, not one pattern: that overflows the stack on a long tag.
    const delimiter = /["'>]/g;
    delimiter.lastIndex = start + 2;
    for (let match = delimiter.exec(html); match; match = delimiter.exec(html)) {
        if (match[0] === ">") {
            return delimiter.lastIndex;
        }
        delimiter.lastIndex = endAfter(match[0], delimiter.lastIndex);
    }
    return html.length;
}

function decodeEntities(html: string): string {
    const textarea = document.createElement("textarea");
    textarea.innerHTML = escapeUnreadEntities(html);
    // Not its value, where "&#13;" is a "\n".
    return textarea.textContent ?? "";
}

function isRegularMarkup(markup: string): boolean {
    if (markup.startsWith("<!--")) {
        return COMMENT_PATTERN.test(markup) && !markup.includes("--!>");
    }
    return markup.length <= MAX_TAG_LENGTH && (TAG_PATTERN.test(markup) || DOCTYPE_PATTERN.test(markup));
}

type Markup = { start: number; end: number };

/** ``LinkSource.joined`` of ``html``, ``markups`` being its tags and comments. */
function joinedText(html: string, markups: readonly Markup[]): string {
    // Styles may display a block inline: rspamd then joins the text around
    // it, its closing tag too.
    const mayDisplayInline = (/<style/i.test(html) && /display|\\|&#/i.test(html))
        || markups.some(({ start, end }) => {
            const markup = html.slice(start, end);
            return /style/i.test(markup) && /display|[\\&]/i.test(markup);
        });

    const pieces: string[] = [];
    // The break tags open, by name: a closing tag alone breaks nothing sure.
    const openTags = new Map<string, number>();
    let cursor = 0;
    let droppedUntil = -1;
    for (const { start, end } of markups) {
        if (start < droppedUntil) {
            if (end > droppedUntil) {
                return "";
            }
            continue;
        }
        const markup = html.slice(start, end);
        if (!isRegularMarkup(markup)) {
            return "";
        }
        if (droppedUntil < 0) {
            pieces.push(html.slice(cursor, start));
        }
        droppedUntil = -1;
        cursor = end;

        const breaking = markup.length <= MAX_BREAK_TAG_LENGTH ? BREAK_PATTERN.exec(markup) : null;
        let isBreak = breaking !== null && (!mayDisplayInline || LINE_BREAK_PATTERN.test(markup));
        if (breaking?.[2]) {
            const name = breaking[2].toLowerCase();
            const open = openTags.get(name) ?? 0;
            if (breaking[1]) {
                isBreak = isBreak && open > 0;
                openTags.set(name, Math.max(0, open - 1));
            } else {
                openTags.set(name, open + 1);
            }
        }
        pieces.push(isBreak ? "\n" : JOINT);

        const dropped = DROPPED_CONTENT_PATTERN.exec(markup);
        if (dropped) {
            const closing = new RegExp(`</${dropped[1]}[ \\t\\r\\n\\f/>]`, "gi");
            closing.lastIndex = end;
            const match = closing.exec(html);
            if (!match) {
                return "";
            }
            droppedUntil = match.index;
        }
    }
    pieces.push(html.slice(cursor));
    return decodeEntities(pieces.join("")).replaceAll(JOINT, "");
}

/** ``LinkSource.glued`` of ``html``, ``markups`` being its tags and comments. */
function gluedText(html: string, markups: readonly Markup[]): string {
    const pieces: string[] = [];
    let cursor = 0;
    for (const { start, end } of markups) {
        if (start < cursor) {
            continue;
        }
        const markup = html.slice(start, end);
        pieces.push(html.slice(cursor, start), JOINT);
        cursor = end;
        const dropped = DROPPED_CONTENT_PATTERN.exec(markup);
        if (dropped) {
            const closing = new RegExp(`</${dropped[1]}[ \\t\\r\\n\\f/>]`, "gi");
            closing.lastIndex = end;
            cursor = closing.exec(html)?.index ?? html.length;
        } else if ((end === html.length || markup.indexOf(">") < markup.length - 1) && !isRegularMarkup(markup)) {
            // "<b '>": browsers and rspamd end it at its first ">".
            const firstEnd = markup.indexOf(">");
            pieces.push(firstEnd < 0 ? "" : markup.slice(firstEnd + 1));
            if (end === html.length) {
                // Left open: rspamd may read the end of it as text. An "@"
                // follows no URL linked.
                pieces.push("@");
            }
        }
    }
    pieces.push(html.slice(cursor));
    return decodeEntities(pieces.join("")).replaceAll(JOINT, "");
}

export function htmlSource(html: string): LinkSource {
    const markups: Markup[] = [];
    const opening = /<[a-z/!?]/gi;
    for (let match = opening.exec(html); match; match = opening.exec(html)) {
        const end = markupEnd(html, match.index);
        markups.push({ start: match.index, end });
        opening.lastIndex = end;
        const raw = RAW_CONTENT_PATTERN.exec(html.slice(match.index, match.index + "<noembed>".length));
        if (raw) {
            const closing = new RegExp(`</${raw[1]}[\\s/>]`, "gi");
            closing.lastIndex = end;
            opening.lastIndex = closing.exec(html)?.index ?? html.length;
        }
    }
    // After a "<" that starts no tag, rspamd 4.3.4 reads no text in a part
    // without tags, and none before an <html> that is the first one.
    if (html.startsWith("<") && markups[0]?.start !== 0) {
        if (markups.length === 0 || (markups.length === 1 && markups[0].end === html.length && !html.endsWith(">"))) {
            return { text: "", joined: "" };
        }
        if (/^<html[\s/>]/i.test(html.slice(markups[0].start, markups[0].start + "<html>".length))) {
            return htmlSource(html.slice(markups[0].start));
        }
    }

    const pieces: string[] = [];
    let cursor = 0;
    for (const { start, end } of markups) {
        pieces.push(html.slice(cursor, start), "\n");
        cursor = end;
    }
    pieces.push(html.slice(cursor));
    const text = decodeEntities(pieces.join(""));

    // A joint the sender wrote cannot be told from ours.
    if (text.includes(JOINT)) {
        return { text, joined: "", glued: "" };
    }
    return { text, joined: joinedText(html, markups), glued: gluedText(html, markups) };
}

/** The URLs of ``text`` rspamd extracts, as matched. */
export function linkableUrls(text: string): string[] {
    const runAt = runFinder(text);
    return Array.from(text.matchAll(URL_PATTERN))
        .filter((match) => isLinkable(text, match.index, match[0], runAt(match.index)))
        .map((match) => match[0]);
}

/**
 * ``text`` cut around the URLs with a scheme that are one of ``urls``, as
 * ``linkableUrls`` gives them.
 */
export function splitLinks(text: string, urls: ReadonlySet<string>): { text: string, isLink: boolean }[] {
    const pieces: { text: string, isLink: boolean }[] = [];
    let cursor = 0;
    for (const match of text.matchAll(URL_PATTERN)) {
        const url = trimTrailingPunctuation(match[0]);
        if (!urls.has(match[0]) || !/^https?:/i.test(url)) {
            continue;
        }
        if (match.index > cursor) {
            pieces.push({ text: text.slice(cursor, match.index), isLink: false });
        }
        pieces.push({ text: url, isLink: true });
        cursor = match.index + url.length;
    }
    if (cursor < text.length) {
        pieces.push({ text: text.slice(cursor), isLink: false });
    }
    return pieces;
}

/**
 * Split a text node content into a fragment mixing plain text and anchors.
 * Returns null when the text contains no URL to link, so the caller can keep
 * the original node untouched. ``text`` is at ``offset`` of ``allText``, the
 * text of all nodes, and ``runAt`` gives its runs. With ``sourceUrls``, a
 * URL is linked only when a source holds it whole: it is one of the URLs
 * matched there. One of ``scannedUrls`` is linked whatever is around: rspamd
 * extracted it. With ``gluedUrls``, another is linked only when it is one of
 * these: the sources hold nothing rspamd may join to it.
 */
function linkifyTextNode(
    doc: Document,
    text: string,
    allText: string,
    offset: number,
    runAt: (index: number) => Run,
    sourceUrls?: ReadonlySet<string>,
    scannedUrls?: ReadonlySet<string>,
    gluedUrls?: ReadonlySet<string>,
): DocumentFragment | null {
    const matches = Array.from(text.matchAll(URL_PATTERN));
    if (matches.length === 0) {
        return null;
    }

    const fragment = doc.createDocumentFragment();
    let cursor = 0;

    matches.forEach((match) => {
        const url = trimTrailingPunctuation(match[0]);
        const index = offset + match.index;
        if (!url || (sourceUrls && !sourceUrls.has(match[0]))) {
            return;
        }
        if (!scannedUrls?.has(match[0])) {
            if ((gluedUrls && !gluedUrls.has(match[0])) || !isLinkable(allText, index, match[0], runAt(index))) {
                return;
            }
        }
        if (match.index > cursor) {
            fragment.appendChild(doc.createTextNode(text.slice(cursor, match.index)));
        }
        fragment.appendChild(createAnchor(doc, url));
        cursor = match.index + url.length;
    });

    if (cursor === 0) {
        return null;
    }
    if (cursor < text.length) {
        fragment.appendChild(doc.createTextNode(text.slice(cursor)));
    }
    return fragment;
}

/**
 * Turn bare URLs found in the text nodes under `root` into clickable links,
 * in place. URLs already wrapped in an anchor are left untouched. `sources`
 * are the texts the nodes were rendered from: of an HTML part, its
 * `htmlSource`. Returns whether a link was added.
 */
export function linkifyNode(root: Element, sources?: readonly LinkSource[]): boolean {
    const doc = root.ownerDocument;
    const walker = doc.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    // Every text node, as neighbours: rspamd joins the text of inline
    // elements (``<span>``, ``<img>``, ``<a>``...), so text next to a URL
    // may extend it. Block elements are told apart in the sources only. It
    // leaves out style sheets and titles.
    const allNodes: Text[] = [];
    while (walker.nextNode()) {
        const node = walker.currentNode as Text;
        if (node.data && !/^(style|title)$/i.test(node.parentNode?.nodeName ?? "")) {
            allNodes.push(node);
        }
    }

    const sourceUrls = sources && new Set(sources.flatMap(({ text }) => Array.from(text.matchAll(URL_PATTERN), (match) => match[0])));
    // Not one ending with a port: rspamd may drop it before a tag.
    const scannedUrls = sources && new Set(sources.flatMap(({ joined }) => linkableUrls(joined).filter((url) => !/:\d+$/.test(url))));
    const gluedUrls = sources && new Set(sources.flatMap(({ text, glued }) => linkableUrls(glued ?? text)));
    const allText = allNodes.map((node) => node.data).join("");
    const runAt = runFinder(allText);
    const skipped = new Map<Element, boolean>();
    let nextOffset = 0;
    let hasChanged = false;
    allNodes.forEach((node) => {
        const offset = nextOffset;
        nextOffset += node.data.length;
        if (isSkipped(node.parentElement, skipped)) {
            return;
        }
        const fragment = linkifyTextNode(doc, node.data, allText, offset, runAt, sourceUrls, scannedUrls, gluedUrls);
        if (fragment) {
            node.replaceWith(fragment);
            hasChanged = true;
        }
    });

    return hasChanged;
}

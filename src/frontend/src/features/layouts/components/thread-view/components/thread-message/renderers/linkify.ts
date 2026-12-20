/**
 * Linkifier for rendered message bodies.
 *
 * Detects bare URLs living in text nodes (text that is not already wrapped
 * in a link) and turns them into anchor elements so they become clickable.
 * It must run AFTER sanitization: it only ever adds anchors whose href comes
 * from an http(s) URL matched in plain text.
 *
 * Only URLs rspamd 4.3.3 extracts with the same host are linked, so every
 * host a reader can follow was checked by the spam filter. Where unsure,
 * the URL stays text: rspamd drops a URL followed by a lone ">" and reads
 * text in the next element as part of it (``<b>https://a.example</b>x.test``
 * is host ``a.examplex.test`` to it). A tag the browser drops (``h<td>ttps://``
 * outside a table) ends the text for rspamd, so a URL is linked only when the
 * source shows it whole (``htmlSourceText``).
 */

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
const BEFORE_WWW = /[ \t\n\r\f\v ("'<[]/;

// What may follow a URL for rspamd to extract it whole. A ">" may too,
// when a "<" opens the URL.
const AFTER_URL = /[ \t\n\r\f\v"']/;

// A comment, or a tag: "<" then a letter, "/", "!" or "?", to ">" out of
// quotes. An unclosed quote runs to the end, else each "<" before it would
// be a scan to the end.
const MARKUP_PATTERN = /<!--[\s\S]*?(?:-->|$)|<[a-z/!?](?:"[^"]*(?:"|$)|'[^']*(?:'|$)|[^'">])*(?:>|$)/gi;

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
 * Whether rspamd extracts the URL matched as ``raw`` at ``index`` of
 * ``text``, with the host a browser opens. ``before`` and ``after`` are the
 * characters of the text nodes around (``""`` for none).
 */
function isLinkable(text: string, index: number, raw: string, before: string, after: string): boolean {
    const previous = index > 0 ? text[index - 1] : before;
    const next = index + raw.length < text.length ? text[index + raw.length] : after;
    if (/^www\./i.test(raw) && previous && !BEFORE_WWW.test(previous)) {
        return false;
    }
    if (next && !AFTER_URL.test(next) && !(next === ">" && previous === "<")) {
        return false;
    }
    // From ``raw``: "https://a.example: x" has no port, and rspamd drops it.
    const rest = raw.replace(/^https?:\/\//i, "");
    let authority = rest.split(/[/?#]/, 1)[0];
    if (authority === rest && !authority.includes(":")) {
        let end = authority.length;
        while (end > 0 && AFTER_HOST.has(authority[end - 1])) {
            end -= 1;
        }
        authority = authority.slice(0, end);
    }
    // rspamd drops "https://a.example:80'" too: only white space ends a port.
    if (authority === rest && authority.includes(":") && next && !/[ \t\n\r\f\v]/.test(next)) {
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

/**
 * The text of an HTML source, each tag and comment a line break: no URL
 * matched in it spans one.
 */
export function htmlSourceText(html: string): string {
    const textarea = document.createElement("textarea");
    textarea.innerHTML = html.replace(MARKUP_PATTERN, "\n");
    return textarea.value;
}

/**
 * Split a text node content into a fragment mixing plain text and anchors.
 * Returns null when the text contains no URL to link, so the caller can keep
 * the original node untouched. ``before`` and ``after`` are the characters
 * of the text nodes around it. With ``sourceUrls``, a URL is linked only
 * when a source holds it whole: it is one of the URLs matched there.
 */
function linkifyTextNode(
    doc: Document,
    text: string,
    before: string,
    after: string,
    sourceUrls?: ReadonlySet<string>,
): DocumentFragment | null {
    const matches = Array.from(text.matchAll(URL_PATTERN));
    if (matches.length === 0) {
        return null;
    }

    const fragment = doc.createDocumentFragment();
    let cursor = 0;

    matches.forEach((match) => {
        const url = trimTrailingPunctuation(match[0]);
        if (!url || !isLinkable(text, match.index, match[0], before, after)) {
            return;
        }
        if (sourceUrls && !sourceUrls.has(match[0])) {
            return;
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
 * `htmlSourceText`. Returns whether a link was added.
 */
export function linkifyNode(root: Element, sources?: readonly string[]): boolean {
    const doc = root.ownerDocument;
    const walker = doc.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    // Every text node, as neighbours: rspamd joins the text of inline
    // elements (``<span>``, ``<img>``, ``<a>``...), so text next to a URL
    // may extend it. Block elements are not told apart.
    const allNodes: Text[] = [];
    while (walker.nextNode()) {
        const node = walker.currentNode as Text;
        if (node.data) {
            allNodes.push(node);
        }
    }

    const sourceUrls = sources && new Set(sources.flatMap((source) => Array.from(source.matchAll(URL_PATTERN), (match) => match[0])));
    const skipped = new Map<Element, boolean>();
    let hasChanged = false;
    allNodes.forEach((node, index) => {
        if (isSkipped(node.parentElement, skipped)) {
            return;
        }
        const before = index > 0 ? allNodes[index - 1].data.slice(-1) : "";
        const after = index + 1 < allNodes.length ? allNodes[index + 1].data[0] : "";
        const fragment = linkifyTextNode(doc, node.data, before, after, sourceUrls);
        if (fragment) {
            node.replaceWith(fragment);
            hasChanged = true;
        }
    });

    return hasChanged;
}

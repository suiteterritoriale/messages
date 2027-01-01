/**
 * Entities browsers decode and rspamd 4.3.4 does not: a URL holding one is
 * another URL to it.
 */

/**
 * Stands for a tag in a text, until its entities are decoded: rspamd decodes
 * what is between two tags apart. A private use character.
 */
export const JOINT = "\uE000";

// More of them than an honest message has.
const MAX_UNREAD_ENTITIES = 20;

// Decoded to a character that may be in a host linked in a text, or right
// before or after a URL there.
const MATTERS_IN_TEXT = /^[\0-\x7F\u00A0]/;

const ENTITY_END = /[; \t\n\r\f\uE000]/;

/**
 * Where each "&" that rspamd leaves as it is starts, as read by its
 * ``decode_html_entitles_inplace``: an entity runs up to a ";" or white space,
 * and is dropped at another "&". One of digits also ends before any other
 * character, but what was seen in the entities dropped just before counts.
 */
function undecodedAmpersands(text: string): number[] {
    const undecoded: number[] = [];
    let index = text.indexOf("&");
    while (index >= 0) {
        let start = index;
        let hasHash = false;
        let isHex = false;
        let digits: "none" | "only" | "mixed" = "none";
        let isCut = false;
        index += 1;
        while (index < text.length && !isCut && !ENTITY_END.test(text[index])) {
            const character = text[index];
            if (character === "&") {
                undecoded.push(start);
                start = index;
            } else if (character === "#") {
                hasHash = true;
                if (text[index + 1] === "x") {
                    isHex = true;
                    index += 1;
                }
            } else if (digits !== "mixed" && (isHex ? /[\da-fA-F]/ : /\d/).test(character)) {
                digits = "only";
            } else if (digits === "only" && hasHash) {
                isCut = true;
                continue;
            } else {
                digits = "mixed";
            }
            index += 1;
        }
        // A name read up to its end is decoded as browsers do.
        const isName = text[start + 1] !== "#" && !isCut;
        if (!isName && !/^#(?:\d+|[xX][\da-fA-F]+)$/.test(text.slice(start + 1, index))) {
            undecoded.push(start);
        }
        index = text.indexOf("&", index);
    }
    return undecoded;
}

type UnreadEntity = { start: number, decoded: string };

/** The entities of ``text`` rspamd does not decode, each with the text up to the next one, as browsers decode it. */
function unreadEntities(text: string): UnreadEntity[] {
    const entity = /&(?:#[\dxX]|[a-zA-Z])[^&; \t\n\r\f\uE000]*;?/y;
    const sent: { start: number, source: string }[] = [];
    for (const start of undecodedAmpersands(text)) {
        entity.lastIndex = start;
        const match = entity.exec(text);
        if (match) {
            sent.push({ start, source: match[0] });
        }
    }
    if (sent.length === 0) {
        return [];
    }
    // All at once: an element for each is slow.
    const textarea = document.createElement("textarea");
    textarea.innerHTML = sent.map(({ source }) => source.replaceAll("<", "&lt;")).join(JOINT);
    // Not its value, where "&#13;" is a "\n".
    const decoded = (textarea.textContent ?? "").split(JOINT);
    return sent
        .map(({ start, source }, index) => ({ start, source, decoded: decoded[index] ?? "" }))
        // rspamd reads an "&" where one is decoded, too.
        .filter((found) => found.decoded !== found.source && !found.decoded.startsWith("&"));
}

/** ``text`` with the entities rspamd does not decode escaped, so browsers show them as rspamd reads them. */
export function escapeUnreadEntities(text: string): string {
    const pieces: string[] = [];
    let cursor = 0;
    for (const { start, decoded } of unreadEntities(text)) {
        if (MATTERS_IN_TEXT.test(decoded)) {
            pieces.push(text.slice(cursor, start), "&amp;");
            cursor = start + 1;
        }
    }
    pieces.push(text.slice(cursor));
    return pieces.join("");
}

/**
 * Tells whether a link of ``html`` may hold such an entity up to the
 * character ending its host: the one decoded, with the text after it, is there.
 */
export function unreadEntityFinder(html: string): (href: string) => boolean {
    const found = new Set<string>();
    // One the sender wrote ends no entity.
    for (const { decoded } of unreadEntities(html.replaceAll(JOINT, "\uFFFD"))) {
        found.add(/^[\s\S][\w.-]*/.exec(decoded)![0]);
        if (found.size > MAX_UNREAD_ENTITIES) {
            return () => true;
        }
    }
    return (href) => {
        const hostEnd = /^[^/\\?#]*[/\\\t\n\r]*[^/\\?#]*/.exec(href)![0].length;
        return Array.from(found).some((text) => href.slice(0, hostEnd + text.length).includes(text));
    };
}

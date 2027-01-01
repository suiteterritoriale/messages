import { ReactNode } from "react";
import { linkableUrls, splitLinks } from "../thread-message/renderers/linkify";

// rspamd reads 1 MiB and 10000 properties of a calendar. In characters, of
// up to 4 bytes.
const MAX_READ_LENGTH = 250_000;
const MAX_READ_LINES = 10_000;

// A property and the lines continuing it end at a line break not followed by
// white space.
const PROPERTY_END = /\r?\n(?![ \t\v\f])|\r(?![\n \t\v\f])/;

/**
 * The URLs rspamd extracts from the fields of `ics` an invite shows links
 * of, as written there.
 */
export function readInviteUrls(ics: string): ReadonlySet<string> {
    // Else rspamd may read it as another format, whatever its type.
    if (!ics.startsWith("BEGIN:VCALENDAR")) {
        return new Set();
    }
    // Whole properties only: a URL cut short is another one.
    let length = 0;
    const properties = ics.split(PROPERTY_END, MAX_READ_LINES)
        .filter((property) => (length += property.length) <= MAX_READ_LENGTH);
    return new Set(properties.flatMap((property) => {
        const [, name, value] = /^([^:]*):([\s\S]*)$/.exec(property.replace(/[\r\n]+[ \t\v\f\r\n]/g, "")) ?? [];
        if (!name || !/^(?:description|location|url)(?:;|$)/i.test(name)) {
            return [];
        }
        // It reads "\N" as "N".
        return linkableUrls(value.replace(/\\([\s\S])/g, (_, char) => ({ n: "\n", r: "" })[char as string] ?? char));
    }));
}

/** `text` with a link on each of the `urls` it holds. */
export function renderInviteLinks(text: string, urls: ReadonlySet<string>, className?: string): ReactNode[] {
    return splitLinks(text, urls).map(({ text, isLink }, index) => isLink
        ? <a key={index} className={className} href={text} target="_blank" rel="noopener noreferrer">{text}</a>
        : text);
}

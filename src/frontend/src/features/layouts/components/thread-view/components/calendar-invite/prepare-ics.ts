const FLOATING_TIME = /^((?:DTSTART|DTEND|RECURRENCE-ID)(?:;[^:"]*)?):(\d{8}T\d{6})$/;

/**
 * `ics` without what ts-ics misreads and the invite never shows.
 *
 * - An alarm, or another component in an event, leaves an empty line that
 *   ts-ics adds to the property before it: "ATTENDEE:mailto:me@x.test\n".
 * - It also adds there any line whose name is not in upper-case letters, as
 *   "X-Name" or "X-2".
 * - It reads a time without a time zone as UTC. RFC 5545 3.3.5 has it in the
 *   time zone of the reader: `timeZone`.
 */
export function prepareIcs(ics: string, timeZone: string): string {
    const lines: string[] = [];
    let inEvent = false;
    // The component of the event being skipped, and how many of them are open.
    let skipped = "";
    let depth = 0;
    for (const line of ics.replace(/\r?\n[ \t]/g, "").split(/\r?\n/)) {
        const [, edge, name] = /^(BEGIN|END):([\w-]+)\s*$/i.exec(line)?.map((part) => part.toUpperCase()) ?? [];
        if (name === "VEVENT") {
            inEvent = edge === "BEGIN";
            depth = 0;
        } else if (inEvent && edge && (depth === 0 ? edge === "BEGIN" : name === skipped)) {
            skipped = name;
            depth += edge === "BEGIN" ? 1 : -1;
            continue;
        }
        if (depth > 0 || line === "" || /^X-[\w-]+[:;]/i.test(line)) {
            continue;
        }
        // The dates of a VTIMEZONE have no time zone: they stay as they are.
        const [, property, time] = (inEvent && FLOATING_TIME.exec(line)) || [];
        lines.push(
            property && !/;TZID=/i.test(property)
                ? `${property};TZID=${timeZone}:${time}`
                // ts-ics does not read a name in lower case.
                : line.replace(/^method(?=[:;])/i, "METHOD"),
        );
    }
    return lines.join("\r\n");
}

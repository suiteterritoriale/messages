import { Attachment } from "@/features/api/gen/models";

const CALENDAR_MIME_TYPES = ["text/calendar", "application/ics"];

/** Each card downloads its invite and checks its date in every calendar. */
const MAX_INVITES = 10;

// Real emails often send Content-Type with parameters
// (e.g. "text/calendar; method=REQUEST; charset=UTF-8"), so match on the
// media type prefix rather than the full string.
const isCalendarMime = (type: string) => {
    const base = (type || "").split(";")[0].trim().toLowerCase();
    return CALENDAR_MIME_TYPES.includes(base);
};

/**
 * Separate the calendar invites (rendered as a widget above the body) from
 * the regular attachments (rendered in the footer). Google Calendar sends the
 * same ICS as both inline and attachment, so invites are deduped by SHA256.
 */
export const splitAttachments = (attachments: readonly Attachment[]) => {
    const invites = new Map<string, Attachment>();
    const regularAttachments = attachments.filter((att) => {
        // A withheld invite is empty: it is listed with the other
        // attachments, marked as not available.
        if (!isCalendarMime(att.type) || att.isEncodingProblem) return true;
        // Fall back to a name+size key so distinct files with missing/empty
        // hashes don't collapse.
        const key = att.sha256 || `${att.name}:${att.size}`;
        if (!invites.has(key)) {
            if (invites.size === MAX_INVITES) return true;
            invites.set(key, att);
        }
        // One cut short is listed too, for its notice.
        return att.isTruncated;
    });
    return { calendarAttachments: [...invites.values()], regularAttachments };
};

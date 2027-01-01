import { convertIcsCalendar } from "ts-ics";
import { getEventStart } from "./calendar-helper";
import { prepareIcs } from "./prepare-ics";

const ALARM = ["BEGIN:VALARM", "ACTION:DISPLAY", "SUMMARY:alarm", "TRIGGER:-PT15M", "END:VALARM"];

const read = (event: string[], timeZone = "Europe/Paris", head: string[] = []) => {
    const lines = ["BEGIN:VCALENDAR", "VERSION:2.0", ...head, "BEGIN:VEVENT", "UID:u@x.test", ...event, "END:VEVENT", "END:VCALENDAR"];
    const calendar = convertIcsCalendar(undefined, prepareIcs(lines.join("\r\n"), timeZone));
    return { calendar, event: calendar.events![0] };
};

describe("prepareIcs", () => {
    it.each([
        ["an alarm", ALARM],
        ["a component in another", ["BEGIN:VLOCATION", "NAME:x", ...ALARM, "UID:other", "END:VLOCATION"]],
        ["a mixed-case X- line", ["X-Apple-Structured:x"]],
        ["an X- line with a digit", ["X-ZOOM-2:x"]],
        ["an empty line", [""]],
    ])("should keep the property before %s as it is", (_, next) => {
        const attendee = read(["ATTENDEE;CN=Me:mailto:me@x.test", ...next, "SUMMARY:s"]).event;
        expect(attendee.attendees?.[0].email).toBe("me@x.test");
        expect(attendee.summary).toBe("s");
        expect(attendee.uid).toBe("u@x.test");
        expect(read(["STATUS:CANCELLED", ...next]).event.status).toBe("CANCELLED");
        expect(read(["RRULE:FREQ=WEEKLY", ...next]).event.recurrenceRule?.frequency).toBe("WEEKLY");
    });

    it("should keep an event after one whose alarm is not closed", () => {
        const { calendar } = read(["BEGIN:VALARM", "END:VEVENT", "BEGIN:VEVENT", "UID:2", "SUMMARY:s"]);
        expect(calendar.events?.map((event) => event.uid)).toEqual(["u@x.test", "2"]);
    });

    it.each(["DTSTART:20260618T151500", "DTSTART;VALUE=DATE-TIME:20260618T151500"])(
        "should read %s in the time zone of the reader",
        (line) => {
            expect(getEventStart(read([line]).event)?.toISOString()).toBe("2026-06-18T13:15:00.000Z");
            expect(getEventStart(read([line], "America/New_York").event)?.toISOString()).toBe("2026-06-18T19:15:00.000Z");
        },
    );

    it.each([
        ["DTSTART:20260618T151500Z", "2026-06-18T15:15:00.000Z"],
        ["DTSTART;TZID=Asia/Tokyo:20260618T151500", "2026-06-18T06:15:00.000Z"],
        ["DTSTART;VALUE=DATE:20260618", "2026-06-18T00:00:00.000Z"],
    ])("should not change %s", (line, expected) => {
        expect(getEventStart(read([line]).event)?.toISOString()).toBe(expected);
    });

    // ts-ics 2.4.0 ended the summer time of 2026 a week late.
    it.each([
        ["2026-03-27", "09:00:00"],
        ["2026-03-30", "08:00:00"],
        ["2026-10-24", "08:00:00"],
        ["2026-10-25", "09:00:00"],
        ["2026-10-28", "09:00:00"],
        ["2026-11-02", "09:00:00"],
    ])("should follow the time zone of the invite on %s", (day, utc) => {
        const zone = [
            "BEGIN:VTIMEZONE", "TZID:Romance Standard Time",
            "BEGIN:STANDARD", "DTSTART:16010101T030000", "TZOFFSETFROM:+0200", "TZOFFSETTO:+0100",
            "RRULE:FREQ=YEARLY;INTERVAL=1;BYDAY=-1SU;BYMONTH=10", "END:STANDARD",
            "BEGIN:DAYLIGHT", "DTSTART:16010101T020000", "TZOFFSETFROM:+0100", "TZOFFSETTO:+0200",
            "RRULE:FREQ=YEARLY;INTERVAL=1;BYDAY=-1SU;BYMONTH=3", "END:DAYLIGHT", "END:VTIMEZONE",
        ];
        const start = `DTSTART;TZID=Romance Standard Time:${day.replace(/-/g, "")}T100000`;
        expect(getEventStart(read([start], "America/New_York", zone).event)?.toISOString()).toBe(`${day}T${utc}.000Z`);
    });

    it("should read a method in lower case", () => {
        expect(read([], "UTC", ["method:REPLY"]).calendar.method).toBe("REPLY");
    });

    it("should take linear time", () => {
        const start = performance.now();
        prepareIcs("BEGIN:VEVENT\r\n" + "BEGIN:VALARM\r\n".repeat(200_000), "UTC");
        prepareIcs("BEGIN:VEVENT\r\n" + "END:X\r\n \r\n".repeat(200_000), "UTC");
        expect(performance.now() - start).toBeLessThan(3000);
    });
});

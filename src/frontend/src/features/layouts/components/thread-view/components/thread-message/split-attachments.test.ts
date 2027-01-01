import { describe, expect, it } from "vitest";
import { Attachment } from "@/features/api/gen/models";
import { splitAttachments } from "./split-attachments";

const attachment = (id: string, props: Partial<Attachment> = {}) => ({
    blobId: id,
    name: `${id}.ics`,
    size: 100,
    type: "text/calendar; method=REQUEST",
    sha256: id,
    isEncodingProblem: false,
    isTruncated: false,
    ...props,
}) as Attachment;

const split = (...attachments: Attachment[]) => {
    const { calendarAttachments, regularAttachments } = splitAttachments(attachments);
    return [calendarAttachments, regularAttachments].map((list) => list.map(({ blobId }) => blobId));
};

describe("splitAttachments", () => {
    it("separates the invites from the other attachments", () => {
        expect(split(
            attachment("a"),
            attachment("b", { type: "image/png" }),
            attachment("c", { type: "application/ICS" })
        )).toEqual([["a", "c"], ["b"]]);
    });

    it("shows once an invite sent twice", () => {
        expect(split(
            attachment("a", { sha256: "same" }),
            attachment("b", { sha256: "same" }),
            attachment("c", { sha256: "", name: "x.ics" }),
            attachment("d", { sha256: "", name: "x.ics" }),
            attachment("e", { sha256: "", name: "y.ics" })
        )).toEqual([["a", "c", "e"], []]);
    });

    it("lists a withheld invite with the others, and one cut short in both", () => {
        expect(split(
            attachment("a", { isEncodingProblem: true }),
            attachment("b", { isTruncated: true })
        )).toEqual([["b"], ["a", "b"]]);
    });

    it("lists the invites past the tenth with the others", () => {
        const ids = Array.from({ length: 15 }, (_, index) => `invite${index}`);
        expect(split(...ids.map((id) => attachment(id)), attachment("again", { sha256: "invite3" })))
            .toEqual([ids.slice(0, 10), ids.slice(10)]);
    });
});

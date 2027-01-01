import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { readInviteUrls, renderInviteLinks } from "./invite-links";

const invite = (...properties: string[]) =>
    ["BEGIN:VCALENDAR", "BEGIN:VEVENT", ...properties, "END:VEVENT", "END:VCALENDAR", ""].join("\r\n");

const urls = (...properties: string[]) => [...readInviteUrls(invite(...properties))];

describe("readInviteUrls", () => {
    it.each([
        ["DESCRIPTION:see https://a.example/x now", ["https://a.example/x"]],
        ["LOCATION:https://a.example", ["https://a.example"]],
        ["URL;VALUE=URI:https://a.example/x", ["https://a.example/x"]],
        ["description:https://a.example/x", ["https://a.example/x"]],
        ["DESCRIPTION:https://a.exa\r\n mple/x", ["https://a.example/x"]],
        ["DESCRIPTION:https://a.exa\r\n\tmple/x", ["https://a.example/x"]],
        ["DESCRIPTION:one\\nhttps://a.example/1\\, https://b.example/2\\ntwo", ["https://a.example/1,", "https://b.example/2"]],
        ["DESCRIPTION:Teams<https://a.example/x?y=1>\\n", ["https://a.example/x?y=1"]],
    ])("reads %j", (property, expected) => {
        expect(urls(property)).toEqual(expected);
    });

    // Compared with rspamd 4.3.4: it extracts no URL, or one with another host.
    it.each([
        "DESCRIPTION:https://user@a.example/x",
        "DESCRIPTION:https://a.example'b@c.example",
        "DESCRIPTION:https://café.example/x",
        "DESCRIPTION:https://a_b.example:0/x",
        "DESCRIPTION:https:a/https://a.example/x",
        "DESCRIPTION:https://a.example\\Nb",
        "CATEGORIES:https://a.example/x",
        "\r\n https://a.example/x",
    ])("reads no link to a.example in %j", (property) => {
        expect(urls(property)).not.toContain("https://a.example");
        expect(urls(property)).not.toContain("https://a.example/x");
        expect(urls(property).filter((url) => /[@é_]/.test(url))).toEqual([]);
    });

    it("reads no URL past what rspamd reads", () => {
        const description = "DESCRIPTION:https://a.example/x";
        expect(urls("X-A:1\r\n".repeat(9_000) + description)).toHaveLength(1);
        expect(urls("X-A:1\r\n".repeat(10_000) + description)).toEqual([]);
        expect(urls(`X-A:${"é".repeat(600_000)}`, description)).toEqual([]);
    });

    it.each(["", "\r\n ", "\r "])("reads no URL cut short at the limit, before %j", (fold) => {
        const url = "https://a.example";
        for (let length = 249_850; length <= 250_050; length += 1) {
            const read = urls(`X-A:${"x".repeat(length)}`, `DESCRIPTION:${url}${fold}.b.example`);
            expect(read.filter((found) => found !== `${url}.b.example`)).toEqual([]);
        }
    });

    it("reads no URL of a file rspamd may take for another format", () => {
        const ics = invite("DESCRIPTION:https://a.example/x");
        expect(readInviteUrls(ics).size).toBe(1);
        for (const start of ["%PDF-1.4\r\n", "\uFEFF", "\r\n"]) {
            expect(readInviteUrls(start + ics).size).toBe(0);
        }
    });
});

describe("renderInviteLinks", () => {
    const render = (text: string, ...linked: string[]) =>
        renderToStaticMarkup(<>{renderInviteLinks(text, new Set(linked), "link")}</>);

    it("links the URLs read only", () => {
        expect(render("a https://a.example/x, b https://b.example.", "https://a.example/x,")).toBe(
            'a <a class="link" href="https://a.example/x" target="_blank" rel="noopener noreferrer">https://a.example/x</a>, b https://b.example.',
        );
    });

    it("does not link a URL cut short", () => {
        expect(render("https://a.example/x…", "https://a.example/xyz")).toBe("https://a.example/x…");
    });
});

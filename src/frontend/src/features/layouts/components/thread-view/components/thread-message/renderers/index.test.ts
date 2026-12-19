import { describe, expect, it } from "vitest";
import { isWithheld, renderBodyParts } from ".";

const NOTICE = "Not displayed <b>";

describe("renderBodyParts", () => {
    it("renders a withheld part as the notice, escaped", () => {
        const html = renderBodyParts(
            [{ partId: "1", type: "text/html", content: "", isEncodingProblem: true }],
            new Map(),
            undefined,
            NOTICE,
        );
        expect(html).toBe('<p class="body-part-withheld">Not displayed &lt;b&gt;</p>');
    });

    it("keeps the other parts around a withheld one", () => {
        const html = renderBodyParts(
            [
                { partId: "1", type: "text/plain", content: "Hello" },
                { partId: "2", type: "image/png", content: "", isEncodingProblem: true },
            ],
            new Map(),
            undefined,
            NOTICE,
        );
        expect(html).toBe(
            '<div class="body-part"><p class="text-plain-content">Hello</p></div>'
            + '<div class="body-part"><p class="body-part-withheld">Not displayed &lt;b&gt;</p></div>'
        );
    });

    it("shows text read in a guessed charset", () => {
        const html = renderBodyParts(
            [{ partId: "1", type: "text/plain", content: "cafÃ©", isEncodingProblem: true }],
            new Map(),
            undefined,
            NOTICE,
        );
        expect(html).toBe('<p class="text-plain-content">cafÃ©</p>');
    });
});

describe("isWithheld", () => {
    it.each([
        [{ content: "", isEncodingProblem: true }, true],
        [{ content: "x", isEncodingProblem: true }, false],
        [{ content: "" }, false],
    ])("%o is withheld: %s", (part, expected) => {
        expect(isWithheld({ partId: "1", type: "text/plain", ...part })).toBe(expected);
    });
});

import { describe, expect, it } from "vitest";
import { isWithheld, renderBodyPartsDocument } from ".";

const NOTICE = "Not displayed <b>";

const renderBodyParts = (...args: Parameters<typeof renderBodyPartsDocument>): string =>
    renderBodyPartsDocument(...args).body.innerHTML;

describe("renderBodyPartsDocument", () => {
    it("renders nothing for no part", () => {
        expect(renderBodyParts([], new Map())).toBe("");
        expect(renderBodyParts([{ partId: "1", type: "application/pdf", content: "x" }], new Map())).toBe("");
    });

    it("wraps each part when there are several", () => {
        const html = renderBodyParts(
            [
                { partId: "1", type: "text/html", content: "<p>a</p><p>b</p>" },
                { partId: "2", type: "image/png", content: "iVBO", cid: "c" },
                { partId: "3", type: "image/gif", content: "", cid: "d" },
            ],
            new Map([["d", "blob:x"]]),
        );
        expect(html).toBe(
            '<div class="body-part"><p>a</p><p>b</p></div>'
            + '<div class="body-part"><img src="data:image/png;base64,iVBO" loading="lazy" alt=""></div>'
            + '<div class="body-part"><img src="blob:x" loading="lazy" alt=""></div>'
        );
    });

    it("gives the nodes DOMPurify returned, not their HTML parsed again", () => {
        // DOMPurify parses with no doctype, in quirks mode, where a table may
        // be in a p. Parsed again with a doctype, as the iframe does, the p
        // ends before the table.
        const doc = renderBodyPartsDocument(
            [{ partId: "1", type: "text/html", content: "<p><table><tr><td>a</td></tr></table>" }],
            new Map(),
        );
        expect(doc.querySelector("p > table")).not.toBeNull();
        const reparsed = doc.createElement("body");
        reparsed.innerHTML = doc.body.innerHTML;
        expect(reparsed.querySelector("p > table")).toBeNull();
    });

    it("skips an HTML part the sanitizer empties, and does not wrap the one left", () => {
        const html = renderBodyParts(
            [
                { partId: "1", type: "text/html", content: "<script>alert(1)</script>" },
                { partId: "2", type: "text/plain", content: "Hello" },
                { partId: "3", type: "application/octet-stream", content: "x" },
            ],
            new Map(),
        );
        expect(html).toBe('<p class="text-plain-content">Hello</p>');
    });

    it("renders a withheld part as nothing with no notice", () => {
        expect(renderBodyParts([{ partId: "1", type: "text/html", content: "", isEncodingProblem: true }], new Map()))
            .toBe("");
    });

    it("resolves the cid images of an HTML part and applies the external image options", () => {
        const detected: string[] = [];
        const doc = renderBodyPartsDocument(
            [{
                partId: "1",
                type: "text/html",
                content: '<img src="cid:c1" width="20"><img src="https://a.example/i.png" width="20">',
            }],
            new Map([["c1", "blob:x"]]),
            {
                canDisplayExternalImages: true,
                displayExternalImages: true,
                onExternalImageDetected: () => detected.push("x"),
                getProxiedUrl: (url) => `/proxy?url=${encodeURIComponent(url)}`,
            },
        );
        expect(Array.from(doc.images, (image) => image.getAttribute("src"))).toEqual([
            "blob:x",
            "/proxy?url=https%3A%2F%2Fa.example%2Fi.png",
        ]);
        expect(detected).toEqual(["x"]);
    });

    it("puts every node in the document it returns, a new one each time", () => {
        const parts = [
            { partId: "1", type: "text/html", content: "<p>a<svg><a href='#x'><text>b</text></a></svg></p>" },
            { partId: "2", type: "text/plain", content: "c" },
            { partId: "3", type: "image/png", content: "iVBO" },
            { partId: "4", type: "text/html", content: "", isEncodingProblem: true },
        ];
        const doc = renderBodyPartsDocument(parts, new Map(), undefined, NOTICE);
        const other = renderBodyPartsDocument(parts, new Map(), undefined, NOTICE);
        expect(other).not.toBe(doc);
        expect(other.body.isEqualNode(doc.body)).toBe(true);
        const walker = doc.createTreeWalker(doc.body);
        let count = 0;
        while (walker.nextNode()) {
            expect(walker.currentNode.ownerDocument).toBe(doc);
            count += 1;
        }
        expect(count).toBeGreaterThan(10);
        doc.body.querySelector("p")!.remove();
        expect(other.body.querySelector("p")).not.toBeNull();
    });

    it("keeps the namespaces DOMPurify parsed", () => {
        const doc = renderBodyPartsDocument(
            [{ partId: "1", type: "text/html", content: "<svg><a><text>x</text></a></svg><math><mi>y</mi></math>" }],
            new Map(),
        );
        expect(doc.querySelector("svg a")!.namespaceURI).toBe("http://www.w3.org/2000/svg");
        expect(doc.querySelector("math mi")!.namespaceURI).toBe("http://www.w3.org/1998/Math/MathML");
    });

    it("keeps its nodes inert", () => {
        const doc = renderBodyPartsDocument(
            [{ partId: "1", type: "text/html", content: '<p>x</p><img src="https://a.example/x.png">' }],
            new Map(),
        );
        expect(doc).not.toBe(document);
        expect(doc.defaultView).toBeNull();
    });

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

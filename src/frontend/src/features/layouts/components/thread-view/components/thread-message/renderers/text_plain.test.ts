import { describe, expect, it } from "vitest";
import { linkifyNode } from "./linkify";
import { breakLongRuns, textPlainNode } from "./text_plain";

describe("breakLongRuns", () => {
    /** The text of a plain text message, cut at each <wbr>. */
    const pieces = (content: string) => {
        const doc = document.implementation.createHTMLDocument("");
        doc.body.append(textPlainNode(doc, content)!);
        linkifyNode(doc.body);
        breakLongRuns(doc.body);
        // Nothing is added to what is read, copied or searched.
        expect(doc.body.textContent).toBe(content);
        const cut = [""];
        const walker = doc.createTreeWalker(doc.body);
        while (walker.nextNode()) {
            const node = walker.currentNode;
            if (node.nodeName === "WBR") cut.push("");
            else if (node.nodeType === Node.TEXT_NODE) cut[cut.length - 1] += (node as Text).data;
        }
        return { doc, cut };
    };

    it.each([["digits", "1"], ["Arabic letters", "\u0645"], ["letters", "x"]])("cuts a long run of %s", (_label, char) => {
        expect(pieces(char.repeat(1250)).cut.map((piece) => piece.length)).toEqual([500, 500, 250]);
    });

    it.each([
        "1".repeat(500),
        `${"1".repeat(500)} ${"1".repeat(500)}\n${"1".repeat(500)}\t${"1".repeat(500)}`,
        "Hello\n  world\t!",
    ])("leaves shorter runs whole", (content) => {
        expect(pieces(content).cut).toEqual([content]);
    });

    it("never cuts a character in two", () => {
        // The pairs straddle the limit.
        const { cut } = pieces(`x${"\u{1F600}".repeat(600)}`);
        expect(cut.length).toBe(3);
        for (const piece of cut) expect(piece.isWellFormed()).toBe(true);
    });

    it("keeps a long link one link, to the same address", () => {
        const url = `https://a.example/${"1".repeat(1250)}`;
        const { doc, cut } = pieces(`see ${url} there`);
        const links = doc.querySelectorAll("a");
        expect(links.length).toBe(1);
        expect(links[0].getAttribute("href")).toBe(url);
        expect(links[0].textContent).toBe(url);
        expect(cut.length).toBe(3);
    });

    it("counts a run across a link", () => {
        const { doc, cut } = pieces(`(${"1".repeat(300)}(https://a.example/${"1".repeat(300)})`);
        expect(doc.querySelectorAll("a").length).toBe(1);
        expect(cut.map((piece) => piece.length)).toEqual([500, 121]);
    });

    it("leaves the text of an HTML message alone", () => {
        const doc = document.implementation.createHTMLDocument("");
        doc.body.innerHTML = `<p>${"1".repeat(3000)}</p>`;
        breakLongRuns(doc.body);
        expect(doc.querySelector("wbr")).toBeNull();
    });

    it("cuts a long text in linear time", () => {
        const start = performance.now();
        expect(pieces("1".repeat(3_000_000)).cut.length).toBe(6000);
        expect(performance.now() - start).toBeLessThan(5000);
    });
});

describe("textPlainNode", () => {
    const doc = () => document.implementation.createHTMLDocument("");

    it("gives nothing for no content", () => {
        expect(textPlainNode(doc(), "")).toBeNull();
    });

    it("gives a paragraph of the text, in the given document", () => {
        const owner = doc();
        const paragraph = textPlainNode(owner, "Hello\n  world\t!")!;
        expect(paragraph.ownerDocument).toBe(owner);
        expect(paragraph.localName).toBe("p");
        expect(paragraph.className).toBe("text-plain-content");
        expect(paragraph.textContent).toBe("Hello\n  world\t!");
    });

    it.each([
        "<img src=x onerror=alert(1)>",
        "</p><script>alert(1)</script>",
        "&lt;b&gt; &amp; &#60;",
        "<!-- comment --><![CDATA[x]]>",
        "\u0000\ud800 nul and a lone surrogate",
    ])("keeps %j as text, never as markup", (content) => {
        const paragraph = textPlainNode(doc(), content)!;
        expect(paragraph.childNodes.length).toBe(1);
        expect(paragraph.firstChild!.nodeType).toBe(Node.TEXT_NODE);
        expect(paragraph.textContent).toBe(content);
    });
});

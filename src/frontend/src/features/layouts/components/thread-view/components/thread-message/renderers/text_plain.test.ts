import { describe, expect, it } from "vitest";
import { textPlainNode } from "./text_plain";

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

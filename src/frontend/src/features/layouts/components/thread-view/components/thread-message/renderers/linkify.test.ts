import { describe, expect, it } from "vitest";
import { htmlSourceText, linkifyNode } from "./linkify";

/** `linkifyNode` on the body `html` gives, as HTML: `html` itself when no link is added. */
const linkifyHtml = (html: string, sources?: readonly string[]): string => {
    const doc = document.implementation.createHTMLDocument("");
    doc.body.innerHTML = html;
    return linkifyNode(doc.body, sources) ? doc.body.innerHTML : html;
};

describe("linkifyNode", () => {
    it("should return empty content unchanged", () => {
        expect(linkifyHtml("")).toBe("");
    });

    it("should leave text without URL untouched", () => {
        const html = "<p>Hello world</p>";
        expect(linkifyHtml(html)).toBe(html);
    });

    it("should wrap a bare http(s) URL in an anchor", () => {
        expect(linkifyHtml("<p>See https://example.com/page for details</p>")).toBe(
            '<p>See <a href="https://example.com/page" target="_blank" rel="noopener noreferrer">https://example.com/page</a> for details</p>'
        );
    });

    it("should prefix www URLs with https", () => {
        expect(linkifyHtml("<p>Visit www.example.com now</p>")).toBe(
            '<p>Visit <a href="https://www.example.com" target="_blank" rel="noopener noreferrer">www.example.com</a> now</p>'
        );
    });

    it("should linkify several URLs in the same text node", () => {
        const result = linkifyHtml("<p>https://a.example and https://b.example</p>");
        expect(result).toContain('href="https://a.example"');
        expect(result).toContain('href="https://b.example"');
        expect(result).toContain("</a> and <a");
    });

    it("should not link comma-separated URLs pasted without a space", () => {
        // rspamd reads one URL, of host a.example (or none when the comma is
        // in the host), never b.example.
        expect(linkifyHtml("<p>https://a.example,https://b.example</p>")).toBe("<p>https://a.example,https://b.example</p>");
        expect(linkifyHtml("<p>https://a.example/x,https://b.example/y</p>")).toBe(
            '<p><a href="https://a.example/x,https://b.example/y" target="_blank" rel="noopener noreferrer">https://a.example/x,https://b.example/y</a></p>'
        );
    });

    // What rspamd 4.3.3 extracts, probed with rspamadm: a URL is linked only
    // when rspamd extracts it with the same host.
    it.each([
        // Linked.
        ["see https://a.example/x next", "https://a.example/x"],
        ["see <https://a.example/x> next", "https://a.example/x"],
        ["<https://a.example/x>> next", "https://a.example/x"],
        ['"https://a.example/x"', "https://a.example/x"],
        ["'https://a.example/x'", "https://a.example/x"],
        ["(www.a.example)", "https://www.a.example"],
        ['"www.a.example"', "https://www.a.example"],
        ["[www.a.example]", "https://www.a.example"],
        [" www.a.example", "https://www.a.example"],
        ["abchttps://a.example/x", "https://a.example/x"],
        ["x:https://a.example/x y", "https://a.example/x"],
        ["see https://a.example/x, next", "https://a.example/x"],
        ["see https://a.example:8080/x next", "https://a.example:8080/x"],
        ["https://a.example/x\tnext", "https://a.example/x"],
        // Not linked: rspamd extracts none, or another host.
        ["see https://a.example/x> next", null],
        ["see https://a.example/x>", null],
        ["see https://a.example/x.> next", null],
        ["see https://a.example/x</b> next", null],
        ["see https://a.example/x > next", null],
        ["see www.a.example/x> next", null],
        ["linkedin:www.a.example/x", null],
        ["_www.a.example", null],
        ["1www.a.example", null],
        ["-www.a.example", null],
        [".www.a.example", null],
        ["see https://a.example:/x next", null],
        ["see https://a.example:x/ next", null],
        ["see https://a.example: next", null],
        ["see https://a.example.: next", null],
        ["see https://a.example: 80 next", null],
        ["see https://a.example:0 next", null],
        ["see https://a.example:65536 next", null],
        ["see https://-a.example next", null],
        ["see https://a.example:65535 next", "https://a.example:65535"],
        ["see https://a.example:080 next", "https://a.example:080"],
        ["see https://a.example, next", "https://a.example"],
        ["see https://a.example. Next", "https://a.example"],
        ["see https://a.example) next", "https://a.example"],
        ["see https://a.comor next", "https://a.comor"],
        ["see https://10.0.0.1/x next", "https://10.0.0.1/x"],
        ["see https://a.example:8080/x. next", "https://a.example:8080/x"],
        // Found by fuzzing against rspamd.
        ["see https://a.example:80; next", null],
        ["see https://a.example:8080. next", null],
        ["see https://a.example:80’ next", null],
        ["see https://a.example:80' next", null],
        ['see "https://a.example:80"', null],
        ["see https://a.example’ next", null],
        ["see https://a.example» next", null],
        ["see https://a.example.. next", null],
        ["see https://a.example..} next", null],
        ["see https://a.example})/ next", null],
        ["see https://a.example!?x next", null],
        ["see www.a.example.123 next", null],
        ["see https://1071396130/ next", null],
        // Hosts readers may resolve otherwise.
        ["see https://good.example@a.example/x next", null],
        ["see https://a.example\\@good.example/ next", null],
        ["see https://%61.example/x next", null],
        ["see https://bé.example/x next", null],
        // Browsers open 0.0.0.127 and 1.2.3.8.
        ["see https://0x7f/x next", null],
        ["see https://1.2.3.010/x next", null],
        ["see https://a.0X1f/x next", null],
        ["see https://1.2.3.256/x next", null],
    ])("links %j only as rspamd extracts it", (text, href) => {
        const container = document.createElement("div");
        container.innerHTML = linkifyHtml(`<p>${text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")}</p>`);
        const anchors = Array.from(container.querySelectorAll("a"));
        expect(anchors.map(anchor => anchor.getAttribute("href"))).toEqual(href ? [href] : []);
    });

    it.each([
        // rspamd joins text across inline elements: host a.examplex.example.
        ["<p><b>https://a.example</b>x.example/z</p>", []],
        ["<p><span>https://a.example/x</span><span>y</span></p>", []],
        ["<p>https://a.example/x<span>&gt;</span> next</p>", []],
        ["<p>see<b>www.a.example</b></p>", []],
        ["<p>see <i>https://a.example/x</i> next</p>", ["https://a.example/x"]],
        ['<p><b>https://a.example/x</b>"q"</p>', ["https://a.example/x"]],
        ["<p><b>see </b>www.a.example</p>", ["https://www.a.example"]],
    ])("reads the text around %s as rspamd joins it", (html, hrefs) => {
        const container = document.createElement("div");
        container.innerHTML = linkifyHtml(html);
        expect(Array.from(container.querySelectorAll("a")).map(anchor => anchor.getAttribute("href"))).toEqual(hrefs);
    });

    it("should not touch URLs already wrapped in an anchor", () => {
        const html = '<p><a href="https://real.example">https://displayed.example</a></p>';
        expect(linkifyHtml(html)).toBe(html);
    });

    it("should not linkify inside style or script contents", () => {
        const html = "<style>body { background: url(https://example.com/bg.png); }</style><p>text</p>";
        expect(linkifyHtml(html)).toBe(html);
    });

    it("should change only the nodes under the root, and tell whether it did", () => {
        const doc = document.implementation.createHTMLDocument("");
        doc.body.innerHTML = "<p>https://a.example</p> <p>https://b.example</p>";
        const [first, second] = Array.from(doc.querySelectorAll("p"));
        expect(linkifyNode(second, undefined)).toBe(true);
        expect(first.innerHTML).toBe("https://a.example");
        expect(second.querySelector("a")?.getAttribute("href")).toBe("https://b.example");
        expect(linkifyNode(second, undefined)).toBe(false);
    });

    // An anchor added there would be an SVG or MathML element: the
    // sanitizer leaves MathML no link.
    it.each([
        "<math>https://a.example</math>",
        "<math><mi>https://a.example</mi></math>",
        "<svg><text>https://a.example</text></svg>",
        "<svg><desc>https://a.example</desc></svg>",
    ])("should not linkify in SVG or MathML: %s", (html) => {
        expect(linkifyHtml(html)).toBe(html);
    });

    it("should exclude trailing sentence punctuation from the URL", () => {
        expect(linkifyHtml("<p>Go to https://example.com/page.</p>")).toBe(
            '<p>Go to <a href="https://example.com/page" target="_blank" rel="noopener noreferrer">https://example.com/page</a>.</p>'
        );
    });

    it("should exclude a closing parenthesis wrapping the URL", () => {
        expect(linkifyHtml("<p>(see https://example.com/page)</p>")).toBe(
            '<p>(see <a href="https://example.com/page" target="_blank" rel="noopener noreferrer">https://example.com/page</a>)</p>'
        );
    });

    it("should keep balanced parentheses inside the URL", () => {
        expect(linkifyHtml("<p>https://en.wikipedia.org/wiki/Test_(unit)</p>")).toBe(
            '<p><a href="https://en.wikipedia.org/wiki/Test_(unit)" target="_blank" rel="noopener noreferrer">https://en.wikipedia.org/wiki/Test_(unit)</a></p>'
        );
    });

    it("should linkify URLs in nested markup while preserving structure", () => {
        const result = linkifyHtml("<div><p>intro</p><blockquote>quoted https://example.com text</blockquote></div>");
        expect(result).toBe(
            '<div><p>intro</p><blockquote>quoted <a href="https://example.com" target="_blank" rel="noopener noreferrer">https://example.com</a> text</blockquote></div>'
        );
    });
});

describe("linkifyNode with the sources", () => {
    const linked = (source: string): string[] => {
        const result = linkifyHtml(source, [htmlSourceText(source)]);
        return Array.from(new DOMParser().parseFromString(result, "text/html").querySelectorAll("a")).map(
            (anchor) => anchor.getAttribute("href") ?? ""
        );
    };

    // The browser drops those tags and joins the text around: rspamd reads
    // the text apart, and extracts no such URL.
    it.each([
        "<p>h<td>ttps://evil.example</p>",
        "<p>http://ww</div>w.evil.example</p>",
        "<p>https://evil.exa</font>mple</p>",
        "<p>https://a.example</td>x.example</p>",
    ])("should not link a URL across a tag the browser drops: %s", (source) => {
        expect(linkifyHtml(source)).toContain("<a ");
        expect(linked(source)).toEqual([]);
    });

    it.each([
        ["<p>See https://a.example/x?y=1&amp;z=2 now</p>", ["https://a.example/x?y=1&z=2"]],
        ["<p title=\"x>https://b.example\">https://a.example</p>", ["https://a.example"]],
        ["<p>a < b https://a.example</p>", ["https://a.example"]],
        ["<p>https://a.example</p>\n<p>https://b.example</p>", ["https://a.example", "https://b.example"]],    ])("should link a URL the source shows whole: %s", (source, hrefs) => {
        expect(linked(source)).toEqual(hrefs);
    });

    it.each([
        '<p title="x>https://evil.example">h<td>ttps://evil.example</p>',
        "<p title='x>https://evil.example'>h<td>ttps://evil.example</p>",
        "<!-- x > https://evil.example --><p>h<td>ttps://evil.example</p>",
    ])("should not take attributes or comments for text: %s", (source) => {
        expect(htmlSourceText(source)).not.toContain("https://evil.example");
        expect(linked(source)).toEqual([]);
    });

    it("should read the sources as text", () => {
        expect(htmlSourceText("a<b>c</b>&lt;d&gt;<!--e-->f&amp;g")).toBe("a\nc\n<d>\nf&g");
    });

    it("should read an unclosed quote to the end, as browsers do", () => {
        expect(htmlSourceText('a<p title="x>https://evil.example')).toBe("a\n");
    });
});

// Each took seconds to minutes on a message of a few hundred KB, which
// froze the tab of whoever opened it.
describe("linkifyNode in linear time", () => {
    const fast = (run: () => unknown) => {
        const start = performance.now();
        run();
        expect(performance.now() - start).toBeLessThan(1000);
    };

    it("should read many tags before an unclosed quote", () => {
        fast(() => htmlSourceText("<a ".repeat(100_000) + '"'));
    });

    it("should trim many closing brackets", () => {
        fast(() => linkifyHtml(`<p>https://a.example/${")".repeat(100_000)}</p>`));
    });

    it("should trim much punctuation after a host", () => {
        fast(() => linkifyHtml(`<p>https://a${",".repeat(100_000)}x</p>`));
    });

    it("should check many URLs against a long source", () => {
        const html = "<p>" + Array.from({ length: 2_000 }, (_, i) => `https://a${i}.example`).join(" ") + "</p>";
        fast(() => linkifyHtml(html, ["x".repeat(5_000_000)]));
    });
});

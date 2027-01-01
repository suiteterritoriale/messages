import { describe, expect, it } from "vitest";
import { htmlSource, linkifyNode, LinkSource } from "./linkify";

const htmlSourceText = (html: string) => htmlSource(html).text;

/** `linkifyNode` on the body `html` gives, as HTML: `html` itself when no link is added. */
const linkifyHtml = (html: string, sources?: readonly LinkSource[]): string => {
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

    // What rspamd 4.3.4 extracts, probed with rspamadm: a URL is linked only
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
        // The path of the URL before, to rspamd.
        ["https:a/https://evil.example", null],
        ["http:/a?https://evil.example", null],
        ["ftp.a/https://evil.example", null],
        ["https:a/\u00a0https://evil.example", null],
        ["https:a/ https://b.example", "https://b.example"],
        ["voir:https://b.example", "https://b.example"],
        // A user name.
        ["see https://evil.example'@ next", null],
        ['see https://evil.example"x@y next', null],
        ["see <https://evil.example>@ next", null],
        ["see https://b.example/x'@ next", "https://b.example/x"],
        ["a@x.example:https://b.example", "https://b.example"],
        // A password, white space first.
        ["see https:a: https://evil.example/x@y next", null],
        ["see www.: https://evil.example/x@y next", null],
        ["see https:a: https://b.example/x next", "https://b.example/x"],
        ["see https:a: https://b.example/x a@b.example", "https://b.example/x"],
        ["see a: https://b.example/x@y next", "https://b.example/x@y"],
        // After "<", rspamd reads a URL on past a line break.
        ["see <https://a.example\nx.evil.example/ next", null],
        ["see <https://a.example\r\nx.evil.example/ next", "https://a.example"],
        ["see <https://a.example\rx.evil.example/ next", null],
        ["see <\u200Bhttps://a.example\nx.evil.example/ next", null],
        ["see <\nhttps://a.example\rx.evil.example/ next", null],
        ["see <\nhttps://a.example\nx.evil.example/ next", "https://a.example"],
        ["see <\r\nhttps://a.example\r\n> next", "https://a.example"],
        // A "<" ending the line before opens the URL.
        ["see <\nhttp:a.example/x<\nhttps://evil.example/ next", null],
        ["see <\n\u200Bhttp:a.example/x<&\n&https://evil.example/ next", null],
        ["see <\nhttp:a.example/x\nhttps://b.example/ next", "https://b.example/"],
        ["see <https:a/\nhttps://evil.example next", null],
        ["see <www.a/\nwww.evil.example next", "https://www.a/"],
        ["see <https:a/>\nhttps://b.example next", "https://b.example"],
        ["see <https:a/ \nhttps://b.example next", "https://b.example"],
        ["see <https://a.example/x\nnext", "https://a.example/x"],
        ["see <https://a.example>\nnext", "https://a.example"],
        ["see (https:a/\nhttps://b.example next", "https://b.example"],
        // Characters it drops first: a soft hyphen, a zero width space.
        ["see <\u00ADhttps:a/\nhttps://evil.example next", null],
        ["see h\u200Bttps:a/https://evil.example next", null],
        ["see w\u200Dww.a/https://evil.example next", null],
        ["see https:a\u00AD:\nhttps://evil.example/x@y next", null],
        ["see \u00ADhttps://b.example next", "https://b.example"],
        ["a\u00ADb\u00ADhttps://b.example next", "https://b.example"],
        ["see h\u200Bttps:a/ https://b.example next", "https://b.example"],
        // White space rspamd extracts no "www." URL, or port, next to.
        ["see \vwww.evil.example next", null],
        ["see\rwww.evil.example next", null],
        // A line break it removes after a "<", so "www." follows a letter.
        ["a <b\nwww.evil.example next", null],
        ["a <b\nhttps://a.example next", "https://a.example"],
        ["a <b\r\nwww.a.example next", "https://www.a.example"],
        ["a <b\n\nwww.a.example next", "https://www.a.example"],
        ["a <b>\nwww.a.example next", "https://www.a.example"],
        ["a <\nwww.a.example next", "https://www.a.example"],
        // A scheme or "www." across a line break it removes.
        ["h\rttp://a.example/xhttps://evil.example/ next", null],
        ["ht\rt\rp://a.example/xhttps://evil.example/ next", null],
        ["h\u200B\rttp://a.example/xhttps://evil.example/ next", null],
        ["w\rww.a.example/xhttps://evil.example/ next", null],
        ["ftp:h\rttp://a.example/xhttps://evil.example/ next", null],
        ["a <b h\nttp://a.example/xhttps://evil.example/ next", null],
        ["h\rttps:a: https://evil.example/x@y next", null],
        ["<h\rttp://a.example/\nhttps://b.example/ next", "https://b.example/"],
        ["http:\rhttps://b.example/ next", "https://b.example/"],
        ["h\r\nttp://a.example/xhttps://b.example/ next", "https://b.example/"],
        ["Site\rvoir:https://b.example/ next", "https://b.example/"],
        ["see\rhttps://b.example/ next", "https://b.example/"],
        // The host of an email address goes on past a no-break space.
        ["x@a.example\u00A0www.evil.example next", null],
        ["x@a.example\u00A0–\u00A0www.evil.example next", null],
        ["x@a.example \u00A0www.b.example next", "https://www.b.example"],
        ["x@a.example,\u00A0www.b.example next", "https://www.b.example"],
        ["Site\u00A0:\u00A0www.b.example next", "https://www.b.example"],
        ["Site\u00A0www.b.example next", "https://www.b.example"],
        ["x@a.example\u00A0https://b.example next", "https://b.example"],
        ["see https://evil.example:80\v next", null],
        ["see www./x next", null],
        ["see www.# next", null],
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
        container.innerHTML = linkifyHtml(`<p>${text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/\r/g, "&#13;")}</p>`);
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
        const result = linkifyHtml(source, [htmlSource(source)]);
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

    // rspamd 4.3.4 extracts "https://a.example/x" of each.
    it.each([
        "<div>https://a.example/x</div><div>text</div>",
        '<div dir="ltr">https://a.example/x</div><div class="gmail_quote">On Monday</div>',
        "<p>https://a.example/x</p><p>text</p>",
        "https://a.example/x<br>text",
        "https://a.example/x<BR />text",
        "<div><b>https://a.example/x</b></div><div><b>text</b></div>",
        "<table><tr><td>https://a.example/x</td><td>text</td></tr></table>",
        "<div>text</div><div>https://a.example/x</div>",
        "<style>p{color:red}</style><p>https://a.example/x</p><p>text</p>",
        "<style>p{display:inline}</style>https://a.example/x<br>text",
    ])("should link a URL that a line break ends: %s", (source) => {
        expect(linked(source)).toEqual(["https://a.example/x"]);
    });

    // rspamd 4.3.4 extracts "https://a.examplex.test" of each.
    it.each([
        "<b>https://a.example</b>x.test",
        "<ul><li>https://a.example</li><li>x.test</li></ul>",
        "<span>https://a.example</span></br><span>x.test</span>",
        "<span>https://a.example</span></hr><span>x.test</span>",
        '<div style="display:inline">https://a.example</div><div style="display:inline">x.test</div>',
        "<style>div{display:inline}</style><div>https://a.example</div><div>x.test</div>",
        "<style>div{d\\69 splay:inline}</style><div>https://a.example</div><div>x.test</div>",
        "<div>https://a.example</div><div>x.test</div><style>div{display:inline}</style>",
        "<b>https://a.example</b><!--<br>--><b>x.test</b>",
        "<b>https://a.example</b><style><br></style><b>x.test</b>",
        "<b>https://a.example</b><title></titlex><br></title><b>x.test</b>",
        '<b>https://a.example</b><i title="<br>">x.test</i>',
        "<b>https://a.example</b><b>&#3</b><b>2;x.test</b>",
        "<b>https://a.example</b><!-- --!>x.test",
        "<b>https://a.example</b><!-- --!>x.test<br>-->",
        "<b>https://a.example</b><!--->x.test<br>-->",
        "<b>https://a.example</b><i '>x.test<br>'>",
    ])("should not link a URL rspamd reads with the text after it: %s", (source) => {
        expect(linked(source)).toEqual([]);
    });

    // The shown text lacks what follows the URL for rspamd: the sanitizer
    // drops an element with its content, or browsers a tag left open.
    it.each([
        ["https://a.example<iframe>@evil.example</iframe>", []],
        ["https://a.example<video>.evil.example</video>", []],
        ["https://a.example:80<a href='https://b.example/->x</a>", []],
        ["https://a.example <iframe>@evil.example</iframe>", ["https://a.example"]],
        ["https://a.example<title>@evil.example</title>", ["https://a.example"]],
        ["https://a.example<p>next</p>", ["https://a.example"]],
        // Browsers may move the text of a table after it.
        ["https://a.example<b '><table>.evil.example<td '> x", []],
        ["https://a.example <b '><table>.evil.example<td '> x", ["https://a.example"]],
        ["https://a.example<b title='>'> x</b>", ["https://a.example"]],
    ])("reads what is not shown of %s", (source, hrefs) => {
        const container = document.createElement("div");
        container.innerHTML = linkifyHtml(source.replace(/<.*/, ""), [htmlSource(source)]);
        expect(Array.from(container.querySelectorAll("a")).map(anchor => anchor.getAttribute("href"))).toEqual(hrefs);
    });

    // rspamd reads no text in the first ones.
    it.each([
        ["&lt; https://a.example", "< https://a.example", false],
        ["&lt;3 https://a.example", "<3 https://a.example", false],
        ["&lt;3 https://a.example x", "<3 https://a.example <html>x", false],
        ["&lt;3 https://a.example ", "<3 https://a.example </", false],
        ["&lt;3 https://a.example ", "<3 https://a.example </b x", false],
        ["&lt;3 x https://a.example", "<3 x <html>https://a.example", true],
        [" &lt;3 https://a.example", " <3 https://a.example", true],
        ["&lt;3 <b>https://a.example</b>", "<3 <b>https://a.example</b>", true],
        ["&lt;3 https://a.example", "&lt;3 https://a.example", true],
    ])("links %s, sent as %s: %s", (html, source, isLinked) => {
        expect(linkifyHtml(html, [htmlSource(source)]).includes("<a ")).toBe(isLinked);
    });

    it("should leave out the content of a style element", () => {
        // rspamd 4.3.4 extracts "https://a.example/phttps://b.example".
        const source = "https://a.example/p<style> p{color:red} </style><b>https://b.example</b><br>text";
        expect(linked(source)).toEqual([]);
        expect(linkifyHtml(source.replace("<br>", ""))).not.toContain("<a ");
    });

    it.each([
        "<b>https://a.example</b></th>text",
        "<div>https://a.example:80</div><div>text</div>",
        "<b>https://a.example</b><noscript><br></noscript>text",
        '<b>https://a.example</b><div title="a&amp;b">text</div>',
    ])("should not link a URL whose end is in doubt: %s", (source) => {
        expect(linked(source)).toEqual([]);
    });

    // rspamd 4.3.4 extracts "https://a.b" of each.
    it.each([
        "&https://a.b&#46x.example/x",
        "&x,https://a.b&#x2Ex.example/x",
        "&copy,https://a.b&#46x.example/x",
        "&a&b&x\u00A0https://a.b&#46x.example/x",
        "https://a.b&#X2Ex.example/x",
        "https://a.b&#46&#120;.example/x",
    ])("should not link a URL holding an entity rspamd does not decode: %s", (source) => {
        expect(linkifyHtml(source)).toContain('href="https://a.b.x.example/x"');
        expect(linked(source)).toEqual([]);
    });

    it.each([
        "&https://a.b&#46;x.example/x",
        "&x;https://a.b&#46x.example/x",
        "a & https://a.b&#46x.example/x",
        "https://a.b&#x2Ex.example/x",
        "https://a.b&#X2E;x.example/x",
    ])("should link a URL holding an entity rspamd decodes: %s", (source) => {
        expect(linked(source)).toEqual(["https://a.b.x.example/x"]);
    });

    // rspamd 4.3.4 extracts one URL of each, of host a.example.
    it.each([
        "https://a.example/&x&#32https://b.example",
        "https://a.example/&#X20https://b.example",
        "https://a.example/&#65&Tab;https://b.example",
        "https://a.example/&x&#46y&#32https://b.example",
        "https://a.example/&#x3c&&Tab;https://b.example",
    ])("should not link a URL after a space rspamd does not decode: %s", (source) => {
        expect(linkifyHtml(source)).toContain('href="https://b.example"');
        expect(linked(source)).toEqual([]);
    });

    it("should see the URL that follows an entity rspamd does not decode", () => {
        // rspamd 4.3.4 extracts "https://a.example/<&https:/b.example".
        expect(linked("&x&ltwww.https://a.example/<&https://b.example")).toEqual([]);
    });

    // rspamd 4.3.4 extracts no URL of these.
    it.each([
        "&ltwww.b.example/&",
        "&quotwww.b&period;example",
        "&x&#60www.b.example",
        "&#X3Cwww.b.example",
    ])("should not link a www. URL after an entity with no semicolon: %s", (source) => {
        expect(linkifyHtml(source)).toContain('href="https://www.b.example');
        expect(linked(source)).toEqual([]);
    });

    it("should link a www. URL after an entity", () => {
        expect(linked("&x&lt;www.b.example next")).toEqual(["https://www.b.example"]);
    });

    // rspamd 4.3.4 extracts "https://a.example/%https:/evil.example" of the first ones.
    it.each([
        ["<iframe><h http:a.example/%</iframe>https://evil.example", []],
        ["<noembed></h http:a.example/%</noembed>https://evil.example", []],
        ["<iframe><h x</iframe>https://b.example", ["https://b.example"]],
        ['<iframe src="x"></iframe>https://b.example', ["https://b.example"]],
    ])("reads the content of a raw element as text: %s", (source, hrefs) => {
        const container = document.createElement("div");
        container.innerHTML = linkifyHtml(source.replace(/<.*>/, ""), [htmlSource(source)]);
        expect(Array.from(container.querySelectorAll("a")).map(anchor => anchor.getAttribute("href"))).toEqual(hrefs);
    });

    it("should read an encoded carriage return as displayed", () => {
        // rspamd 4.3.4 extracts "http://a.example/xhttps:/b.example".
        expect(linked("<p>h&#13;ttp://a.example/xhttps://b.example next</p>")).toEqual([]);
        expect(linked("<p>x&#13;www.a.example next</p>")).toEqual([]);
    });

    it("should link a URL with a query written with bare ampersands", () => {
        expect(linked("<p>https://a.example/?a=1&b=2&c=3 next</p>")).toEqual(["https://a.example/?a=1&b=2&c=3"]);
    });

    it("should not take a private use character for a joint", () => {
        const source = "<b>https://a.example</b>x.test https://a.exa&#xE000;mple y";
        expect(linked(source)).not.toContain("https://a.example");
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

    it.each(["&lt;https:a\n", "https:a: @", "https:///", "https:/ /:", "www."])("should read many %j", (content) => {
        fast(() => linkifyHtml(`<p>${content.repeat(50_000)}</p>`));
    });

    it("should check many URLs against a long source", () => {
        const html = "<p>" + Array.from({ length: 2_000 }, (_, i) => `https://a${i}.example`).join(" ") + "</p>";
        const text = "x".repeat(5_000_000);
        fast(() => linkifyHtml(html, [{ text, joined: text }]));
    });

    // 10 MB, the default limit of an incoming message: a pattern overflowed the stack.
    it.each(['""', "x"])("should read one long tag of %s", (content) => {
        const source = `a<a ${content.repeat(10_000_000 / content.length)}>b`;
        expect(htmlSource(source)).toMatchObject({ text: "a\nb", joined: "" });
    });

    it.each(["a ", "a=1 ", "a ='b'\n", " ", "a", '"" '])("should check a tag of many %j", (content) => {
        fast(() => htmlSource(`<a ${content.repeat(990_000 / content.length)}<>b`));
        fast(() => htmlSource(`<a ${content.repeat(990_000 / content.length)}>b`));
    });

    it("should read many raw text elements", () => {
        fast(() => htmlSource("<title>".repeat(100_000)));
        fast(() => htmlSource("<title></title>".repeat(50_000)));
    });
});

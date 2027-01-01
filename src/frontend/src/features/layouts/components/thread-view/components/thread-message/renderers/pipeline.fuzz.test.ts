import { describe, expect, it } from "vitest";
import { UnquoteMessage } from "@/features/utils/unquote-message";
import MailHelper from "@/features/utils/mail-helper";
import { BodyPart, renderBodyPartsDocument } from ".";
import { htmlSource, linkifyNode } from "./linkify";
import { copyMessageInto } from "./utils";

// Random messages, seeded so a failure replays, made of what mutation XSS
// and parser differentials are made of. Each goes through what the message
// iframe shows: rendered, unquoted, linkified and copied into a document.

const TAGS = [
    "p", "b", "a", "div", "span", "table", "tr", "td", "caption", "select", "option", "form", "button", "li",
    "svg", "math", "mtext", "mi", "mglyph", "malignmark", "annotation-xml", "foreignObject", "desc", "title",
    "style", "template", "noscript", "noembed", "noframes", "xmp", "textarea", "iframe", "script", "object",
    "embed", "img", "image", "use", "animate", "set", "font", "frameset", "base", "meta", "link", "plaintext",
    "blockquote", "details", "summary", "area", "map", "picture", "source", "video", "audio", "input",
    // Unknown: dropped, its content kept.
    "foo",
];
const ATTRIBUTES = [
    'href="javascript:alert(1)"', 'href="  jav&#x09;ascript:alert(1)"', 'href="java\nscript:alert(1)"',
    'href="https://a.example"', 'href="#x"', 'xlink:href="javascript:alert(1)"', 'src="x"',
    'src="https://a.example/i.png"', 'src="cid:c1"', 'srcset="https://a.example/i.png 2x"',
    'onerror="alert(1)"', 'onload=alert(1)', 'style="background:url(javascript:alert(1))"',
    'style="height:100vh"', 'title="</style><img src=x onerror=alert(1)>"', 'id="x"', 'name="x"',
    'class="gmail_quote"', 'type="cite"', 'action="javascript:alert(1)"', 'formaction="javascript:alert(1)"',
    'attributename="href"', 'to="javascript:alert(1)"', 'encoding="text/html"', 'is="x"', 'data-x="1"',
    'width="1"', 'width="100"', 'shadowrootmode="open"', 'href="//evil.example/"', 'href="\\\\evil.example/"',
    'href=" /\\evil.example/"', 'xlink:href="/x"', 'href="x/y"', 'src="/load"', 'src=" HTTPS://a.example/i.png"',
    'background="/load"', 'poster="/load"', 'xlink:href="https://a.example/load"', 'href="/load"',
    'style="background:url(/load)"', 'style="background:u\\72l(\'/load\')"', 'style="background:image-set(url(/load) 1x)"',
    'fill="url(/load)"', 'filter="url(https://a.example/load#f)"',
];
const DRIVE_URL = "https://d.example/items/";
const TEXT = [
    "https://a.example/x", "www.b.example", "</p>", "</style><img src=x onerror=alert(1)>", "<!--", "-->",
    "--!>", "<![CDATA[", "]]>", "&lt;script&gt;", "&#x3C;img src=x onerror=alert(1)&#x3E;", "<", ">", "\n",
    "On Mon, x wrote:", "text", " ", "\u0000", "</select><img src=x onerror=alert(1)>", "</title>",
    "</textarea><img src=x onerror=alert(1)>", "p{background:url(/load)}", "p{background:u", "rl('/load')}",
    "\n---------- Drive attachments ----------\n",
    '<ul><li><a class="drive-attachment" href="https://d.example/f" data-id="1" data-name="f">f</a></li></ul>',
    '\n---------- Drive attachments ----------\n<ul><li><a class="drive-attachment" href="https://d.example/f" data-id="1" data-name="f">f</a></li></ul>',
];

const FORBIDDEN_TAGS = new Set([
    "script", "iframe", "frame", "frameset", "object", "embed", "applet", "base", "meta", "link", "audio",
    "video", "source", "portal", "animate", "set", "animatemotion", "animatetransform", "handler", "listener",
]);
const URL_ATTRIBUTES = new Set(["href", "src", "action", "formaction", "xlink:href", "data", "poster", "background", "to", "from", "values"]);

function random(seed: number): () => number {
    // mulberry32
    return () => {
        seed = (seed + 0x6d2b79f5) | 0;
        let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
}

function html(next: () => number, depth = 0): string {
    const pick = <T,>(items: readonly T[]): T => items[Math.floor(next() * items.length)];
    let out = "";
    for (let count = 1 + Math.floor(next() * 4); count > 0; count -= 1) {
        const kind = next();
        if (kind < 0.5 && depth < 6) {
            const tag = pick(TAGS);
            let attributes = "";
            for (let n = Math.floor(next() * 3); n > 0; n -= 1) attributes += ` ${pick(ATTRIBUTES)}`;
            out += `<${tag}${attributes}>${html(next, depth + 1)}${next() < 0.7 ? `</${tag}>` : ""}`;
        } else {
            out += pick(TEXT);
        }
    }
    return out;
}

function parts(next: () => number): BodyPart[] {
    const result: BodyPart[] = [];
    for (let count = 1 + Math.floor(next() * 3); count > 0; count -= 1) {
        const kind = next();
        const partId = String(result.length);
        if (kind < 0.7) result.push({ partId, type: "text/html", content: html(next) });
        else if (kind < 0.85) result.push({ partId, type: "text/plain", content: html(next) });
        else if (kind < 0.95) result.push({ partId, type: "image/png", content: "iVBO", cid: next() < 0.5 ? "c1" : undefined });
        else result.push({ partId, type: "text/html", content: "", isEncodingProblem: true });
    }
    return result;
}

/** Every element under `root`, those of template contents included. */
function elements(root: ParentNode): Element[] {
    return Array.from(root.querySelectorAll("*")).flatMap((element) =>
        element.localName === "template"
            ? [element, ...elements((element as HTMLTemplateElement).content)]
            : [element]);
}

/** Whether `css`, made of the samples above, loads anything. */
const loadsFromCss = (css: string) => /(url|u\\72l)\(['"]?(?!['"]?data:)/.test(css);

/** What would run a script, leave the sandbox or load a URL, if anything. */
function dangers(root: ParentNode): string[] {
    const found: string[] = [];
    for (const element of elements(root)) {
        if (FORBIDDEN_TAGS.has(element.localName.toLowerCase())) found.push(`<${element.localName}>`);
        if (element.shadowRoot) found.push(`shadow root on <${element.localName}>`);
        for (const { name, value, namespaceURI, localName } of Array.from(element.attributes)) {
            const lower = name.toLowerCase();
            if (lower.startsWith("on")) found.push(`${lower} on <${element.localName}>`);
            // As URL parsers read it: tabs and newlines dropped, controls trimmed.
            const url = value.replace(/[\t\n\r]/g, "").replace(/^[\u0000- ]+/, "").toLowerCase();
            if (URL_ATTRIBUTES.has(lower) && /^(javascript|vbscript):|^data:(?!image\/)/.test(url)) {
                found.push(`${lower}="${value}" on <${element.localName}>`);
            }
            // rspamd reads only a link with a scheme. An "xlink:href" of an
            // HTML element is no link.
            const isLink = localName === "href" && (namespaceURI === null || namespaceURI === "http://www.w3.org/1999/xlink");
            if (isLink && !/^([a-z][a-z\d+.-]*:|#)/.test(url)) {
                found.push(`${lower}="${value}" with no scheme on <${element.localName}>`);
            }
            // What loads anything but the src of an img, a form or a link does not.
            const isAnchor = element.localName === "a" || element.localName === "area";
            const isLoaded = ["background", "poster"].includes(localName) || (isLink && !isAnchor)
                || (localName === "src" && element.localName !== "img");
            if (isLoaded && !/^(data:|#)/.test(url)) found.push(`${lower}="${value}" loaded by <${element.localName}>`);
            if (localName === "style" && loadsFromCss(value)) found.push(`${value} on <${element.localName}>`);
            if (["fill", "filter"].includes(localName) && element.namespaceURI !== "http://www.w3.org/1999/xhtml" && loadsFromCss(value)) {
                found.push(`${lower}="${value}" on <${element.localName}>`);
            }
        }
        if (element.localName === "style" && loadsFromCss(element.textContent ?? "")) found.push(`<style> ${element.textContent}`);
        if (element.namespaceURI === "http://www.w3.org/1998/Math/MathML" && (element.hasAttribute("href") || element.hasAttribute("xlink:href"))) {
            found.push(`MathML link on <${element.localName}>`);
        }
        if ((element.localName === "a" || element.localName === "area") && element.hasAttribute("href")
            && (element.getAttribute("target") !== "_blank" || element.getAttribute("rel") !== "noopener noreferrer")) {
            found.push(`link without its target or rel: ${element.outerHTML}`);
        }
        if (element.localName === "img" && element.hasAttribute("srcset")) found.push("img srcset");
        const src = element.localName === "img" ? element.getAttribute("src") : null;
        if (src !== null && !/^(data:image\/|cid:|blob:x$|\/proxy\?url=https)/i.test(src)) found.push(`unproxied img ${src}`);
    }
    return found;
}

describe("the shown message on random messages", () => {
    const first = Number(process.env.FUZZ_FIRST_SEED ?? 0);
    const seeds = Number(process.env.PIPELINE_FUZZ_SEEDS ?? 400);
    const options = {
        canDisplayExternalImages: true,
        displayExternalImages: true,
        onExternalImageDetected: () => {},
        getProxiedUrl: (url: string) => `/proxy?url=${encodeURIComponent(url)}`,
    };

    it("holds nothing that runs, as it was checked", () => {
        for (let seed = first; seed < first + seeds; seed += 1) {
            const next = random(seed);
            const bodyParts = parts(next);
            const context = `seed ${seed}: ${JSON.stringify(bodyParts)}`;

            const doc = renderBodyPartsDocument(bodyParts, new Map([["c1", "blob:x"]]), options, "withheld");
            expect(dangers(doc.body), context).toEqual([]);

            if (bodyParts.some((part) => part.type === "text/html")) {
                const before = elements(doc.body).length;
                const list = MailHelper.findDriveAttachmentList(doc.body, DRIVE_URL)?.list;
                const removed = list ? elements(list).length + 1 : 0;
                MailHelper.removeDriveAttachmentList(doc.body, DRIVE_URL);
                expect(elements(doc.body).length, context).toBe(before - removed);
            }
            const checked = doc.body.cloneNode(true) as HTMLElement;
            new UnquoteMessage("", "", { mode: "wrap", ignoreFirstForward: true, depth: 0 }).unquoteDocument(doc);
            const sources = bodyParts
                .filter((part) => part.type === "text/html" || part.type === "text/plain")
                .map((part) => part.type === "text/html" ? htmlSource(part.content) : { text: part.content, joined: part.content });
            linkifyNode(doc.body, next() < 0.5 ? sources : undefined);
            expect(dangers(doc.body), context).toEqual([]);
            // Unquoting and linkifying only add details, summaries and anchors.
            const ADDED = "details, summary, summary > span, a";
            expect(elements(doc.body).length - elements(checked).length, context)
                .toBe(doc.body.querySelectorAll(ADDED).length - checked.querySelectorAll(ADDED).length);

            // The iframe gets the same tree, in its own document.
            const frame = document.implementation.createHTMLDocument("");
            copyMessageInto(frame.body, doc);
            expect(frame.body.isEqualNode(doc.body), context).toBe(true);
            // Those of a template content are in its own inert document.
            expect(Array.from(frame.body.querySelectorAll("*")).every((element) => element.ownerDocument === frame), context)
                .toBe(true);
            expect(dangers(frame.body), context).toEqual([]);

            // Text parts are text.
            for (const part of bodyParts.filter((p) => p.type === "text/plain" && p.content)) {
                expect(Array.from(frame.querySelectorAll("p.text-plain-content"), (p) => p.textContent), context)
                    .toContain(part.content);
            }
        }
    }, 300_000);
});

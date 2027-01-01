import { describe, expect, it } from "vitest";
import { htmlSource, linkifyNode } from "./linkify";
import { renderBodyPartsDocument } from ".";

// Random messages, seeded so a failure replays: the sanitized nodes of each
// are linkified, with and without its source.

const HOSTS = [
    "a.example", "www.a.example", "A.EXAMPLE", "a.example.", "a.example:80", "1.2.3.4", "1.2.3.010", "0x7f", "a.0x10",
    "127.1", "bé.example", "good@a.example", "a.example\\b", "%61.example", "-a.example", "a.exam​ple",
    "a．example", "a.example:65536",
];
const PATHS = ["", "/", "/x", "/x?y=1&amp;z=2", "/(a)", "/a)", "/a.", "/a,", "/a'", '/a"', "/a&gt;", "#f", "/‮gnp.exe"];
const BEFORE = ["", " ", "(", "<", "&lt;", "x", '"', "'", ":", "\n"];
const AFTER = ["", " ", ")", ">", "&gt;", ".", ",", "!", "x", '"', "'", "\n", "’", ";"];
const TAGS = [
    "p", "b", "span", "div", "td", "tr", "table", "select", "option", "textarea", "style", "title", "noscript", "xmp",
    "svg", "text", "desc", "foreignObject", "math", "mi", "mtext", "template", "pre", "a", "font", "li", "button",
];
const OTHER = ["<!--", "-->", "<!-- https://c.example -->", "</p>", "</td>", "<br>", "&amp;", "&#x68;ttps://e.example", "<", ">"];

function random(seed: number): () => number {
    // mulberry32
    return () => {
        seed = (seed + 0x6d2b79f5) | 0;
        let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
}

function message(next: () => number, depth = 0): string {
    const pick = <T,>(items: readonly T[]): T => items[Math.floor(next() * items.length)];
    let html = "";
    for (let count = 1 + Math.floor(next() * 5); count > 0; count -= 1) {
        const kind = next();
        if (kind < 0.35) {
            html += pick(BEFORE) + pick(["https://", "http://", "www.", ""]) + pick(HOSTS) + pick(PATHS) + pick(AFTER);
        } else if (kind < 0.7 && depth < 6) {
            const tag = pick(TAGS);
            const title = next() < 0.3 ? ` title="${pick(["x>https://evil.example", "a'b", ""])}"` : "";
            html += `<${tag}${title}>${message(next, depth + 1)}${next() < 0.8 ? `</${tag}>` : ""}`;
        } else if (kind < 0.8) {
            html += pick(OTHER);
        } else {
            html += pick(["hello ", " ", "\n", "text"]);
        }
    }
    return html;
}

// An anchor linkifyNode adds: its href is its text, or "https://" and it.
const isAdded = (element: Element) => {
    const href = element.getAttribute("href");
    return element.localName === "a" && (href === element.textContent || href === `https://${element.textContent}`);
};

describe("linkifyNode on random messages", () => {
    const first = Number(process.env.FUZZ_FIRST_SEED ?? 0);
    const seeds = Number(process.env.LINKIFY_FUZZ_SEEDS ?? 150);

    it("adds HTML anchors to the host shown, and nothing else", () => {
        for (let seed = first; seed < first + seeds; seed += 1) {
            const raw = message(random(seed));
            for (const sources of [undefined, [htmlSource(raw)]]) {
                const after = renderBodyPartsDocument([{ partId: "1", type: "text/html", content: raw }], new Map()).body;
                const before = after.cloneNode(true) as HTMLElement;
                if (!linkifyNode(after, sources)) {
                    expect(after.isEqualNode(before)).toBe(true);
                    continue;
                }
                const context = `seed ${seed}: ${JSON.stringify(raw)}`;
                expect(after.textContent, context).toBe(before.textContent);
                const added = Array.from(after.querySelectorAll("*")).filter(isAdded).length
                    - Array.from(before.querySelectorAll("*")).filter(isAdded).length;
                expect(after.querySelectorAll("*").length - before.querySelectorAll("*").length, context).toBe(added);
                for (const anchor of Array.from(after.querySelectorAll("*")).filter(isAdded)) {
                    expect(anchor.namespaceURI, context).toBe("http://www.w3.org/1999/xhtml");
                    const href = anchor.getAttribute("href") ?? "";
                    const shown = href.replace(/^https?:\/\//i, "").split(/[/?#]/)[0].replace(/:\d+$/, "").toLowerCase();
                    expect(new URL(href).hostname, context).toBe(shown);
                }
            }
        }
    }, 120_000);
});

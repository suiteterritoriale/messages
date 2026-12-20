import { describe, expect, it } from "vitest";
import { UnquoteMessage } from "./index";
import { UnquoteOptions } from "./types";

// Random messages, seeded so a failure replays, from pieces each handler
// detects: unquoteDocument changes a document as getHtml changes its HTML.

const QUOTES = [
    '<blockquote data-type="quote-separator">q</blockquote>',
    '<div class="freshdesk_quote">q</div>',
    '<div class="front-blockquote">q</div>',
    '<div name="messageReplySection">q</div>',
    '<blockquote class="notion-mail-quote">q</blockquote>',
    '<blockquote type="cite" id="qt">q</blockquote>',
    '<div class="yahoo_quoted">q</div>',
    '<div class="ydp1yahoo_quoted" id="ydp1yahoo_quoted">q</div>',
    '<div class="fernand_quote">q</div>',
    '<div class="history">q</div>',
    '<div id="mail-editor-reference-message-container">q</div>',
    '<div class="protonmail_quote">q</div>',
    '<div class="trix-content"><blockquote>q</blockquote></div>',
    '<div class="moz-cite-prefix">On x, y wrote:</div><blockquote type="cite">q</blockquote>',
    '<div class="gmail_quote_container gmail_quote"><div class="gmail_attr">On x wrote:</div><blockquote>q</blockquote></div>',
    '<div class="gmail_quote"><blockquote class="gmail_quote">q</blockquote></div>',
    '<div class="ymail_android_signature">Sent from Yahoo</div>',
    '<div style="border:none;border-top:solid #E1E1E1 1.0pt"><p class="MsoNormal"><b>From:</b> x</p></div>',
    '<hr><div id="divRplyFwdMsg"><b>From:</b> x</div>',
    '<div class="zmail_extra_hr"></div><div class="zmail_extra">q</div>',
    '<div class="quotedReply"><blockquote>q</blockquote></div>',
    '<div>---- On x wrote ----</div><div title="beforequote:::">q</div>',
    '<blockquote><div class="alimail-quote">q</div></blockquote>',
    '<div><blockquote type="cite">a</blockquote></div><blockquote type="cite">q</blockquote>',
    '<div id="x-reply-intro">On x wrote:</div><blockquote type="cite">q</blockquote>',
    '<blockquote type="cite">On Mon, x wrote:<br>q</blockquote>',
    '<blockquote type="cite">---------- Forwarded message ---------<br>q</blockquote>',
];
const OTHER = [
    "<p>Hello</p>", "text", "<br>", "<div>", "</div>", "<b>bold</b>", "<p></p>", "<span> </span>",
    "<img src=x>", "<hr>", "<ul><li>x</li></ul>", "<div dir=ltr>", "<!-- c -->",
];
const OPTIONS: UnquoteOptions[] = [
    { mode: "wrap", ignoreFirstForward: true, depth: 0 },
    { mode: "wrap", ignoreFirstForward: false, depth: 2 },
    { mode: "remove" },
];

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
            html += pick(QUOTES);
        } else if (kind < 0.55 && depth < 3) {
            html += `<div>${message(next, depth + 1)}</div>`;
        } else if (kind < 0.65 && depth < 3) {
            html += `<blockquote type="cite">${message(next, depth + 1)}</blockquote>`;
        } else {
            html += pick(OTHER);
        }
    }
    return html;
}

describe("unquoteDocument on random messages", () => {
    const seeds = Number(process.env.UNQUOTE_FUZZ_SEEDS ?? 150);

    it("changes a document as getHtml changes its HTML", () => {
        for (let seed = 0; seed < seeds; seed += 1) {
            const html = message(random(seed));
            for (const options of OPTIONS) {
                const context = `seed ${seed} ${JSON.stringify(options)}: ${JSON.stringify(html)}`;
                const expected = new UnquoteMessage(html, "", options).getHtml();
                const doc = new DOMParser().parseFromString(html, "text/html");
                const nodes = Array.from(doc.body.querySelectorAll("*"));
                const hadQuotes = new UnquoteMessage("", "", options).unquoteDocument(doc);
                expect(hadQuotes, context).toBe(expected.hadQuotes);
                expect(doc.body.innerHTML.trim(), context).toBe(expected.content);
                if (options.mode === "wrap") {
                    // Wrapped, never dropped nor copied: every node stays.
                    expect(nodes.every((node) => doc.body.contains(node)), context).toBe(true);
                }
            }
        }
    }, 300_000);
});

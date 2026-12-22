/**
 * Renderer for text/plain body parts.
 *
 * Wraps plain text in a paragraph with appropriate styling for whitespace
 * preservation. The text is set as textContent: it is never parsed as HTML.
 */

/** The paragraph of a text/plain body part, in `doc`. */
export function textPlainNode(doc: Document, content: string): HTMLElement | null {
    if (!content) {
        return null;
    }
    const paragraph = doc.createElement("p");
    paragraph.textContent = content;
    paragraph.classList.add("text-plain-content");
    return paragraph;
}

const MAX_UNBROKEN_RUN = 500;

const isWhiteSpace = (code: number) => code === 0x20 || (code >= 0x09 && code <= 0x0d);

const isSurrogatePair = (high: number, low: number) =>
    high >= 0xd800 && high <= 0xdbff && low >= 0xdc00 && low <= 0xdfff;

/**
 * Let the plain text under `root` wrap every MAX_UNBROKEN_RUN characters
 * without white space. Chromium takes seconds to wrap a long run of digits or
 * of Arabic letters. A <wbr> has no text: it is not copied with the message.
 *
 * To call once the links are made: it cuts the text nodes.
 */
export function breakLongRuns(root: ParentNode): void {
    for (const paragraph of Array.from(root.querySelectorAll("p.text-plain-content"))) {
        const walker = paragraph.ownerDocument.createTreeWalker(paragraph, NodeFilter.SHOW_TEXT);
        const texts: Text[] = [];
        while (walker.nextNode()) texts.push(walker.currentNode as Text);

        let run = 0;
        for (const text of texts) {
            const { data } = text;
            const pieces: (string | Element)[] = [];
            let start = 0;
            for (let i = 0; i < data.length; i += 1) {
                const code = data.charCodeAt(i);
                if (isWhiteSpace(code)) {
                    run = 0;
                } else if (run >= MAX_UNBROKEN_RUN && !(i > 0 && isSurrogatePair(data.charCodeAt(i - 1), code))) {
                    pieces.push(data.slice(start, i), paragraph.ownerDocument.createElement("wbr"));
                    start = i;
                    run = 1;
                } else {
                    run += 1;
                }
            }
            if (pieces.length > 0) {
                const fragment = paragraph.ownerDocument.createDocumentFragment();
                for (const piece of pieces) fragment.append(piece);
                fragment.append(data.slice(start));
                text.replaceWith(fragment);
            }
        }
    }
}

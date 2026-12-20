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

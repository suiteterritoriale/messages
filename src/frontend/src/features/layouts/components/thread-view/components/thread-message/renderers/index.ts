/**
 * Body part renderers for converting JMAP-style body parts to nodes.
 *
 * With the JMAP algorithm, both textBody and htmlBody arrays can contain
 * multiple parts of different types (text/plain, text/html, image/*, etc.).
 * These renderers convert each part type to nodes of an inert document.
 */

import { sanitizeTextHtml, ExternalImageOptions } from "./text_html";
import { textPlainNode } from "./text_plain";
import { imageNode } from "./image";

/** Represents a body part from the JMAP-style API response. */
export interface BodyPart {
    partId: string;
    type: string;
    content: string;
    cid?: string;
    isEncodingProblem?: boolean;
}

/**
 * A part the server withheld: it could not be read the way the spam filter
 * read it, so it has no content.
 */
export const isWithheld = (part: BodyPart): boolean =>
    Boolean(part.isEncodingProblem) && !part.content;

function withheldNoticeNode(doc: Document, notice: string): HTMLElement {
    const paragraph = doc.createElement("p");
    paragraph.textContent = notice;
    paragraph.classList.add("body-part-withheld");
    return paragraph;
}

/**
 * Render a single body part to nodes based on its MIME type.
 */
function renderBodyPart(
    doc: Document,
    part: BodyPart,
    cidToBlobUrlMap: Map<string, string>,
    externalImageOptions?: ExternalImageOptions,
    withheldNotice?: string
): Node | null {
    if (isWithheld(part)) {
        return withheldNotice ? withheldNoticeNode(doc, withheldNotice) : null;
    }
    if (part.type === "text/html") {
        const fragment = sanitizeTextHtml(part.content, cidToBlobUrlMap, externalImageOptions);
        return fragment?.hasChildNodes() ? fragment : null;
    }
    if (part.type === "text/plain") {
        return textPlainNode(doc, part.content);
    }
    if (part.type.startsWith("image/")) {
        return imageNode(doc, part.type, part.content, part.cid, cidToBlobUrlMap);
    }
    // Unknown type - skip
    return null;
}

/**
 * Render all body parts into the body of a new inert document, which it
 * returns: nothing in it loads or runs. Multiple parts are wrapped in divs
 * with CSS styling for separation. A withheld part renders as
 * `withheldNotice`.
 */
export function renderBodyPartsDocument(
    parts: readonly BodyPart[],
    cidToBlobUrlMap: Map<string, string>,
    externalImageOptions?: ExternalImageOptions,
    withheldNotice?: string
): Document {
    const doc = document.implementation.createHTMLDocument("");
    const rendered = parts
        .map((part) => renderBodyPart(doc, part, cidToBlobUrlMap, externalImageOptions, withheldNotice))
        .filter((node): node is Node => node !== null);

    if (rendered.length === 1) {
        doc.body.append(rendered[0]);
    } else {
        // Multiple parts - wrap each in a div for CSS-based separation
        rendered.forEach((node) => {
            const wrapper = doc.createElement("div");
            wrapper.className = "body-part";
            wrapper.append(node);
            doc.body.append(wrapper);
        });
    }
    return doc;
}

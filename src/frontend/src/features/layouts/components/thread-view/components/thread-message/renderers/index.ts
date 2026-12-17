/**
 * Body part renderers for converting JMAP-style body parts to HTML.
 *
 * With the JMAP algorithm, both textBody and htmlBody arrays can contain
 * multiple parts of different types (text/plain, text/html, image/*, etc.).
 * These renderers convert each part type to HTML for display.
 */

import { renderTextHtml, ExternalImageOptions } from "./text_html";
import { renderTextPlain } from "./text_plain";
import { renderImage } from "./image";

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

function renderWithheldNotice(notice: string): string {
    const paragraph = document.createElement("p");
    paragraph.textContent = notice;
    paragraph.classList.add("body-part-withheld");
    return paragraph.outerHTML;
}

/**
 * Render a single body part to HTML based on its MIME type.
 */
function renderBodyPart(
    part: BodyPart,
    cidToBlobUrlMap: Map<string, string>,
    externalImageOptions?: ExternalImageOptions,
    withheldNotice?: string
): string {
    if (isWithheld(part)) {
        return withheldNotice ? renderWithheldNotice(withheldNotice) : "";
    }
    if (part.type === "text/html") {
        return renderTextHtml(part.content, cidToBlobUrlMap, externalImageOptions);
    }
    if (part.type === "text/plain") {
        return renderTextPlain(part.content);
    }
    if (part.type.startsWith("image/")) {
        return renderImage(part.type, part.content, part.cid, cidToBlobUrlMap);
    }
    // Unknown type - skip
    return "";
}

/**
 * Render all body parts to a single HTML string.
 * Multiple parts are wrapped in divs with CSS styling for separation.
 * A withheld part renders as `withheldNotice`.
 */
export function renderBodyParts(
    parts: readonly BodyPart[],
    cidToBlobUrlMap: Map<string, string>,
    externalImageOptions?: ExternalImageOptions,
    withheldNotice?: string
): string {
    const rendered = parts
        .map((part) => renderBodyPart(part, cidToBlobUrlMap, externalImageOptions, withheldNotice))
        .filter(Boolean);

    if (rendered.length === 0) {
        return "";
    }

    if (rendered.length === 1) {
        return rendered[0];
    }

    // Multiple parts - wrap each in a div for CSS-based separation
    return rendered.map(html => `<div class="body-part">${html}</div>`).join("");
}

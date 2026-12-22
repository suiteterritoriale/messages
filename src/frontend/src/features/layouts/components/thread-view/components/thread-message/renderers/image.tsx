/**
 * Renderer for image/* body parts.
 * Content is base64 encoded by the backend.
 */

/**
 * The image of a body part, in `doc`.
 * If cid is provided and found in the map, uses blob URL; otherwise creates data URL from base64.
 */
export function imageNode(
    doc: Document,
    type: string,
    content: string,
    cid: string | undefined,
    cidToBlobUrlMap: Map<string, string>
): HTMLImageElement | null {
    let src: string | undefined;
    if (cid && cidToBlobUrlMap.has(cid)) {
        src = cidToBlobUrlMap.get(cid);
    } else if (content) {
        src = `data:${type};base64,${content}`;
    }
    if (!src) {
        return null;
    }
    const image = doc.createElement("img");
    image.setAttribute("src", src);
    image.setAttribute("loading", "lazy");
    image.setAttribute("alt", "");
    return image;
}

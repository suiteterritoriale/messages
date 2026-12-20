/**
 * Renderer for text/html body parts.
 *
 * Sanitizes HTML content using DOMPurify to prevent XSS attacks
 * while preserving safe formatting and structure.
 */

import DomPurify from "dompurify";
import { getFirstSrcsetUrl, parseDimension, XLINK_NAMESPACE } from "./utils";

const MATHML_NAMESPACE = "http://www.w3.org/1998/Math/MathML";

/** Options for handling external images. */
export type ExternalImageOptions = {
    canDisplayExternalImages: boolean;
    displayExternalImages: boolean;
    onExternalImageDetected: () => void;
    /** Returns null when the image cannot be proxied, the image is then dropped. */
    getProxiedUrl: (url: string) => string | null;
};

export const MIN_IMAGE_SIZE = 4;

const SCHEME_OR_FRAGMENT = /^(?:[a-z][a-z\d+.-]*:|#)/i;

/**
 * Whether `url` starts with a scheme or is a fragment, as the URL parser
 * reads it: leading C0 controls and spaces, tabs and newlines left out.
 */
export function hasSchemeOrFragment(url: string): boolean {
    let start = 0;
    while (start < url.length && url.charCodeAt(start) <= 0x20) start += 1;
    return SCHEME_OR_FRAGMENT.test(url.slice(start).replace(/[\t\n\r]/g, ""));
}


/**
 * Sanitize HTML content, resolve its cid: images and handle external images
 * according to the options. Links open in new tabs.
 *
 * Returns the nodes in the inert document DOMPurify parsed them in: nothing
 * in it loads or runs. They are shown as they are, never serialized and
 * parsed again, which could give another tree than the one checked.
 */
export function sanitizeTextHtml(
    content: string,
    cidToBlobUrlMap: Map<string, string>,
    externalImageOptions?: ExternalImageOptions
): DocumentFragment | null {
    if (!content) {
        return null;
    }

    const domPurify = DomPurify();

    domPurify.addHook("afterSanitizeAttributes", function (node) {
        // rspamd reads a link only with its scheme: one with none
        // ("//host", "\\host", "/path") would lead where it never looked, from
        // the frame, whose base URL is the app's.
        for (const namespace of [null, XLINK_NAMESPACE]) {
            const href = node.getAttributeNS(namespace, "href");
            if (href !== null && !hasSchemeOrFragment(href)) {
                node.removeAttributeNS(namespace, "href");
            }
        }

        // Every link, an HTML or SVG anchor or an image map area, opens in a new
        // tab with safe rel attributes: the message cannot pick its target.
        if (node.localName === "a" || node.localName === "area") {
            node.setAttribute("target", "_blank");
            node.setAttribute("rel", "noopener noreferrer");
        }

        // Firefox and Safari follow the href of any MathML element by navigating
        // the frame itself, whatever the target: MathML keeps no link.
        if (node.namespaceURI === MATHML_NAMESPACE) {
            node.removeAttribute("href");
            node.removeAttributeNS(XLINK_NAMESPACE, "href");
        }

        // Handle images: pixel tracker removal, CID resolution, external image handling
        if (node.tagName === "IMG") {
            const imageNode = node as HTMLImageElement;

            // Detect and remove pixel trackers (hidden images or very small images)
            const isHidden = imageNode.style.display === "none" || imageNode.style.visibility === "hidden";

            // Prefer attribute width/height over styles, but evaluate both
            let width = Infinity, height = Infinity;

            if (imageNode.hasAttribute("width")) {
                width = parseInt(imageNode.getAttribute("width")!, 10);
            } else if (imageNode.style.width) {
                width = parseDimension(imageNode.style.width);
            }

            if (imageNode.hasAttribute("height")) {
                height = parseInt(imageNode.getAttribute("height")!, 10);
            } else if (imageNode.style.height) {
                height = parseDimension(imageNode.style.height);
            }

            if (isHidden || Math.max(width, height) < MIN_IMAGE_SIZE) {
                imageNode.remove();
                return;
            }

            // Add lazy loading to all images
            imageNode.setAttribute("loading", "lazy");

            // A srcset candidate would be picked by the browser over the src, bypassing
            // both the CID resolution and the image proxy: keep a single src instead.
            const srcset = imageNode.getAttribute("srcset");
            if (srcset !== null) {
                const srcsetUrl = getFirstSrcsetUrl(srcset);
                if (!imageNode.getAttribute("src") && srcsetUrl) {
                    imageNode.setAttribute("src", srcsetUrl);
                }
                imageNode.removeAttribute("srcset");
                imageNode.removeAttribute("sizes");
            }

            const src = imageNode.getAttribute("src");

            // Transform CID references to blob URLs
            if (src && src.startsWith("cid:") && cidToBlobUrlMap.size > 0) {
                const cid = src.substring(4); // Remove 'cid:' prefix
                const blobUrl = cidToBlobUrlMap.get(cid);
                if (blobUrl) {
                    imageNode.setAttribute("src", blobUrl);
                }
                return;
            }

            // Handle external images
            if (src?.startsWith("http") && externalImageOptions) {
                externalImageOptions.onExternalImageDetected();

                if (!externalImageOptions.canDisplayExternalImages || !externalImageOptions.displayExternalImages) {
                    imageNode.remove();
                    return;
                }

                const proxiedUrl = externalImageOptions.getProxiedUrl(src);
                if (!proxiedUrl) {
                    imageNode.remove();
                    return;
                }
                imageNode.setAttribute("src", proxiedUrl);
            }
        }
    });

    return domPurify.sanitize(content, {
        // <source> is forbidden so a <picture> always renders its <img> fallback,
        // whose src goes through the CID resolution and the image proxy.
        FORBID_TAGS: ["script", "object", "iframe", "embed", "audio", "video", "source"],
        RETURN_DOM_FRAGMENT: true,
    });
}

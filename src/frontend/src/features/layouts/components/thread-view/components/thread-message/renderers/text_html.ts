/**
 * Renderer for text/html body parts.
 *
 * Sanitizes HTML content using DOMPurify to prevent XSS attacks
 * while preserving safe formatting and structure.
 */

import DomPurify from "dompurify";
import { blockCssUrls, isInlineUrl } from "./css-urls";
import { unreadEntityFinder } from "./unread-entities";
import { getFirstSrcsetUrl, parseDimension, XLINK_NAMESPACE } from "./utils";

const HTML_NAMESPACE = "http://www.w3.org/1999/xhtml";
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

// User, host and port of a web link. With fewer than two slashes, browsers
// open a path of the app, whose URL is the base of the frame.
const WEB_AUTHORITY = /^(?:https?|ftp):(?:[\\/]{2,}([^\\/?#]*))?/i;

// Written so, rspamd 4.3.4 reads no URL where a browser opens one: an empty
// user name with its ":", an empty port or port 0, a host label starting with
// "-", or, before a port, a host percent-encoded or with ignored characters.
// "(?:^|@)[^@%]*%[^@]*$" is a "%" after the last "@", in linear time.
const UNREAD_AUTHORITY = /^(?::|%3a).*@|:0*$|(?:^|[.@])-|(?:^|@)[^@%]*%[^@]*$|\p{Default_Ignorable_Code_Point}/isu;

// A host as `URL` gives it. At any other character, rspamd may end the host.
const READ_HOST = /^(?:(?:[a-z\d_][a-z\d_-]*\.)*[a-z\d_][a-z\d_-]*\.?|\[[\da-f:.]+\])$/;

/**
 * Whether rspamd reads the link `url`, with the host a browser opens: a
 * fragment, or a URL with its scheme. As the URL parser, it leaves out C0
 * controls and spaces around, tabs and newlines.
 */
export function isLinkRead(url: string): boolean {
    let start = 0;
    let end = url.length;
    while (start < end && url.charCodeAt(start) <= 0x20) start += 1;
    while (end > start && url.charCodeAt(end - 1) <= 0x20) end -= 1;
    const target = url.slice(start, end).replace(/[\t\n\r]/g, "");

    const webLink = WEB_AUTHORITY.exec(target);
    if (webLink === null) {
        return SCHEME_OR_FRAGMENT.test(target);
    }
    const authority: string | undefined = webLink[1];
    if (!authority) {
        return false;
    }
    // NFKC: rspamd drops "https://evil．example:80", with a full-width dot.
    if (UNREAD_AUTHORITY.test(authority) || authority !== authority.normalize("NFKC")) {
        return false;
    }
    try {
        return READ_HOST.test(new URL(target).hostname);
    } catch {
        return false;
    }
}

/**
 * Take out of `node` what loads a URL without being the `src` of an `img`,
 * the only one that goes through the consent and the image proxy. The CSP of
 * the frame lets the URLs of the app through: in the mobile app, one of them
 * fetches any other.
 */
function removeLoadedUrls(node: Element): void {
    const isLink = node.localName === "a" || node.localName === "area";
    for (const attribute of Array.from(node.attributes)) {
        const { localName, value } = attribute;
        if (localName === "href" && isLink) continue;
        const isLoaded = localName === "href" || localName === "background" || localName === "poster"
            || (localName === "src" && node.localName !== "img");
        if (isLoaded) {
            if (!isInlineUrl(value)) node.removeAttributeNode(attribute);
        } else if (localName === "style" || node.namespaceURI !== HTML_NAMESPACE) {
            // CSS, as many SVG attributes are.
            attribute.value = blockCssUrls(value);
        }
    }
}

/**
 * Take what loads a URL out of the `<style>` elements under `root`, once it is
 * sanitized: DOMPurify moves the text of an element it drops to its parent, so
 * a style in an SVG can gain text after the hooks saw it.
 */
function removeStyleUrls(root: ParentNode): void {
    for (const style of Array.from(root.querySelectorAll("style"))) {
        // The browser reads its text nodes only, not those of an element in it.
        const css = Array.from(style.childNodes)
            .filter((child) => child.nodeType === Node.TEXT_NODE || child.nodeType === Node.CDATA_SECTION_NODE)
            .map((child) => (child as Text).data)
            .join("");
        const safe = blockCssUrls(css);
        if (safe !== css) style.textContent = safe;
    }
    for (const template of Array.from(root.querySelectorAll("template"))) {
        removeStyleUrls(template.content);
    }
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
    const holdsUnreadEntity = unreadEntityFinder(content);

    domPurify.addHook("afterSanitizeAttributes", function (node) {
        // A link rspamd does not read would lead where it never looked. One
        // with no scheme ("//host", "\\host", "/path") would, from the frame,
        // whose base URL is the app's.
        for (const namespace of [null, XLINK_NAMESPACE]) {
            const href = node.getAttributeNS(namespace, "href");
            if (href !== null && (!isLinkRead(href) || holdsUnreadEntity(href))) {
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

        removeLoadedUrls(node);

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

            // As the URL parser reads it.
            const src = imageNode.getAttribute("src")?.replace(/^[\0- ]+|[\t\n\r]/g, "");
            if (src === undefined || isInlineUrl(src)) return;

            // Transform CID references to blob URLs
            if (/^cid:/i.test(src)) {
                const blobUrl = cidToBlobUrlMap.get(src.substring(4)); // Remove 'cid:' prefix
                if (blobUrl) {
                    imageNode.setAttribute("src", blobUrl);
                }
                return;
            }

            // A URL of the app, or of a scheme no image has. The alternative
            // text stays.
            if (!/^https?:/i.test(src)) {
                imageNode.removeAttribute("src");
                return;
            }

            // Handle external images
            if (externalImageOptions) {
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

    // Null when the content has no body, such as a frameset.
    const fragment: DocumentFragment | null = domPurify.sanitize(content, {
        // <source> is forbidden so a <picture> always renders its <img> fallback,
        // whose src goes through the CID resolution and the image proxy.
        FORBID_TAGS: ["script", "object", "iframe", "embed", "audio", "video", "source"],
        RETURN_DOM_FRAGMENT: true,
    });
    if (fragment) removeStyleUrls(fragment);
    return fragment;
}

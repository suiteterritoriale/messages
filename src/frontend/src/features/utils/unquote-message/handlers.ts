import { findReplyHeader, FORWARD_PATTERNS } from "./constants";
import { CustomHandler } from "./types";

/**
 * `element` and its next siblings, up to one already visited: what follows it
 * was taken then.
 */
const takeFollowing = (element: HTMLElement, visited: Set<HTMLElement>): HTMLElement[] => {
  const taken: HTMLElement[] = [];
  let sibling: Element | null = element;
  while (sibling && !visited.has(sibling as HTMLElement)) {
    visited.add(sibling as HTMLElement);
    taken.push(sibling as HTMLElement);
    sibling = sibling.nextElementSibling;
  }
  return taken;
};

/**
 * Unified email client handlers
 * Each handler can use:
 * - A CSS selector (for simple cases)
 * - A detect function (for complex cases requiring custom logic)
 * - Both (selector to find elements, detect to validate/process)
 *
 * Order matters: check more specific patterns before generic ones
 */
export const HANDLERS: CustomHandler[] = [
  // ==================== Simple Selector Handlers ====================
  // These use CSS selectors without custom logic
  {
    name: "Quote Separator",
    selector: 'blockquote[data-type="quote-separator"]',
  },
  {
    name: "Freshdesk",
    selector: "div.freshdesk_quote",
  },
  {
    name: "Front",
    selector: ".front-blockquote",
  },
  {
    name: "Spark",
    selector: '[name="messageReplySection"]',
  },
  {
    name: "Notion",
    selector: "blockquote.notion-mail-quote",
  },
  {
    name: "QT",
    selector: 'blockquote[type="cite"][id="qt"]',
  },
  {
    name: "Yahoo",
    selector: "div.yahoo_quoted",
  },
  {
    name: "Yahoo ydp",
    selector: 'div[class$="yahoo_quoted"][id$="yahoo_quoted"]',
  },
  {
    name: "GetFernand",
    selector: "div.fernand_quote",
  },
  {
    name: "Intercom",
    selector: "div.history",
  },
  {
    name: "Microsoft Office",
    selector: "div#mail-editor-reference-message-container",
  },
  {
    name: "ProtonMail",
    selector: ".protonmail_quote",
  },
  {
    name: "Trix",
    selector: "div.trix-content>blockquote",
  },
  // ==================== Complex Handlers ====================
  // ==================== Mozilla Thunderbird ====================
  // must be before Apple due to blockquote overlap)
  {
    name: "Mozilla Thunderbird",
    selector: "div.moz-cite-prefix",
    detect: (element) => {
      const detectedElements: HTMLElement[] = [];
      let nextSibling = element.nextElementSibling;
      while (nextSibling && nextSibling.nodeType !== Node.ELEMENT_NODE) {
        nextSibling = nextSibling.nextSibling as Element | null;
      }

      if (nextSibling && nextSibling.matches('blockquote[type="cite"]')) {
        detectedElements.push(nextSibling as HTMLElement, element);
      }
      return detectedElements;
    },
  },

  // ==================== Gmail ====================
  {
    name: "Gmail attr",
    selector: ".gmail_quote_container.gmail_quote > .gmail_attr",
    detect: (element) => {
      const detectedElements: HTMLElement[] = [];
      if (element.parentElement) {
        detectedElements.push(element.parentElement);
      }
      return detectedElements;
    },
  },
  {
    name: "Gmail blockquote",
    selector: "div.gmail_quote > blockquote.gmail_quote",
    detect: (element) => {
      const detectedElements: HTMLElement[] = [];
      if (element.parentElement) {
          detectedElements.push(element.parentElement);
      }
      return detectedElements;
    },
  },

  // ==================== Ymail ====================
  // remove everything after signature
  {
    name: "Ymail",
    selector: "div.ymail_android_signature",
    detect: takeFollowing,
  },

  // ==================== Microsoft Outlook ====================
  // Web/Rich HTML with sophisticated style check
  {
    name: "Microsoft Outlook Web",
    selector: 'div[style^="border:none;border-top:solid"]>p.MsoNormal>b',
    detect: (element, visited) => {
      const detectedElements: HTMLElement[] = [];
      if (!element.parentElement?.parentElement) {
        return detectedElements;
      }

      let msoRoot = element.parentElement.parentElement;
      // The header has several <b>.
      if (visited.has(msoRoot)) return detectedElements;
      // Its end only, as it is read for each <b>.
      const style = (msoRoot.getAttribute("style") || "").slice(-40);

      // Normalize units to 'in' and check for specific padding pattern
      const normalizedStyle = style.replaceAll(/(cm|pt|mm)/g, "in");

      if (normalizedStyle.endsWith(" 1.0in;padding:3.0in 0in 0in 0in")) {
        // The quoted content may live at an upper level: climb out of wrapper
        // divs while the header has no following sibling, as long as nothing
        // meaningful precedes it inside the wrapper (to avoid swallowing the
        // new message content)
        while (
          msoRoot.parentElement &&
          msoRoot.parentElement.tagName.toLowerCase() !== "body" &&
          !msoRoot.nextElementSibling
        ) {
          // Use childNodes to also catch plain-text nodes, but only those
          // preceding the header: text nodes following it belong to the quote
          // and must not halt the climb
          const siblings = Array.from(msoRoot.parentElement.childNodes);
          const previousSiblings = siblings.slice(0, siblings.indexOf(msoRoot));
          if (
            previousSiblings.some(
              (node) =>
                (node.nodeType === Node.ELEMENT_NODE ||
                  node.nodeType === Node.TEXT_NODE) &&
                node.textContent?.trim()
            )
          ) {
            break;
          }
          visited.add(msoRoot);
          msoRoot = msoRoot.parentElement;
        }

        // Collect all next siblings
        return takeFollowing(msoRoot, visited);
      }

      return detectedElements;
    },
  },

  // ==================== Microsoft Outlook Desktop ====================
  {
    name: "Microsoft Outlook Desktop",
    selector: "div#divRplyFwdMsg",
    detect: (element, visited) => {
      const detectedElements: HTMLElement[] = [];
      if (visited.has(element)) return detectedElements;
      let prev = element.previousElementSibling;
      // Up to another header: with a separator before it, it would have taken
      // this one.
      while (prev && !prev.matches("div#divRplyFwdMsg")) {
        // Outlook renders the reply separator either as a bare <hr>
        // or as an <hr> alone inside a centering div
        const isSeparator =
          prev.tagName.toLowerCase() === "hr" ||
          (prev.children.length === 1 &&
            prev.children[0].tagName.toLowerCase() === "hr" &&
            !prev.textContent?.trim());
        if (isSeparator) {
          // It's a reply from Outlook!
          return [prev as HTMLElement, ...takeFollowing(element, visited)];
        }
        prev = prev.previousElementSibling;
      }

      return detectedElements;
    },
  },

  // ==================== ZMail ====================
  {
    name: "ZMail",
    selector: ".zmail_extra_hr + div.zmail_extra",
    detect: (element) => {
      const previousSibling = element.previousElementSibling as HTMLElement;
      return [previousSibling, element];
    },
  },

  // ==================== Zendesk ====================
  {
    name: "Zendesk",
    selector: "div.quotedReply > blockquote",
    detect: (element) => {
      const detectedElements: HTMLElement[] = [];
      if (element.parentElement) {
        detectedElements.push(element.parentElement);
      }
      return detectedElements;
    },
  },

  // ==================== Zoho ====================
  // remove everything after + previous separator
  {
    name: "Zoho",
    selector: 'div[title="beforequote:::"]',
    detect: (element, visited) => {
      const detectedElements = takeFollowing(element, visited);
      if (detectedElements.length === 0) return detectedElements;
      // Check previous sibling for separator
      const previous = element.previousElementSibling as HTMLElement;
      if (previous && previous.textContent?.trim().startsWith("---")) {
        detectedElements.push(previous);
      }
      return detectedElements;
    },
  },

  // ==================== Alimail ====================
  {
    name: "Alimail",
    selector: "blockquote > div.alimail-quote",
    detect: (element) => {
      const detectedElements: HTMLElement[] = [];
      detectedElements.push(element.parentElement as HTMLElement);
      return detectedElements;
    },
  },

  // ==================== Apple Mail ====================
  // complex blockquote handling
  {
    name: "Apple Mail",
    selector: 'html[class*="apple-mail"] blockquote[type="cite"] > div[dir]',
    detect: (element) => {
      const detectedElements: HTMLElement[] = [];
      if (!element.parentElement) return detectedElements;

      const blockquote = element.parentElement;
      detectedElements.push(blockquote);

      let previous = blockquote.previousElementSibling as HTMLElement;
      while (previous && previous.nodeType !== Node.ELEMENT_NODE) {
        previous = previous.previousSibling as HTMLElement;
      }

      if (previous && previous.getAttribute("dir")) {
        const children = Array.from(previous.children);
        for (const child of children) {
          if (
            child.tagName.toLowerCase() === "blockquote" &&
            child.parentElement
          ) {
            detectedElements.push(child.parentElement as HTMLElement);
            break;
          }
        }
      }

      return detectedElements;
    },
  },
  // ==================== Custom generic handlers in last resort ====================
  // These require custom detection logic
  {
    name: "Generic Blockquote Cite",
    selector: 'div:has(> blockquote[type="cite"]) + blockquote[type="cite"]',
    detect: (element) => {
      const previousSibling = element.previousElementSibling as HTMLElement;
      return [previousSibling, element];
    }
  },
  {
    name: "Reply intro",
    selector: '[id$="reply-intro"] + blockquote[type="cite"]',
    detect: (element) => {
      const previousSibling = element.previousElementSibling as HTMLElement;
      return [previousSibling, element];
    }
  },
  {
    name: "Blockquote Cite starting with reply or forward pattern",
    selector: 'blockquote[type="cite"]',
    detect: (element) => {
      const detectedElements: HTMLElement[] = [];
      const textContent = element.textContent?.trim().substring(0, 255) || '';
      if (textContent) {
        const isForwardOrReply = FORWARD_PATTERNS.some((pattern) => pattern.test(textContent))
          || findReplyHeader(textContent) !== -1;
        if (isForwardOrReply) {
          detectedElements.push(element);
        }
      }
      return detectedElements;
    }
  },
];

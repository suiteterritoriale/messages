import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act } from "react";
import { createRoot } from "react-dom/client";
import { Message } from "@/features/api/gen/models";
import { renderBodyPartsDocument } from "@/features/layouts/components/thread-view/components/thread-message/renderers";
import { copyMessageInto } from "@/features/layouts/components/thread-view/components/thread-message/renderers/utils";
import { MESSAGE_IMG_SRC } from "@/features/layouts/components/thread-view/components/thread-message/thread-message-body";
import usePrint from "./use-print";

vi.mock("react-i18next", () => ({
    useTranslation: () => ({ t: (key: string) => key, i18n: { resolvedLanguage: "en" } }),
}));

const MESSAGE = {
    id: "m1",
    subject: "Hello",
    sender: { name: "Ann", email: "ann@a.example" },
    to: [{ contact: { name: null, email: "bob@b.example" } }],
    cc: [],
    bcc: [],
    sent_at: "2026-01-01T10:00:00Z",
    created_at: "2026-01-01T10:00:00Z",
} as unknown as Message;

/** A window.open window whose document is parsed from what is written. */
function fakeWindow() {
    const printed = document.implementation.createHTMLDocument("");
    let written = "";
    const doc = {
        write: (html: string) => { written += html; },
        close: () => {
            const parsed = new DOMParser().parseFromString(written, "text/html");
            printed.replaceChild(printed.importNode(parsed.documentElement, true), printed.documentElement);
        },
        querySelector: (selector: string) => printed.querySelector(selector),
    };
    return { printed, window: { document: doc, addEventListener: vi.fn(), close: vi.fn(), print: vi.fn() } };
}

function renderPrint(): (message: Message) => void {
    let print: ((message: Message) => void) | undefined;
    const Probe = () => {
        print = usePrint().print;
        return null;
    };
    const root = createRoot(document.createElement("div"));
    act(() => root.render(<Probe />));
    return print!;
}

describe("usePrint", () => {
    let frame: HTMLIFrameElement;

    beforeEach(() => {
        const container = document.createElement("div");
        container.id = "thread-message-m1";
        frame = document.createElement("iframe");
        frame.className = "thread-message__body";
        container.append(frame);
        document.body.append(container);
    });

    afterEach(() => {
        document.body.replaceChildren();
        vi.restoreAllMocks();
    });

    it("prints copies of the nodes shown, not their HTML parsed again", () => {
        const shown = frame.contentDocument!;
        const table = shown.createElement("table");
        const paragraph = shown.createElement("p");
        paragraph.textContent = "in a table";
        // A tree no HTML parses to: a p child of a table.
        table.append(paragraph);
        shown.body.append(table);
        const { printed, window: printWindow } = fakeWindow();
        vi.spyOn(window, "open").mockReturnValue(printWindow as unknown as Window);

        renderPrint()(MESSAGE);

        const body = printed.querySelector(".message > div")!.shadowRoot!.querySelector("body")!;
        expect(body.childNodes.length).toBe(shown.body.childNodes.length);
        body.childNodes.forEach((node, index) => expect(node.isEqualNode(shown.body.childNodes[index])).toBe(true));
        expect(body.querySelector("table > p")!.textContent).toBe("in a table");
        expect(body.firstChild).not.toBe(table);
        // The message stays shown.
        expect(shown.body.firstChild).toBe(table);
        const csp = printed.querySelector('meta[http-equiv="Content-Security-Policy"]')!.getAttribute("content");
        expect(csp).toContain("default-src 'none'");
        // No image the message is shown without.
        expect(csp).toContain(MESSAGE_IMG_SRC);
        expect(csp).not.toContain("https:;");
        expect(printed.body.textContent).toContain("Hello");
    });

    it("keeps the styles of the message away from the headers", () => {
        const shown = frame.contentDocument!;
        shown.body.innerHTML = "<style>table{display:none}</style><p>Body</p>";
        const { printed, window: printWindow } = fakeWindow();
        vi.spyOn(window, "open").mockReturnValue(printWindow as unknown as Window);

        renderPrint()(MESSAGE);

        // None in the document of the headers, which a shadow root shuts out.
        const styles = Array.from(printed.querySelectorAll("style"), (style) => style.textContent);
        expect(styles.join()).not.toContain("display:none");
        expect(printed.querySelector(".headers table")!.textContent).toContain("Ann <ann@a.example>");
        const root = printed.querySelector(".message > div")!.shadowRoot!;
        expect(root.querySelector("body style")!.textContent).toBe("table{display:none}");
        expect(root.querySelector("body > p")!.textContent).toBe("Body");
    });

    it("keeps the line breaks of a plain text message", () => {
        const shown = frame.contentDocument!;
        const options = { canDisplayExternalImages: false, displayExternalImages: false, onExternalImageDetected: () => {}, getProxiedUrl: () => null };
        const text = "one\ntwo\n\nfour";
        copyMessageInto(shown.body, renderBodyPartsDocument([{ partId: "1", type: "text/plain", content: text }], new Map(), options, ""));
        const { printed, window: printWindow } = fakeWindow();
        vi.spyOn(window, "open").mockReturnValue(printWindow as unknown as Window);

        renderPrint()(MESSAGE);

        const root = printed.querySelector(".message > div")!.shadowRoot!;
        // Attached to a document with a window, for its styles to be read.
        const host = document.body.appendChild(document.createElement("div"));
        host.append(...Array.from(root.childNodes, (node) => document.importNode(node, true)));
        const paragraph = host.querySelector("p")!;
        expect(paragraph.textContent).toBe(text);
        expect(getComputedStyle(paragraph).whiteSpace).toBe("pre-wrap");
    });

    it("prints nothing for an empty message", () => {
        const open = vi.spyOn(window, "open");
        renderPrint()(MESSAGE);
        expect(open).not.toHaveBeenCalled();
    });
});

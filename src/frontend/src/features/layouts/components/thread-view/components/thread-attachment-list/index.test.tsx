import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Attachment } from "@/features/api/gen/models/attachment";

const attachmentItem = vi.fn();

vi.mock("react-i18next", () => ({
    useTranslation: () => ({ t: (key: string) => key, i18n: { resolvedLanguage: "en" } }),
}));

vi.mock("./attachment-item", async (importOriginal) => ({
    ...(await importOriginal<typeof import("./attachment-item")>()),
    AttachmentItem: (props: { canDownload: boolean; canPreview: boolean }) => {
        attachmentItem(props);
        return null;
    },
}));

import { AttachmentList } from ".";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const ATTACHMENT = { blobId: "msg_1_0", name: "invoice.pdf", size: 10, created_at: "2026-01-01" } as Attachment;

describe("AttachmentList", () => {
    let container: HTMLDivElement;
    let root: Root;

    const render = (spamReport?: "message" | "thread" | null, attachment: Attachment = ATTACHMENT) => {
        act(() => root.render(<AttachmentList attachments={[attachment]} spamReport={spamReport} />));
    };

    beforeEach(() => {
        vi.clearAllMocks();
        container = document.createElement("div");
        document.body.appendChild(container);
        root = createRoot(container);
    });

    afterEach(() => {
        act(() => root.unmount());
        container.remove();
    });

    it("lets a regular attachment be previewed and downloaded", () => {
        render();

        expect(attachmentItem).toHaveBeenCalledWith(expect.objectContaining({
            canDownload: true, canPreview: true, variant: "default", errorMessage: undefined,
        }));
        expect(container.textContent).not.toContain("reported as spam");
    });

    it("marks a withheld attachment as not available", () => {
        render(null, { ...ATTACHMENT, size: 0, isEncodingProblem: true });

        expect(attachmentItem).toHaveBeenCalledWith(expect.objectContaining({
            canDownload: false,
            canPreview: false,
            variant: "error",
            errorMessage: "Not available: this file could not be read safely.",
        }));
    });

    it.each([
        ["invoice", true],
        ["unnamed", true],
        ["invoice.pdf", false],
    ])("warns about %s when it has no extension: %s", (name, warned) => {
        render(null, { ...ATTACHMENT, name, isEncodingProblem: false });

        expect(attachmentItem).toHaveBeenCalledWith(expect.objectContaining({
            canDownload: true,
            notice: warned ? "This file has no extension. Only open it if you trust the sender." : undefined,
        }));
    });

    it.each([
        ["invoice.pdf", "This file may be incomplete: its end could not be read safely."],
        ["invoice", "This file may be incomplete: its end could not be read safely. This file has no extension. Only open it if you trust the sender."],
    ])("warns about %s cut short, still served", (name, notice) => {
        render(null, { ...ATTACHMENT, name, isTruncated: true });

        expect(attachmentItem).toHaveBeenCalledWith(expect.objectContaining({
            canDownload: true, canPreview: true, variant: "default", notice,
        }));
    });

    it("gives a Drive file no extension warning", () => {
        const driveFile = { id: "1", url: "https://drive.test/1", name: "invoice", size: 10, type: "", created_at: "2026-01-01" };
        act(() => root.render(<AttachmentList attachments={[driveFile]} />));

        expect(attachmentItem).toHaveBeenCalledWith(expect.objectContaining({ variant: "default", notice: undefined }));
    });

    it("gives a withheld file no extension warning", () => {
        render(null, { ...ATTACHMENT, name: "unnamed", isEncodingProblem: true });

        expect(attachmentItem).toHaveBeenCalledWith(expect.objectContaining({ variant: "error", notice: undefined }));
    });

    it.each([
        ["message", "This message has been reported as spam."],
        ["thread", "This thread has been reported as spam."],
    ] as const)("disables the attachments of a %s reported as spam", (spamReport, notice) => {
        render(spamReport);

        expect(attachmentItem).toHaveBeenCalledWith(expect.objectContaining({ canDownload: false, canPreview: false }));
        expect(container.textContent).toContain(notice);
    });
});

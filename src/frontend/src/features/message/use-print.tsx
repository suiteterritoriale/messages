import { useCallback } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { useTranslation } from "react-i18next";
import { Message } from "@/features/api/gen/models";
import { copyMessageInto } from "@/features/layouts/components/thread-view/components/thread-message/renderers/utils";
import { MESSAGE_IMG_SRC } from "@/features/layouts/components/thread-view/components/thread-message/thread-message-body";

const formatContact = (c: { name?: string | null; email: string }) =>
    c.name ? `${c.name} <${c.email}>` : c.email;

const PRINTED_MESSAGE_STYLE = `
    .body { margin: 0; font-size: 14px; }
    .body img { max-width: 100%; }
    .body .text-plain-content { white-space: pre-wrap; overflow-wrap: break-word; }
`;

/**
 * Fill `host` with a copy of the message, in a shadow root: its styles do not
 * apply to the headers printed above it. In a body, for its styles on `body`.
 */
const showMessageIn = (host: Element, message: Document) => {
    const doc = host.ownerDocument;
    const style = doc.createElement("style");
    style.textContent = PRINTED_MESSAGE_STYLE;
    const body = doc.createElement("body");
    body.className = "body";
    // Copies of the nodes shown, not their HTML parsed again.
    copyMessageInto(body, message);
    host.attachShadow({ mode: "open" }).append(style, body);
};

/**
 * Hook to print a message in a new browser window
 */
const usePrint = () => {
    const { t, i18n } = useTranslation();

    const print = useCallback((message: Message) => {
        const iframe = document
            .querySelector(`#thread-message-${message.id} .thread-message__body`) as HTMLIFrameElement | null;
        const messageDocument = iframe?.contentDocument;
        if (!messageDocument?.body.hasChildNodes()) return;

        const date = new Date(message.sent_at ?? message.created_at);
        const formattedDate = date.toLocaleString(i18n.resolvedLanguage, {
            dateStyle: 'full',
            timeStyle: 'short',
        });

        const headers = [
            { label: t('From: '), value: formatContact(message.sender) },
            { label: t('To: '), value: message.to.map((r) => formatContact(r.contact)).join(', ') },
            ...(message.cc.length ? [{ label: t('CC: '), value: message.cc.map((r) => formatContact(r.contact)).join(', ') }] : []),
            ...(message.bcc.length ? [{ label: t('BCC: '), value: message.bcc.map((r) => formatContact(r.contact)).join(', ') }] : []),
            { label: t('Date: '), value: formattedDate },
            { label: t('Subject: '), value: message.subject ?? '' },
        ];

        const html = '<!DOCTYPE html>' + renderToStaticMarkup(
            <html>
                <head>
                    {/*
                      The body is already DOMPurify-sanitized, but this is a bare
                      same-origin `window.open('')` with no other containment.
                      This CSP is the backstop: scripts/objects cannot run even if
                      sanitization ever regresses, while the inline styles the
                      print layout needs are still allowed, and the images the
                      message is shown with.
                    */}
                    <meta
                        httpEquiv="Content-Security-Policy"
                        content={`default-src 'none'; ${MESSAGE_IMG_SRC}; style-src 'unsafe-inline'; font-src 'self' data:`}
                    />
                    <meta charSet="utf-8" />
                    <title>{message.subject ?? ''}</title>
                    <style>{`
                        body { font-family: system-ui, -apple-system, sans-serif; margin: 2em; color: #000; }
                        table { font-size: 14px; border-collapse: collapse; }
                        hr { border: none; border-top: 1px solid #ccc; margin: 16px 0; }
                        /* Above the message, wherever it places its content: the
                           transform holds what is fixed or absolute in it. */
                        .headers { position: relative; z-index: 1; background: #fff; }
                        .message { transform: translate(0); }
                        @media print { body { margin: 0; } }
                    `}</style>
                </head>
                <body>
                    <div className="headers">
                        <table>
                            {headers.map((h, i) => (
                                <tr key={i}>
                                    <td style={{ fontWeight: 'bold', padding: '2px 12px 2px 0', whiteSpace: 'nowrap', verticalAlign: 'top' }}>{h.label}</td>
                                    <td style={{ padding: '2px 0' }}>{h.value}</td>
                                </tr>
                            ))}
                        </table>
                        <hr />
                    </div>
                    <div className="message"><div /></div>
                </body>
            </html>
        );

        const printWindow = window.open('');
        if (!printWindow) return;

        printWindow.document.write(html);
        printWindow.document.close();
        const host = printWindow.document.querySelector(".message > div");
        if (host) showMessageIn(host, messageDocument);
        printWindow.addEventListener('afterprint', () => printWindow.close());
        printWindow.onload = () => printWindow.print();
    }, [t, i18n.resolvedLanguage]);

    return { print };
};

export default usePrint;

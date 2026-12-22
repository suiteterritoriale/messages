import { useCallback } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { useTranslation } from "react-i18next";
import { Message } from "@/features/api/gen/models";
import { copyMessageInto } from "@/features/layouts/components/thread-view/components/thread-message/renderers/utils";
import { MESSAGE_IMG_SRC } from "@/features/layouts/components/thread-view/components/thread-message/thread-message-body";

const formatContact = (c: { name?: string | null; email: string }) =>
    c.name ? `${c.name} <${c.email}>` : c.email;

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
                        .body { font-size: 14px; }
                        .body img { max-width: 100%; }
                        @media print { body { margin: 0; } }
                    `}</style>
                </head>
                <body>
                    <table>
                        {headers.map((h, i) => (
                            <tr key={i}>
                                <td style={{ fontWeight: 'bold', padding: '2px 12px 2px 0', whiteSpace: 'nowrap', verticalAlign: 'top' }}>{h.label}</td>
                                <td style={{ padding: '2px 0' }}>{h.value}</td>
                            </tr>
                        ))}
                    </table>
                    <hr />
                    <div className="body" />
                </body>
            </html>
        );

        const printWindow = window.open('');
        if (!printWindow) return;

        printWindow.document.write(html);
        printWindow.document.close();
        // Copies of the nodes shown, not their HTML parsed again.
        const body = printWindow.document.querySelector(".body");
        if (body) copyMessageInto(body, messageDocument);
        printWindow.addEventListener('afterprint', () => printWindow.close());
        printWindow.onload = () => printWindow.print();
    }, [t, i18n.resolvedLanguage]);

    return { print };
};

export default usePrint;

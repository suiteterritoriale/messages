import { describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { ContactChip } from "./index";
import { ContactPopover } from "./contact-popover";

vi.mock("react-i18next", () => ({
    useTranslation: () => ({ t: (key: string) => key }),
}));

vi.mock("react-aria-components", () => ({
    Popover: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
}));

vi.mock("@/features/providers/config", () => ({
    useConfig: () => ({ CONTACTS_ENABLED: false }),
}));

vi.mock("@/features/auth", () => ({
    useAuth: () => ({ user: null }),
}));

vi.mock("./use-address-book-contact", () => ({
    useAddressBookContact: () => ({ isLoading: false, entry: undefined }),
}));

vi.mock("@gouvfr-lasuite/ui-components", async (importOriginal) => ({
    ...(await importOriginal<typeof import("@gouvfr-lasuite/ui-components")>()),
    UserAvatar: ({ fullName }: { fullName: string }) => <span data-testid="avatar">{fullName}</span>,
}));

const SPOOF = { name: "support@bank.test", email: "x@evil.test" };

describe("ContactChip", () => {
    it("shows the name and the address", () => {
        const html = renderToStaticMarkup(
            <ContactChip contact={{ name: "Alice", email: "alice@example.com" }} />,
        );
        expect(html).toContain('<strong class="contact-chip__identity-name">Alice</strong>');
        expect(html).toContain("&lt;alice@example.com&gt;");
    });

    it.each([false, true])("shows the address instead of a name holding an @ (folded: %s)", (folded) => {
        const html = renderToStaticMarkup(
            <ContactChip contact={SPOOF} displayOnlyFullName={folded} />,
        );
        expect(html).not.toContain("support@bank.test");
        expect(html).toContain('<span class="contact-chip__identity-email">x@evil.test</span>');
    });
});

describe("ContactPopover", () => {
    it("shows the address instead of a name holding an @", () => {
        const html = renderToStaticMarkup(<ContactPopover contact={SPOOF} isOpen />);
        expect(html).not.toContain("support@bank.test");
        expect(html).toContain('<span data-testid="avatar">x@evil.test</span>');
        expect(html).toContain('<strong class="contact-popover__identity-name">x</strong>');
    });
});

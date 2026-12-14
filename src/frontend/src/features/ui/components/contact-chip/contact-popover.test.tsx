import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, type ComponentProps, type ReactNode } from "react";
import { createRoot, type Root } from "react-dom/client";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { CunninghamProvider } from "@gouvfr-lasuite/ui-components";
import type { AddressBookEntry } from "@/features/api/gen";
import { ContactChip } from "./index";

vi.mock("react-i18next", () => ({
    useTranslation: () => ({ t: (key: string) => key }),
}));

let contactsEnabled = true;
let contactsFrontendUrl: string | undefined;
vi.mock("@/features/providers/config", () => ({
    useConfig: () => ({ CONTACTS_ENABLED: contactsEnabled, CONTACTS_FRONTEND_URL: contactsFrontendUrl }),
}));

let userEmail: string | null;
vi.mock("@/features/auth", () => ({
    useAuth: () => ({ user: { email: userEmail } }),
}));

const addToast = vi.fn();
vi.mock("@/features/ui/components/toaster", () => ({
    addToast: (node: ReactNode) => addToast(node),
    ToasterItem: ({ children }: { children: ReactNode }) => <>{children}</>,
}));

const JEAN = { name: "Jean Dupont", email: "jean.dupont@brigny.example" };
const JEAN_CONTACT: AddressBookEntry = {
    id: "11111111-1111-1111-1111-111111111111",
    kind: "individual",
    name: "Jean Dupont",
    email: JEAN.email,
    emails: [JEAN.email],
    members_count: null,
    scope: "personal",
    photo_url: null,
};

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
});
/** The contact the address book holds for the address, if any. */
let answerLookup = async (): Promise<Response> => json(200, { contact: null });
let answerAdd = async (): Promise<Response> => json(201, JEAN_CONTACT);
const fetchMock = vi.fn(async (_url: string, init?: RequestInit) => {
    if (init?.method === "POST") return answerAdd();
    return answerLookup();
});
const requests = (method: string) => fetchMock.mock.calls
    .filter(([, init]) => (init?.method ?? "GET") === method)
    .map(([url, init]) => ({ url, body: init?.body ? JSON.parse(String(init.body)) : undefined }));

const mounted: { root: Root, container: HTMLElement }[] = [];
let queryClient: QueryClient;
/** Whether every request of the popover stays out of the toast every failed request gets in the app. */
const isOutOfGlobalErrors = () => [
    ...queryClient.getQueryCache().getAll().map((query) => query.meta),
    ...queryClient.getMutationCache().getAll().map((mutation) => mutation.meta),
].every((meta) => meta?.noGlobalError === true);

/** Lets the pending requests and the query cache notifications through. */
const settle = () => act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 10));
});

/** Renders the chip of *contact*, and opens its popover unless told not to. */
const renderChip = async (
    contact: { name: string | null, email: string },
    { isUser = false, open = true, status }: Pick<ComponentProps<typeof ContactChip>, "isUser" | "status"> & { open?: boolean } = {},
) => {
    const container = document.createElement("div");
    document.body.appendChild(container);
    const root = createRoot(container);
    mounted.push({ root, container });
    queryClient = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
    await act(async () => {
        root.render(
            <QueryClientProvider client={queryClient}>
                <CunninghamProvider>
                    <ContactChip contact={contact} isUser={isUser} status={status} />
                </CunninghamProvider>
            </QueryClientProvider>
        );
    });
    if (!open) return;
    await act(async () => {
        container.querySelector<HTMLButtonElement>(".contact-chip__content")!.click();
    });
    await settle();
};

const actionButton = (label: string) => document.querySelector<HTMLButtonElement>(
    `.contact-popover__identity-actions button[aria-label="${label}"]`
);
const nameInput = () => document.querySelector<HTMLInputElement>(".contact-popover__name-input");
const shownName = () => document.querySelector(".contact-popover__identity-name")?.textContent ?? null;
const submitButton = () => document.querySelector<HTMLButtonElement>(
    'form.contact-popover__identity .contact-popover__identity-actions button[type="submit"]'
);
const isOpen = () => document.querySelector(".contact-popover") !== null;
const inContacts = () => document.querySelector('.contact-popover__in-contacts[aria-label="In your contacts"]');

const click = async (button: HTMLElement) => {
    await act(async () => {
        button.click();
    });
    await settle();
};

const typeInto = async (input: HTMLInputElement, text: string) => {
    const setValue = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!;
    await act(async () => {
        setValue.call(input, text);
        input.dispatchEvent(new Event("input", { bubbles: true }));
    });
};

/** What a toast would display of `node`. */
const textOf = async (node: ReactNode) => {
    const container = document.createElement("div");
    const root = createRoot(container);
    await act(async () => {
        root.render(<>{node}</>);
    });
    const text = container.textContent;
    act(() => root.unmount());
    return text;
};

describe("ContactPopover, the address book of the user", () => {
    beforeEach(() => {
        // i18next may still be loading its locales.
        vi.stubGlobal("fetch", (url: string, init?: RequestInit) =>
            String(url).startsWith("/locales/") ? new Promise(() => {}) : fetchMock(url, init));
        contactsEnabled = true;
        contactsFrontendUrl = undefined;
        userEmail = "marie.martin@brigny.example";
        answerLookup = async () => json(200, { contact: null });
        answerAdd = async () => json(201, JEAN_CONTACT);
    });

    afterEach(() => {
        act(() => {
            mounted.splice(0).forEach(({ root, container }) => {
                root.unmount();
                container.remove();
            });
        });
        vi.clearAllMocks();
        vi.unstubAllGlobals();
    });

    it("is looked up once the popover opens, not for every chip", async () => {
        await renderChip(JEAN, { open: false });

        expect(requests("GET")).toEqual([]);
    });

    it("adds an address it does not hold, under the name chosen", async () => {
        await renderChip(JEAN);

        expect(new URL(requests("GET")[0].url, window.location.origin).searchParams.get("email")).toBe(JEAN.email);
        expect(inContacts()).toBeNull();
        await click(actionButton("Add to contacts")!);
        // The name turns into the field, the address staying below.
        expect(shownName()).toBeNull();
        expect(nameInput()!.value).toBe(JEAN.name);
        expect(document.activeElement).toBe(nameInput());
        expect(document.querySelector("form .contact-popover__identity-email span")?.textContent).toBe(JEAN.email);
        expect(submitButton()!.getAttribute("aria-label")).toBe("Add to contacts");
        await typeInto(nameInput()!, " Jean Dupont (DSI) ");
        await click(submitButton()!);

        expect(requests("POST").map(({ body }) => body)).toEqual([
            { email: JEAN.email, name: "Jean Dupont (DSI)" },
        ]);
        expect(await textOf(addToast.mock.calls[0][0])).toBe("{{email}} added to your contacts.");
        // Now in the address book: not added again.
        expect(nameInput()).toBeNull();
        expect(shownName()).toBe(JEAN.name);
        expect(actionButton("Add to contacts")).toBeNull();
        expect(inContacts()).not.toBeNull();
    });

    it("gives up adding, with its button or Escape, the popover staying open", async () => {
        await renderChip(JEAN);

        await click(actionButton("Add to contacts")!);
        await typeInto(nameInput()!, "Someone else");
        await click(actionButton("Cancel")!);
        expect(nameInput()).toBeNull();
        expect(shownName()).toBe(JEAN.name);

        await click(actionButton("Add to contacts")!);
        expect(nameInput()!.value).toBe(JEAN.name);
        await act(async () => {
            nameInput()!.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
        });
        expect(nameInput()).toBeNull();
        expect(isOpen()).toBe(true);
        expect(requests("POST")).toEqual([]);
    });

    it("prefills no name made of the address", async () => {
        await renderChip({ name: "jean.dupont", email: JEAN.email });

        await click(actionButton("Add to contacts")!);

        expect(nameInput()!.value).toBe("");
    });

    it("tells when the address already was in the contacts", async () => {
        answerAdd = async () => json(200, JEAN_CONTACT);
        await renderChip(JEAN);

        await click(actionButton("Add to contacts")!);
        await click(submitButton()!);

        expect(await textOf(addToast.mock.calls[0][0])).toBe("{{email}} is already in your contacts.");
    });

    it("tells when Contacts refuses, the form left open", async () => {
        answerAdd = async () => json(503, { detail: "The address book is unavailable." });
        await renderChip(JEAN);

        await click(actionButton("Add to contacts")!);
        await click(submitButton()!);

        expect(await textOf(addToast.mock.calls[0][0])).toBe("{{email}} could not be added to your contacts.");
        expect(nameInput()).not.toBeNull();
        // Told once, by its own toast.
        expect(isOutOfGlobalErrors()).toBe(true);
    });

    it("shows the name of the contact it holds rather than the mailbox's", async () => {
        answerLookup = async () => json(200, { contact: { ...JEAN_CONTACT, name: "Jean (DSI)" } });
        await renderChip(JEAN);

        expect(shownName()).toBe("Jean (DSI)");
        expect(document.querySelector(".contact-popover__identity p")?.getAttribute("title")).toBe("Jean (DSI)");
    });

    it("shows the mailbox's name for an address it does not hold", async () => {
        await renderChip(JEAN);

        expect(shownName()).toBe(JEAN.name);
    });

    it("shows the photo of the contact it holds", async () => {
        const photo = "https://contacts.example/external_api/v1.0/photos/signed-token/";
        answerLookup = async () => json(200, { contact: { ...JEAN_CONTACT, photo_url: photo } });
        await renderChip(JEAN);

        expect(document.querySelector(".contact-popover__identity .contact-avatar__photo")?.getAttribute("src")).toBe(photo);
    });

    it("shows no photo for an address it does not hold", async () => {
        await renderChip(JEAN);

        expect(document.querySelector(".contact-popover__identity .c__avatar")).not.toBeNull();
        expect(document.querySelector(".contact-popover__identity .contact-avatar__photo")).toBeNull();
    });

    it("shows the mailbox's name while it is unavailable", async () => {
        answerLookup = async () => json(503, { detail: "The address book is unavailable." });
        await renderChip(JEAN);

        expect(shownName()).toBe(JEAN.name);
    });

    it.each(["personal", "organization"] as const)("tells a contact it holds as soon as the popover opens (%s)", async (scope) => {
        answerLookup = async () => json(200, { contact: { ...JEAN_CONTACT, scope } });
        await renderChip(JEAN);

        expect(actionButton("Add to contacts")).toBeNull();
        expect(inContacts()).not.toBeNull();
    });

    it("shows the contact of a recipient whose delivery failed", async () => {
        answerLookup = async () => json(200, { contact: { ...JEAN_CONTACT, name: "Jean (DSI)" } });
        await renderChip(JEAN, { status: { status: "undelivered", timestamp: null, message: null } });

        expect(shownName()).toBe("Jean (DSI)");
    });

    it("opens the full card of the contact in Contacts, in another tab", async () => {
        contactsFrontendUrl = "https://contacts.example/";
        answerLookup = async () => json(200, { contact: JEAN_CONTACT });
        await renderChip(JEAN);

        const link = document.querySelector<HTMLAnchorElement>("a.contact-popover__contact-card-link")!;

        expect(link.textContent).toContain("View contact card");
        expect(link.getAttribute("href")).toBe(`https://contacts.example/contacts/${JEAN_CONTACT.id}`);
        expect(link.target).toBe("_blank");
        expect(link.rel).toBe("noopener noreferrer");
    });

    it("links to no card for an address it does not hold", async () => {
        contactsFrontendUrl = "https://contacts.example";
        await renderChip(JEAN);

        expect(document.querySelector(".contact-popover__contact-card-link")).toBeNull();
    });

    it("links to no card without the address of Contacts", async () => {
        contactsFrontendUrl = undefined;
        answerLookup = async () => json(200, { contact: JEAN_CONTACT });
        await renderChip(JEAN);

        expect(inContacts()).not.toBeNull();
        expect(document.querySelector(".contact-popover__contact-card-link")).toBeNull();
    });

    it("shows it is being looked up until Contacts answers", async () => {
        let answer: (response: Response) => void = () => {};
        answerLookup = () => new Promise((resolve) => { answer = resolve; });
        await renderChip(JEAN);

        expect(document.querySelector('.contact-popover__identity-actions--pending[aria-label="Loading…"] .c__spinner')).not.toBeNull();

        answer(json(200, { contact: JEAN_CONTACT }));
        await settle();

        expect(document.querySelector(".contact-popover__identity-actions--pending")).toBeNull();
        expect(inContacts()).not.toBeNull();
    });

    it("offers nothing while it is unavailable", async () => {
        answerLookup = async () => json(503, { detail: "The address book is unavailable." });
        await renderChip(JEAN);

        expect(document.querySelector(".contact-popover__identity-actions")).toBeNull();
        expect(isOutOfGlobalErrors()).toBe(true);
    });

    it("is not looked up for the user's own address", async () => {
        await renderChip(JEAN, { isUser: true });

        expect(requests("GET")).toEqual([]);
        expect(document.querySelector(".contact-popover__identity-actions")).toBeNull();
    });

    it("is not looked up for the address of the user's account, from any chip", async () => {
        userEmail = "Jean.Dupont@BRIGNY.example";
        await renderChip(JEAN);

        expect(requests("GET")).toEqual([]);
        expect(document.querySelector(".contact-popover__identity-actions")).toBeNull();
    });

    it("is looked up for any address when the account of the user has none", async () => {
        userEmail = null;
        await renderChip(JEAN);

        expect(requests("GET")).toHaveLength(1);
        expect(actionButton("Add to contacts")).not.toBeNull();
    });

    it.each(["forged", "unverified", "weak"] as const)("is not looked up for a %s sender, which it would vouch for", async (status) => {
        answerLookup = async () => json(200, { contact: { ...JEAN_CONTACT, photo_url: "https://contacts.example/photo.jpg" } });
        await renderChip(JEAN, { status });

        expect(requests("GET")).toEqual([]);
        expect(inContacts()).toBeNull();
        expect(document.querySelector(".contact-avatar__photo")).toBeNull();
    });

    it("is not looked up when Contacts is off", async () => {
        contactsEnabled = false;
        await renderChip(JEAN);

        expect(requests("GET")).toEqual([]);
        expect(document.querySelector(".contact-popover__identity-actions")).toBeNull();
    });
});

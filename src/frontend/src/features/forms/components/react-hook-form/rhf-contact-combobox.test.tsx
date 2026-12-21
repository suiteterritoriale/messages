import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, type ReactNode } from "react";
import { createRoot, type Root } from "react-dom/client";
import { FormProvider, useForm } from "react-hook-form";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { ContextMenuProvider, CunninghamProvider, getUserColor } from "@gouvfr-lasuite/ui-components";
import { getAddressBookSearchQueryKey, getContactsListQueryKey, type AddressBookEntry, type CorrespondentSuggestion } from "@/features/api/gen";
import { HIDE_SUGGESTION_CONFIRMED_KEY } from "@/features/config/constants";
import MailHelper from "@/features/utils/mail-helper";
import { RhfContactComboBox } from "./rhf-contact-combobox";

const confirmationModal = vi.fn();

vi.mock("react-i18next", () => ({
    useTranslation: () => ({ t: (key: string) => key }),
    Trans: ({ i18nKey, values }: { i18nKey: string, values: Record<string, string> }) => (
        <>{[i18nKey, ...Object.values(values)].join(" ")}</>
    ),
}));

vi.mock("@gouvfr-lasuite/ui-components", async (importOriginal) => ({
    ...(await importOriginal<typeof import("@gouvfr-lasuite/ui-components")>()),
    useModals: () => ({ confirmationModal }),
}));

let contactsEnabled = false;
vi.mock("@/features/providers/config", () => ({
    useConfig: () => ({ CONTACTS_ENABLED: contactsEnabled }),
}));

const addToast = vi.fn();
vi.mock("@/features/ui/components/toaster", () => ({
    addToast: (node: ReactNode) => addToast(node),
    ToasterItem: ({ children }: { children: ReactNode }) => <>{children}</>,
}));

// The mailbox the message is written from, not the one open in the app.
const FROM = { id: "from-mailbox", email: "shared@example.com" };
const BOB = "bob@example.com";
const CAROL = "carol@example.com";

const contact = (email: string, overrides: Partial<CorrespondentSuggestion> = {}): CorrespondentSuggestion => ({
    id: `${MailHelper.splitEmail(email)?.[0]}-id`,
    name: null,
    email,
    is_suggested: true,
    can_change_suggestion: true,
    ...overrides,
});

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
});

/** The contacts the server holds: changed by a PATCH, returned by the list. */
let serverContacts: CorrespondentSuggestion[] = [];
const applyPatch = (url: string, init?: RequestInit) => {
    const { is_suggested } = JSON.parse(String(init?.body));
    serverContacts = serverContacts.map((listed) => (
        url.includes(`/contacts/${listed.id}/`) ? { ...listed, is_suggested } : listed
    ));
    return json(200, serverContacts.find((listed) => url.includes(`/contacts/${listed.id}/`)));
};
/** How the server answers a PATCH, by default by applying it. */
let answerPatch = async (url: string, init?: RequestInit) => applyPatch(url, init);
/** Holds the next PATCH until released: applied, or refused. */
const holdPatch = () => {
    let release: (accepted: boolean) => void = () => {};
    answerPatch = (url, init) => new Promise((resolve) => {
        release = (accepted) => resolve(accepted ? applyPatch(url, init) : json(500, { detail: "Server error" }));
    });
    return (accepted: boolean) => release(accepted);
};

/** How the server answers the list, by default at once. */
let answerList = async () => json(200, serverContacts);

const person = (email: string, name: string, emails = email ? [email] : []): AddressBookEntry => ({
    id: `${email}-card`,
    kind: "individual",
    name,
    email,
    emails,
    members_count: null,
    scope: "personal",
    photo_url: null,
});
const organization = (email: string, name: string): AddressBookEntry => ({ ...person(email, name), kind: "org" });
/** What the address book of the user holds, whatever is searched. */
let answerAddressBook = async (): Promise<Response> => json(200, []);
/** Holds the next searches of the address book until released with what it holds. */
const holdAddressBook = () => {
    const pending: ((response: Response) => void)[] = [];
    answerAddressBook = () => new Promise((resolve) => {
        pending.push(resolve);
    });
    return async (entries: AddressBookEntry[]) => {
        await act(async () => {
            pending.splice(0).forEach((resolve) => resolve(json(200, entries)));
        });
        await settle();
    };
};
/** How the server answers the members of a group. */
let answerGroupMembers: (init?: RequestInit) => Promise<Response> = async () => json(503, {});
/**
 * Holds the members of groups until released with the server's answer: a
 * request given up is refused as `fetch` does.
 */
const holdGroupMembers = () => {
    const pending: ((response: Response) => void)[] = [];
    const signals: AbortSignal[] = [];
    answerGroupMembers = (init) => new Promise((resolve, reject) => {
        pending.push(resolve);
        if (init?.signal) {
            signals.push(init.signal);
            init.signal.addEventListener("abort", () => reject(new DOMException("Aborted", "AbortError")));
        }
    });
    return {
        signals,
        release: async (response: Response) => {
            await act(async () => {
                pending.splice(0).forEach((resolve) => resolve(response));
            });
            await settle();
        },
    };
};

const pathOf = (url: string) => new URL(url, window.location.origin).pathname;
const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
    if (init?.method === "PATCH") return answerPatch(url, init);
    if (pathOf(url) === "/api/v1.0/address-book/search/") return answerAddressBook();
    if (pathOf(url).startsWith("/api/v1.0/address-book/groups/")) return answerGroupMembers(init);
    return answerList();
});
const addressBookSearches = () => fetchMock.mock.calls
    .filter(([url]) => pathOf(url) === "/api/v1.0/address-book/search/")
    .map(([url]) => new URL(url, window.location.origin).searchParams.get("q"));
const patches = () => fetchMock.mock.calls
    .filter(([, init]) => init?.method === "PATCH")
    .map(([url, init]) => ({ url, body: JSON.parse(String(init?.body)) }));
// The contact lists fetched: i18n loads its translations through the same
// `fetch`, whenever its initialization gets to it. The API is called on its
// own origin.
const listRequests = () => fetchMock.mock.calls
    .filter(([url, init]) => (
        init?.method !== "PATCH" && new URL(url, window.location.origin).pathname === "/api/v1.0/contacts/"
    ))
    .map(([url]) => url);

const Form = ({ children }: { children: ReactNode }) => {
    const form = useForm({ defaultValues: { to: [] } });
    return <FormProvider {...form}>{children}</FormProvider>;
};

const pressKey = async (input: HTMLInputElement, init: KeyboardEventInit) => {
    await act(async () => {
        input.dispatchEvent(new KeyboardEvent("keydown", { bubbles: true, cancelable: true, ...init }));
    });
};
const toggleHighlighted = (input: HTMLInputElement) => pressKey(input, { key: "Delete", shiftKey: true });

const typeInto = async (input: HTMLInputElement, text: string) => {
    const setValue = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!;
    await act(async () => {
        setValue.call(input, text);
        input.dispatchEvent(new Event("input", { bubbles: true }));
    });
};

/** Lets the pending requests and the query cache notifications through. */
const settle = () => act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 10));
});
/** Lets `ms` milliseconds go by. */
const wait = (ms: number) => act(async () => {
    await new Promise((resolve) => setTimeout(resolve, ms));
});
const loadingRow = () => document.querySelector(".c__combobox__menu__loading");
/** Waits for the user to have paused long enough, and for the address book. */
const pause = async () => {
    await act(async () => {
        await new Promise((resolve) => setTimeout(resolve, 350));
    });
    await settle();
};

const suggestedEmails = () => Array.from(document.querySelectorAll('[role="option"]'))
    .map((option) => option.textContent ?? "");

/** What the modal would display of `node`. */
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

const mounted: { root: Root, container: HTMLElement }[] = [];
let queryClient: QueryClient;

type FieldOptions = {
    onRecipientsNamed?: (names: Record<string, string>) => void;
    getRecipients?: () => string[];
    onGroupMembersPendingChange?: (isPending: boolean) => void;
};

const renderField = async (
    contacts: CorrespondentSuggestion[],
    { onRecipientsNamed, getRecipients, onGroupMembersPendingChange }: FieldOptions = {},
) => {
    serverContacts = contacts;
    queryClient = new QueryClient({
        defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
    });
    // Listed for the mailbox written from only: fresh, so not fetched again.
    queryClient.setQueryData(getContactsListQueryKey({ mailbox_id: FROM.id }), {
        data: contacts,
        status: 200,
        headers: new Headers(),
    });
    const container = document.createElement("div");
    document.body.appendChild(container);
    const root = createRoot(container);
    mounted.push({ root, container });
    await act(async () => {
        root.render(
            <QueryClientProvider client={queryClient}>
            <CunninghamProvider>
            <ContextMenuProvider>
                <Form>
                    <RhfContactComboBox
                        name="to"
                        label="To"
                        mailbox={FROM}
                        onRecipientsNamed={onRecipientsNamed}
                        getRecipients={getRecipients}
                        onGroupMembersPendingChange={onGroupMembersPendingChange}
                    />
                </Form>
            </ContextMenuProvider>
            </CunninghamProvider>
            </QueryClientProvider>
        );
    });
    const input = container.querySelector<HTMLInputElement>("input:not([type=hidden])")!;
    await act(async () => {
        input.focus();
    });
    await pressKey(input, { key: "ArrowDown" });
    return { input };
};

describe("RhfContactComboBox", () => {
    beforeEach(() => {
        vi.stubGlobal("fetch", fetchMock);
        answerPatch = async (url, init) => applyPatch(url, init);
        answerList = async () => json(200, serverContacts);
        answerAddressBook = async () => json(200, []);
        answerGroupMembers = async () => json(503, {});
        contactsEnabled = false;
        confirmationModal.mockResolvedValue("yes");
        sessionStorage.clear();
    });

    afterEach(() => {
        act(() => {
            mounted.splice(0).forEach(({ root, container }) => {
                root.unmount();
                container.remove();
            });
        });
        vi.clearAllMocks();
        vi.restoreAllMocks();
        vi.unstubAllGlobals();
    });

    it("suggests the contacts of the mailbox the message is written from", async () => {
        await renderField([contact(BOB)]);

        expect(suggestedEmails()).toEqual([expect.stringContaining(BOB)]);
        // Any other mailbox would have had its own list fetched.
        expect(listRequests()).toEqual([]);
    });

    it("searches every word in the name or the address, case and accents aside, the ones starting with it first", async () => {
        const LEGER = "leger@example.org";
        const { input } = await renderField([
            contact(BOB, { name: "Bob Léger" }),
            contact(CAROL, { name: "Carol Martin" }),
            contact(LEGER, { name: "Ana" }),
        ]);

        await typeInto(input, "LÉGER");
        expect(suggestedEmails()).toEqual([expect.stringContaining(LEGER), expect.stringContaining(BOB)]);
        await typeInto(input, "leger  bob");
        expect(suggestedEmails()).toEqual([expect.stringContaining(BOB)]);
    });

    it("asks to confirm hiding once a session, for the mailbox written from", async () => {
        const { input } = await renderField([contact(BOB), contact(CAROL)]);

        await toggleHighlighted(input);
        expect(confirmationModal).toHaveBeenCalledTimes(1);
        expect(await textOf(confirmationModal.mock.calls[0][0].children)).toContain(FROM.email);
        await settle();

        await pressKey(input, { key: "ArrowDown" });
        await toggleHighlighted(input);
        await settle();

        expect(confirmationModal).toHaveBeenCalledTimes(1);
        expect(patches()).toEqual([
            { url: expect.stringMatching(`/contacts/bob-id/\\?mailbox_id=${FROM.id}$`), body: { is_suggested: false } },
            { url: expect.stringMatching(`/contacts/carol-id/\\?mailbox_id=${FROM.id}$`), body: { is_suggested: false } },
        ]);
    });

    it("hides the suggestion before the server answers", async () => {
        const release = holdPatch();
        const { input } = await renderField([contact(BOB), contact(CAROL)]);

        await toggleHighlighted(input);
        await settle();

        expect(suggestedEmails()).toEqual([expect.stringContaining(CAROL)]);
        release(true);
        await settle();
        expect(suggestedEmails()).toEqual([expect.stringContaining(CAROL)]);
    });

    it("suggests it again when the server refuses to hide it", async () => {
        const release = holdPatch();
        const { input } = await renderField([contact(BOB), contact(CAROL)]);
        await toggleHighlighted(input);
        await settle();
        expect(suggestedEmails()).toEqual([expect.stringContaining(CAROL)]);
        // Back without waiting for the whole list.
        answerList = () => new Promise(() => {});

        release(false);
        await settle();

        expect(suggestedEmails()).toEqual([
            expect.stringContaining(BOB),
            expect.stringContaining(CAROL),
        ]);
    });

    it("keeps the list as the server answered, without fetching it again", async () => {
        const { input } = await renderField([contact(BOB), contact(CAROL)]);

        await toggleHighlighted(input);
        await settle();

        expect(patches()).toHaveLength(1);
        expect(listRequests()).toEqual([]);
        expect(suggestedEmails()).toEqual([expect.stringContaining(CAROL)]);
    });

    it("shows an address of the domain again through the contact the mailbox got for it", async () => {
        const AGENT = "agent@example.com";
        // Hiding an address of the domain gives the mailbox a contact of its own.
        answerPatch = async (_url, init) => json(200, contact(AGENT, {
            id: "own-agent-id",
            is_suggested: JSON.parse(String(init?.body)).is_suggested,
        }));
        const { input } = await renderField([contact(AGENT, { id: "domain-agent-id" })]);

        await toggleHighlighted(input);
        await settle();
        await typeInto(input, "agent");
        await pressKey(input, { key: "ArrowDown" });
        await toggleHighlighted(input);
        await settle();

        expect(patches()).toEqual([
            { url: expect.stringMatching(`/contacts/domain-agent-id/\\?mailbox_id=${FROM.id}$`), body: { is_suggested: false } },
            { url: expect.stringMatching(`/contacts/own-agent-id/\\?mailbox_id=${FROM.id}$`), body: { is_suggested: true } },
        ]);
        expect(suggestedEmails()).toEqual([expect.stringContaining(AGENT)]);
        expect(listRequests()).toEqual([]);
    });

    it("suggests again only the contact the server refused to hide", async () => {
        const DAVE = "dave@example.com";
        const releaseBob = holdPatch();
        const { input } = await renderField([contact(BOB), contact(CAROL), contact(DAVE)]);
        await toggleHighlighted(input);
        await settle();
        answerPatch = async (url, init) => applyPatch(url, init);
        await pressKey(input, { key: "ArrowDown" });
        await toggleHighlighted(input);
        await settle();
        expect(suggestedEmails()).toEqual([expect.stringContaining(CAROL)]);

        releaseBob(false);
        await settle();

        expect(suggestedEmails()).toEqual([
            expect.stringContaining(BOB),
            expect.stringContaining(CAROL),
        ]);
    });

    it("hides nothing when the confirmation is declined, and asks again", async () => {
        confirmationModal.mockResolvedValue("no");
        const { input } = await renderField([contact(BOB)]);

        await toggleHighlighted(input);
        await pressKey(input, { key: "ArrowDown" });
        await toggleHighlighted(input);

        expect(confirmationModal).toHaveBeenCalledTimes(2);
        expect(patches()).toEqual([]);
        expect(suggestedEmails()).toEqual([expect.stringContaining(BOB)]);
    });

    it("asks every time when the browser refuses to remember it", async () => {
        const { getItem, setItem } = Storage.prototype;
        const blocked = (key: string) => {
            if (key === HIDE_SUGGESTION_CONFIRMED_KEY) throw new Error("Storage blocked");
        };
        vi.spyOn(Storage.prototype, "getItem").mockImplementation(function (this: Storage, key) {
            blocked(key);
            return getItem.call(this, key);
        });
        vi.spyOn(Storage.prototype, "setItem").mockImplementation(function (this: Storage, key, value) {
            blocked(key);
            setItem.call(this, key, value);
        });
        const { input } = await renderField([contact(BOB), contact(CAROL)]);

        await toggleHighlighted(input);
        await settle();
        await pressKey(input, { key: "ArrowDown" });
        await toggleHighlighted(input);
        await settle();

        expect(confirmationModal).toHaveBeenCalledTimes(2);
        expect(patches()).toHaveLength(2);
    });

    it("shows a hidden suggestion again at once, for the mailbox written from, without asking", async () => {
        const release = holdPatch();
        const { input } = await renderField([contact(BOB, { is_suggested: false })]);
        // Hidden suggestions only come up for a search no other one matches.
        await typeInto(input, "bob");
        expect(document.querySelector('[role="group"]')).not.toBeNull();
        await pressKey(input, { key: "ArrowDown" });

        await toggleHighlighted(input);
        await settle();

        expect(confirmationModal).not.toHaveBeenCalled();
        expect(patches()).toEqual([
            { url: expect.stringMatching(`/contacts/bob-id/\\?mailbox_id=${FROM.id}$`), body: { is_suggested: true } },
        ]);
        // Among the suggestions already, no longer in the hidden section.
        expect(document.querySelector('[role="group"]')).toBeNull();
        expect(suggestedEmails()).toEqual([expect.stringContaining(BOB)]);
        release(true);
        await settle();
    });

    describe("with the address book of the user", () => {
        const JEAN = "jean@example.net";

        beforeEach(() => {
            contactsEnabled = true;
        });

        it("searches it once the user pauses, its people listed with the mailbox's alphabetically, a correspondent it holds too listed once", async () => {
            answerAddressBook = async () => json(200, [person(JEAN, "Jean Dupont"), person(BOB, "Bob Léger")]);
            const { input } = await renderField([contact(BOB), contact(CAROL)]);

            await typeInto(input, "e");
            await typeInto(input, "ex");
            await typeInto(input, "exa");
            expect(addressBookSearches()).toEqual([]);
            await pause();

            expect(addressBookSearches()).toEqual(["exa"]);
            expect(suggestedEmails()).toEqual([
                expect.stringContaining("Bob Léger"),
                expect.stringContaining(CAROL),
                expect.stringContaining(JEAN),
            ]);
        });

        it("shows the photo of a person it holds, a correspondent of the mailbox keeping their initials", async () => {
            const photo = "https://contacts.example/external_api/v1.0/photos/signed-token/";
            answerAddressBook = async () => json(200, [{ ...person(JEAN, "Jean Dupont"), photo_url: photo }]);
            const { input } = await renderField([contact(CAROL)]);

            await typeInto(input, "exa");
            await pause();

            const photos = Array.from(document.querySelectorAll('[role="option"]')).map(
                (option) => option.querySelector(".contact-avatar__photo")?.getAttribute("src") ?? null
            );
            expect(suggestedEmails()).toEqual([
                expect.stringContaining(CAROL),
                expect.stringContaining(JEAN),
            ]);
            expect(photos).toEqual([null, photo]);
        });

        it("suggests an organization as a person", async () => {
            answerAddressBook = async () => json(200, [organization("mairie@example.net", "Mairie de Brigny")]);
            const { input } = await renderField([]);

            await typeInto(input, "mairie");
            await pause();

            expect(suggestedEmails()).toEqual([expect.stringContaining("mairie@example.net")]);
        });

        it("lists first those whose name or address starts with what is typed", async () => {
            answerAddressBook = async () => json(200, [person("ajean@example.net", "Anne Jean")]);
            const { input } = await renderField([contact(BOB, { name: "Jean Bob" })]);

            await typeInto(input, "jean");
            await pause();

            expect(suggestedEmails()).toEqual([
                expect.stringContaining("Jean Bob"),
                expect.stringContaining("Anne Jean"),
            ]);
        });

        it("is waited for, telling so, before the mailbox's suggestions are listed", async () => {
            const release = holdAddressBook();
            const { input } = await renderField([contact(BOB), contact(CAROL)]);

            await typeInto(input, "exa");
            // Asked once the user paused, not answered yet.
            await wait(250);

            expect(addressBookSearches()).toEqual(["exa"]);
            expect(suggestedEmails()).toEqual([]);
            expect(loadingRow()?.textContent).toBe("Searching your contacts…");

            await release([person(JEAN, "Jean Dupont"), person(BOB, "Bob Léger")]);

            expect(loadingRow()).toBeNull();
            expect(suggestedEmails()).toEqual([
                expect.stringContaining(BOB),
                expect.stringContaining(CAROL),
                expect.stringContaining(JEAN),
            ]);
        });

        it("lists the mailbox's suggestions first when it is late, what it finds after them", async () => {
            const release = holdAddressBook();
            const { input } = await renderField([contact(BOB), contact(CAROL)]);

            await typeInto(input, "exa");
            await wait(700);

            expect(suggestedEmails()).toEqual([
                expect.stringContaining(BOB),
                expect.stringContaining(CAROL),
            ]);
            expect(loadingRow()).not.toBeNull();

            await release([person(JEAN, "Jean Dupont"), person(BOB, "Bob Léger")]);

            // Nothing pushed down, Bob not listed twice.
            expect(suggestedEmails()).toEqual([
                expect.stringContaining(BOB),
                expect.stringContaining(CAROL),
                expect.stringContaining(JEAN),
            ]);
            expect(loadingRow()).toBeNull();

            // Still first while the user goes on typing.
            await typeInto(input, "exam");
            expect(suggestedEmails()).toEqual([
                expect.stringContaining(BOB),
                expect.stringContaining(CAROL),
                expect.stringContaining(JEAN),
            ]);
        });

        it("keeps listing both while narrowing a search it answered, telling nothing", async () => {
            // Listed before the mailbox's suggestions, unlike when Contacts is late.
            const ANNE = person(JEAN, "Anne Jean");
            answerAddressBook = async () => json(200, [ANNE]);
            const { input } = await renderField([contact(BOB), contact(CAROL)]);
            const listed = [
                expect.stringContaining("Anne Jean"),
                expect.stringContaining(BOB),
                expect.stringContaining(CAROL),
            ];

            await typeInto(input, "exa");
            await pause();
            expect(suggestedEmails()).toEqual(listed);

            const release = holdAddressBook();
            await typeInto(input, "exam");
            // Asked once the user paused, not answered yet.
            await wait(250);

            expect(addressBookSearches()).toEqual(["exa", "exam"]);
            expect(suggestedEmails()).toEqual(listed);
            expect(loadingRow()).toBeNull();

            // Late, it does not put the mailbox's suggestions first either.
            await wait(500);
            expect(suggestedEmails()).toEqual(listed);

            await release([ANNE]);
            expect(suggestedEmails()).toEqual(listed);
        });

        describe("answering while a search is narrowed, a suggestion highlighted", () => {
            const ANNE = person(JEAN, "Anne Jean");
            const ZOE = person("zoe@example.net", "Zoé");

            /** Narrows a search that found `entries`, Enter pressed once `answer` came. */
            const pickAfter = async (entries: AddressBookEntry[], answer: Response) => {
                const onRecipientsNamed = vi.fn();
                answerAddressBook = async () => json(200, entries);
                const { input } = await renderField([contact(BOB, { name: "Bob" }), contact(CAROL)], { onRecipientsNamed });
                await typeInto(input, "exa");
                await pause();
                let release = () => {};
                answerAddressBook = () => new Promise((resolve) => {
                    release = () => resolve(answer);
                });
                await typeInto(input, "exam");
                await wait(250);
                expect(addressBookSearches()).toEqual(["exa", "exam"]);

                await act(async () => release());
                await settle();
                await pressKey(input, { key: "Enter" });
                return onRecipientsNamed;
            };

            it("leaves it the one picked, someone found before them", async () => {
                const onRecipientsNamed = await pickAfter([ZOE], json(200, [ANNE, ZOE]));

                expect(onRecipientsNamed).toHaveBeenCalledWith({ [BOB]: "Bob" });
            });

            it("has nobody picked in its stead once it fails", async () => {
                const onRecipientsNamed = await pickAfter([ANNE], json(503, { detail: "The address book is unavailable." }));

                expect(suggestedEmails()).toEqual([]);
                expect(onRecipientsNamed).not.toHaveBeenCalled();
            });
        });

        it("is waited for again once the field is cleared", async () => {
            answerAddressBook = async () => json(200, [person(JEAN, "Jean Dupont")]);
            const { input } = await renderField([contact(BOB), contact(CAROL)]);

            await typeInto(input, "exa");
            await pause();
            const release = holdAddressBook();
            await typeInto(input, "");
            await typeInto(input, "car");
            await wait(250);

            expect(suggestedEmails()).toEqual([]);
            expect(loadingRow()?.textContent).toBe("Searching your contacts…");

            await release([]);
            expect(suggestedEmails()).toEqual([expect.stringContaining(CAROL)]);
        });

        it("is not searched, and nothing suggested, below two characters", async () => {
            const { input } = await renderField([contact(BOB), contact(CAROL, { is_suggested: false })]);

            await typeInto(input, "b");
            await pause();
            expect(addressBookSearches()).toEqual([]);
            expect(suggestedEmails()).toEqual([]);

            // Hidden suggestions are not offered in their stead.
            await typeInto(input, "c");
            await pause();
            expect(suggestedEmails()).toEqual([]);
        });

        it("is not searched when Contacts is off, the mailbox suggested from one character", async () => {
            contactsEnabled = false;
            const { input } = await renderField([contact(BOB)]);

            await typeInto(input, "b");
            expect(suggestedEmails()).toEqual([expect.stringContaining(BOB)]);

            await typeInto(input, "bob");
            await pause();

            expect(addressBookSearches()).toEqual([]);
        });

        it("leaves the mailbox's suggestions when it is unavailable", async () => {
            answerAddressBook = async () => json(503, { detail: "The address book is unavailable." });
            const { input } = await renderField([contact(BOB)]);

            await typeInto(input, "bob");
            await pause();

            expect(addressBookSearches()).toEqual(["bob"]);
            expect(suggestedEmails()).toEqual([expect.stringContaining(BOB)]);
            // Out of the toast every failed request gets in the app.
            const searches = queryClient.getQueryCache().findAll({ queryKey: getAddressBookSearchQueryKey() });
            expect(searches.length).toBeGreaterThan(0);
            expect(searches.every((query) => query.meta?.noGlobalError === true)).toBe(true);
        });

        it("lists the mailbox's suggestions first once it failed at once, what it finds later after them", async () => {
            answerAddressBook = async () => json(503, { detail: "The address book is unavailable." });
            const { input } = await renderField([contact(BOB), contact(CAROL)]);

            await typeInto(input, "exa");
            await pause();
            expect(suggestedEmails()).toEqual([
                expect.stringContaining(BOB),
                expect.stringContaining(CAROL),
            ]);

            // Would come first, had Contacts answered the first search.
            answerAddressBook = async () => json(200, [person(JEAN, "Anne Jean")]);
            await typeInto(input, "exam");
            await pause();

            expect(addressBookSearches()).toEqual(["exa", "exam"]);
            expect(suggestedEmails()).toEqual([
                expect.stringContaining(BOB),
                expect.stringContaining(CAROL),
                expect.stringContaining("Anne Jean"),
            ]);
        });

        it("lists the mailbox's suggestions first once it failed for what was typed before", async () => {
            let fail = () => {};
            answerAddressBook = () => new Promise((resolve) => {
                fail = () => resolve(json(503, { detail: "The address book is unavailable." }));
            });
            const { input } = await renderField([contact(BOB), contact(CAROL)]);

            await typeInto(input, "exa");
            await wait(250);
            const release = holdAddressBook();
            await typeInto(input, "exam");
            await act(async () => fail());
            await settle();

            const mailboxFirst = [expect.stringContaining(BOB), expect.stringContaining(CAROL)];
            expect(suggestedEmails()).toEqual(mailboxFirst);

            // Asked once the user paused, not answered yet: no waiting again.
            await wait(250);
            expect(addressBookSearches()).toEqual(["exa", "exam"]);
            expect(suggestedEmails()).toEqual(mailboxFirst);

            await release([person(JEAN, "Anne Jean")]);
            expect(suggestedEmails()).toEqual([...mailboxFirst, expect.stringContaining("Anne Jean")]);
        });

        it("lists once an address several of its cards hold, under the name of the first", async () => {
            const onRecipientsNamed = vi.fn();
            answerAddressBook = async () => json(200, [
                person(JEAN, "Jean Dupont"),
                { ...person("Jean@EXAMPLE.net", "Jean D."), id: "organization-card", scope: "organization" },
            ]);
            const { input } = await renderField([], { onRecipientsNamed });

            await typeInto(input, "jean");
            await pause();

            expect(suggestedEmails()).toEqual([expect.stringContaining("Jean Dupont")]);

            await pressKey(input, { key: "ArrowDown" });
            await pressKey(input, { key: "Enter" });

            expect(onRecipientsNamed).toHaveBeenCalledWith({ [JEAN]: "Jean Dupont" });
        });

        describe("with a person holding several addresses", () => {
            const WORK = "jean.dupont@work.example";
            const HOME = "jdupont@home.example";

            beforeEach(() => {
                answerAddressBook = async () => json(200, [person(WORK, "Jean Dupont", [WORK, HOME])]);
            });

            it.each([
                // Their name matches: every address, the preferred one first.
                ["jean", [WORK, HOME]],
                // Only some addresses match.
                ["home", [HOME]],
                ["dupont hom", [HOME]],
                // Contacts found them by what Messages does not see.
                ["mairie", [WORK, HOME]],
            ])("lists for %j a suggestion an address: %j", async (query, emails) => {
                const { input } = await renderField([]);

                await typeInto(input, query);
                await pause();

                expect(suggestedEmails()).toEqual(emails.map((email) => expect.stringContaining(email)));
            });

            it("names each, and lists once an address the mailbox knows too", async () => {
                const onRecipientsNamed = vi.fn();
                const { input } = await renderField([contact(HOME, { name: "Jeannot" })], { onRecipientsNamed });

                await typeInto(input, "jean");
                await pause();

                expect(suggestedEmails()).toEqual([
                    expect.stringContaining(WORK),
                    expect.stringContaining(HOME),
                ]);
                expect(suggestedEmails().every((text) => text.includes("Jean Dupont"))).toBe(true);

                await pressKey(input, { key: "ArrowDown" });
                await pressKey(input, { key: "Enter" });

                expect(onRecipientsNamed).toHaveBeenCalledWith({ [HOME]: "Jean Dupont" });
            });
        });

        it("tells the name of the recipient picked from it", async () => {
            answerAddressBook = async () => json(200, [person(JEAN, "Jean Dupont")]);
            const onRecipientsNamed = vi.fn();
            const { input } = await renderField([], { onRecipientsNamed });

            await typeInto(input, "jean");
            await pause();
            await pressKey(input, { key: "Enter" });

            expect(onRecipientsNamed).toHaveBeenCalledWith({ [JEAN]: "Jean Dupont" });
        });

        describe("with a group", () => {
            const SERVICES: AddressBookEntry = {
                id: "services-card",
                kind: "group",
                name: "Services techniques",
                email: null,
                emails: [],
                members_count: 4,
                scope: "organization",
                photo_url: null,
            };
            const MARIE: AddressBookEntry = { ...person("", "Marie Curie"), email: null };
            const fieldRecipients = () => Array.from(
                document.querySelectorAll<HTMLInputElement>('input[type="hidden"][name="to"]')
            ).map((input) => input.value);

            beforeEach(() => {
                answerAddressBook = async () => json(200, [SERVICES]);
            });

            it("shows its avatar in a color drawn from its name, as a person's", async () => {
                const { input } = await renderField([]);

                await typeInto(input, "serv");
                await pause();

                const avatar = document.querySelector(".c__combobox__group-avatar");
                expect(avatar?.classList).toContain(getUserColor("Services techniques"));
                expect(avatar?.classList).toContain("c__avatar");
            });

            it("adds its members, not the group, leaving out those already recipients", async () => {
                answerGroupMembers = async () => json(200, {
                    group: SERVICES,
                    count: 4,
                    members: [person(JEAN, "Jean Dupont"), MARIE, person(BOB, "Bob Léger")],
                });
                const onRecipientsNamed = vi.fn();
                const { input } = await renderField([], {
                    onRecipientsNamed,
                    getRecipients: () => [BOB],
                });

                await typeInto(input, "serv");
                await pause();
                expect(suggestedEmails()).toEqual([expect.stringContaining("Services techniques")]);
                await pressKey(input, { key: "Enter" });
                await settle();

                expect(fieldRecipients()).toEqual([JEAN]);
                expect(onRecipientsNamed).toHaveBeenCalledWith({ [JEAN]: "Jean Dupont", [BOB]: "Bob Léger" });
                const notice = await textOf(addToast.mock.calls[0][0]);
                expect(notice).toContain("{{count}} members of {{group}} added.");
                expect(notice).toContain("{{count}} already among the recipients.");
                expect(notice).toContain("{{count}} without an address, not added: {{names}}.");
                expect(notice).toContain("{{count}} more not added: a message cannot have that many recipients.");
                // Read out by assistive technologies with the toast: not told twice.
                expect(Array.from(document.querySelectorAll('[role="status"]'))
                    .some((region) => region.textContent?.includes("members of {{group}} added"))).toBe(false);
            });

            it("adds its members without a toast when none is left out, telling assistive technologies", async () => {
                answerGroupMembers = async () => json(200, {
                    group: SERVICES,
                    count: 2,
                    members: [person(JEAN, "Jean Dupont"), person(BOB, "Bob Léger")],
                });
                const { input } = await renderField([], { getRecipients: () => [BOB] });

                await typeInto(input, "serv");
                await pause();
                await pressKey(input, { key: "Enter" });
                await settle();

                expect(fieldRecipients()).toEqual([JEAN]);
                expect(addToast).not.toHaveBeenCalled();
                expect(Array.from(document.querySelectorAll('[role="status"]')).map((region) => region.textContent?.trim()))
                    .toContain("{{count}} members of {{group}} added. {{count}} already among the recipients.");
            });

            it("adds an organization among its members", async () => {
                answerGroupMembers = async () => json(200, {
                    group: SERVICES,
                    count: 2,
                    members: [person(JEAN, "Jean Dupont"), organization(BOB, "Mairie de Brigny")],
                });
                const { input } = await renderField([]);

                await typeInto(input, "serv");
                await pause();
                await pressKey(input, { key: "Enter" });
                await settle();

                expect(fieldRecipients()).toEqual([JEAN, BOB]);
                expect(addToast).not.toHaveBeenCalled();
            });

            describe("while its members are on their way", () => {
                const MEMBERS = { group: SERVICES, count: 1, members: [person(JEAN, "Jean Dupont")] };
                const pendingChip = () => document.querySelector(".c__combobox__pending-chip");
                const cancelButton = () => document.querySelector<HTMLButtonElement>(
                    '.c__combobox__pending-chip button[aria-label="Stop adding the members of {{group}}"]'
                );
                const groupMemberRequests = () => fetchMock.mock.calls
                    .filter(([url]) => pathOf(url).startsWith("/api/v1.0/address-book/groups/"));
                const pickGroup = async (input: HTMLInputElement) => {
                    await typeInto(input, "serv");
                    await pause();
                    await pressKey(input, { key: "Enter" });
                    await settle();
                };

                it("shows nothing for members coming at once", async () => {
                    answerGroupMembers = async () => json(200, MEMBERS);
                    const { input } = await renderField([]);

                    await pickGroup(input);
                    await wait(350);

                    expect(pendingChip()).toBeNull();
                    expect(fieldRecipients()).toEqual([JEAN]);
                });

                it("shows the group until they come, the message waiting for them", async () => {
                    const members = holdGroupMembers();
                    const onGroupMembersPendingChange = vi.fn();
                    const { input } = await renderField([], { onGroupMembersPendingChange });

                    await pickGroup(input);

                    expect(onGroupMembersPendingChange).toHaveBeenLastCalledWith(true);
                    expect(pendingChip()).toBeNull();

                    await wait(350);

                    expect(pendingChip()?.textContent).toContain("Services techniques");
                    expect(Array.from(document.querySelectorAll('[role="status"]')).map((region) => region.textContent))
                        .toContain("Adding the members of {{group}}…");
                    expect(fieldRecipients()).toEqual([]);

                    await members.release(json(200, MEMBERS));

                    expect(pendingChip()).toBeNull();
                    expect(fieldRecipients()).toEqual([JEAN]);
                    expect(onGroupMembersPendingChange).toHaveBeenLastCalledWith(false);
                });

                it("adds none once the user gives them up", async () => {
                    const members = holdGroupMembers();
                    const onGroupMembersPendingChange = vi.fn();
                    const { input } = await renderField([], { onGroupMembersPendingChange });

                    await pickGroup(input);
                    await wait(350);
                    await act(async () => {
                        cancelButton()!.click();
                    });
                    await settle();

                    expect(members.signals.every((signal) => signal.aborted)).toBe(true);
                    expect(pendingChip()).toBeNull();
                    expect(fieldRecipients()).toEqual([]);
                    expect(addToast).not.toHaveBeenCalled();
                    expect(onGroupMembersPendingChange).toHaveBeenLastCalledWith(false);
                    expect(document.activeElement).toBe(input);
                });

                it("fetches them once, the group picked again meanwhile", async () => {
                    holdGroupMembers();
                    const { input } = await renderField([]);

                    await pickGroup(input);
                    await pickGroup(input);

                    expect(groupMemberRequests()).toHaveLength(1);
                });

                it("drops the group when they cannot be fetched", async () => {
                    const members = holdGroupMembers();
                    const { input } = await renderField([]);

                    await pickGroup(input);
                    await wait(350);
                    await members.release(json(503, {}));

                    expect(pendingChip()).toBeNull();
                    expect(await textOf(addToast.mock.calls[0][0])).toContain(
                        "The members of {{group}} could not be fetched."
                    );
                });

                it("gives them up once the field goes away", async () => {
                    const members = holdGroupMembers();
                    const { input } = await renderField([]);

                    await pickGroup(input);
                    const { root, container } = mounted.pop()!;
                    act(() => root.unmount());
                    container.remove();
                    await settle();

                    expect(members.signals.every((signal) => signal.aborted)).toBe(true);
                    expect(addToast).not.toHaveBeenCalled();
                });
            });

            it("adds nothing when its members cannot be fetched", async () => {
                const { input } = await renderField([]);

                await typeInto(input, "serv");
                await pause();
                await pressKey(input, { key: "Enter" });
                await settle();

                expect(fieldRecipients()).toEqual([]);
                expect(await textOf(addToast.mock.calls[0][0])).toContain(
                    "The members of {{group}} could not be fetched."
                );
            });
        });

        it("offers no hiding for a correspondent it holds", async () => {
            answerAddressBook = async () => json(200, [person(BOB, "Bob Léger")]);
            const { input } = await renderField([contact(BOB)]);

            await typeInto(input, "bob");
            await pause();
            await toggleHighlighted(input);
            await settle();

            expect(confirmationModal).not.toHaveBeenCalled();
            expect(patches()).toEqual([]);
        });
    });
});

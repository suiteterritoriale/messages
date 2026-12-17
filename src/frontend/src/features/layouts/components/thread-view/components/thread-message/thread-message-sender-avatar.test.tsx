import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { AddressBookEntry } from "@/features/api/gen";
import { ThreadMessageSenderAvatar } from "./thread-message-sender-avatar";

let contactsEnabled = true;
vi.mock("@/features/providers/config", () => ({
    useConfig: () => ({ CONTACTS_ENABLED: contactsEnabled }),
}));

const PHOTO = "https://contacts.example/external_api/v1.0/photos/signed-token/";
const JEAN = { name: "Jean Dupont", email: "jean.dupont@brigny.example" };
const JEAN_CONTACT: AddressBookEntry = {
    id: "11111111-1111-1111-1111-111111111111",
    kind: "individual",
    name: "Jean Dupont",
    email: JEAN.email,
    emails: [JEAN.email],
    members_count: null,
    scope: "personal",
    photo_url: PHOTO,
};

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
});
let answerLookup = async (): Promise<Response> => json(200, { contact: JEAN_CONTACT });
const fetchMock = vi.fn<(url: string) => Promise<Response>>(async () => answerLookup());

describe("ThreadMessageSenderAvatar", () => {
    let container: HTMLElement;
    let root: Root;

    const render = async (avatars: { withPhoto: boolean }[]) => {
        const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
        await act(async () => {
            root.render(
                <QueryClientProvider client={queryClient}>
                    {avatars.map(({ withPhoto }, index) => (
                        <ThreadMessageSenderAvatar key={index} sender={JEAN} withPhoto={withPhoto} />
                    ))}
                </QueryClientProvider>
            );
        });
        await act(async () => {
            await new Promise((resolve) => setTimeout(resolve, 10));
        });
    };
    const photos = () => Array.from(container.querySelectorAll(".contact-avatar__photo"))
        .map((photo) => photo.getAttribute("src"));
    const initials = () => Array.from(container.querySelectorAll(".c__avatar__initials"))
        .map((node) => node.textContent);

    beforeEach(() => {
        vi.stubGlobal("fetch", fetchMock);
        contactsEnabled = true;
        answerLookup = async () => json(200, { contact: JEAN_CONTACT });
        container = document.createElement("div");
        document.body.appendChild(container);
        root = createRoot(container);
    });

    afterEach(() => {
        act(() => root.unmount());
        container.remove();
        vi.clearAllMocks();
        vi.unstubAllGlobals();
    });

    it("shows the photo of the contact holding the address of the sender", async () => {
        await render([{ withPhoto: true }]);

        expect(photos()).toEqual([PHOTO]);
        expect(initials()).toEqual(["JD"]);
        expect(String(fetchMock.mock.calls[0]?.[0])).toContain(`email=${encodeURIComponent(JEAN.email)}`);
    });

    it("looks the address up once for all the messages of the sender", async () => {
        await render([{ withPhoto: true }, { withPhoto: true }, { withPhoto: true }]);

        expect(photos()).toEqual([PHOTO, PHOTO, PHOTO]);
        expect(fetchMock).toHaveBeenCalledTimes(1);
    });

    it("keeps the initials of a sender the address book does not hold", async () => {
        answerLookup = async () => json(200, { contact: null });
        await render([{ withPhoto: true }]);

        expect(photos()).toEqual([]);
        expect(initials()).toEqual(["JD"]);
    });

    it("keeps the initials while the address book is unavailable", async () => {
        answerLookup = async () => json(503, { detail: "The address book is unavailable." });
        await render([{ withPhoto: true }]);

        expect(photos()).toEqual([]);
        expect(initials()).toEqual(["JD"]);
    });

    it("does not look the address book up when no photo is wanted", async () => {
        await render([{ withPhoto: false }]);

        expect(fetchMock).not.toHaveBeenCalled();
        expect(photos()).toEqual([]);
        expect(initials()).toEqual(["JD"]);
    });

    it("does not look the address book up when Contacts is off", async () => {
        contactsEnabled = false;
        await render([{ withPhoto: true }]);

        expect(fetchMock).not.toHaveBeenCalled();
        expect(photos()).toEqual([]);
    });
});

import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { ContactAvatar } from "./index";

const PHOTO = "https://contacts.example/external_api/v1.0/photos/signed-token/";
const SIGNED_AGAIN = "https://contacts.example/external_api/v1.0/photos/signed-again/";

describe("ContactAvatar", () => {
    let container: HTMLElement;
    let root: Root;

    const render = (photoUrl?: string | null) => act(() => {
        root.render(<ContactAvatar fullName="Jean Dupont" photoUrl={photoUrl} size="large" />);
    });
    const photo = () => container.querySelector<HTMLImageElement>(".contact-avatar__photo");
    const initials = () => container.querySelector(".c__avatar__initials")?.textContent;
    const settle = (event: "load" | "error") => act(() => {
        photo()!.dispatchEvent(new Event(event));
    });

    beforeEach(() => {
        container = document.createElement("div");
        document.body.appendChild(container);
        root = createRoot(container);
    });

    afterEach(() => {
        act(() => root.unmount());
        container.remove();
    });

    it("shows the initials alone without a photo", async () => {
        await render(null);

        expect(initials()).toBe("JD");
        expect(photo()).toBeNull();
    });

    it("shows the photo over the initials, not telling the page it is shown on", async () => {
        await render(PHOTO);

        expect(initials()).toBe("JD");
        expect(photo()?.getAttribute("src")).toBe(PHOTO);
        expect(photo()?.getAttribute("referrerpolicy")).toBe("no-referrer");
        expect(photo()?.getAttribute("alt")).toBe("");
        expect(photo()?.classList).not.toContain("contact-avatar__photo--loaded");
    });

    it("hides the initials behind the photo once it loads", async () => {
        await render(PHOTO);
        await settle("load");

        expect(photo()?.classList).toContain("contact-avatar__photo--loaded");
    });

    it("shows a photo known from the start at once", async () => {
        await render(PHOTO);

        expect(photo()?.classList).not.toContain("contact-avatar__photo--fade-in");
        expect(photo()?.classList).not.toContain("contact-avatar__photo--hidden");
    });

    it("fades in a photo it waits for, once loaded", async () => {
        await render(null);
        await render(PHOTO);

        expect(photo()?.classList).toContain("contact-avatar__photo--fade-in");
        expect(photo()?.classList).toContain("contact-avatar__photo--hidden");

        await settle("load");

        expect(photo()?.classList).not.toContain("contact-avatar__photo--hidden");
    });

    it("does not fade the photo again once Contacts signs it again", async () => {
        await render(null);
        await render(PHOTO);
        await settle("load");
        await render(SIGNED_AGAIN);

        expect(photo()?.classList).not.toContain("contact-avatar__photo--hidden");
    });

    it("keeps the initials when the photo cannot load, such as once its URL expired", async () => {
        await render(PHOTO);
        await settle("error");

        expect(photo()).toBeNull();
        expect(initials()).toBe("JD");
    });

    it("tries the photo again under the URL Contacts signs again", async () => {
        await render(PHOTO);
        await settle("error");
        await render(SIGNED_AGAIN);

        expect(photo()?.getAttribute("src")).toBe(SIGNED_AGAIN);
    });
});

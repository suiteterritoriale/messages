import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { CunninghamProvider } from "@gouvfr-lasuite/ui-components";
import { AdminTabsMenu, type AdminTabsMenuItem } from ".";

vi.mock("@/features/ui/components/icon", () => ({
    Icon: ({ name, className }: { name?: string; className?: string }) => (
        <span data-icon={name} className={className} />
    ),
}));

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const trigger = () => document.querySelector<HTMLButtonElement>(".admin-tabs-menu__trigger")!;

const menuItems = () => Array.from(document.querySelectorAll<HTMLElement>(".c__dropdown-menu-item"));

const press = (element: HTMLElement) => {
    const fire = (type: string) =>
        element.dispatchEvent(
            new MouseEvent(type, { bubbles: true, cancelable: true, button: 0, detail: 1 }),
        );
    act(() => {
        fire("mousedown");
        fire("mouseup");
        fire("click");
    });
};

describe("AdminTabsMenu", () => {
    let container: HTMLDivElement;
    let root: Root;
    let items: AdminTabsMenuItem[];

    beforeEach(() => {
        // jsdom lacks CSS.escape, used by react-aria to scroll to the checked item.
        vi.stubGlobal("CSS", { escape: (value: string) => value });
        items = [
            { id: "addresses", label: "Addresses", subText: "3 addresses", icon: "inbox", isCurrent: false, onSelect: vi.fn() },
            { id: "dns", label: "DNS", icon: "dns", isCurrent: true, onSelect: vi.fn() },
        ];
        container = document.createElement("div");
        document.body.appendChild(container);
        root = createRoot(container);
        act(() => {
            root.render(
                <CunninghamProvider>
                    <AdminTabsMenu items={items} adornment={<span className="alert">1</span>} />
                </CunninghamProvider>,
            );
        });
    });

    afterEach(() => {
        act(() => root.unmount());
        container.remove();
        vi.unstubAllGlobals();
    });

    it("shows the current tab, and what goes with it, in its trigger", () => {
        expect(trigger().textContent).toContain("DNS");
        expect(trigger().querySelector(".alert")).not.toBeNull();
        expect(trigger().getAttribute("aria-expanded")).toBe("false");
    });

    it("lists the tabs, the current one checked, in a popover the width styles find", () => {
        press(trigger());

        expect(trigger().getAttribute("aria-expanded")).toBe("true");
        expect(menuItems().map((item) => item.textContent)).toEqual(["Addresses3 addresses", "DNS"]);
        const checked = menuItems().filter((item) => item.querySelector(".c__dropdown-menu-item__check"));
        expect(checked.map((item) => item.textContent)).toEqual(["DNS"]);
        // The styles spanning the menu across the screen select its popover by this class.
        expect(document.querySelector(".react-aria-Popover .admin-tabs-menu__icon")).not.toBeNull();
    });

    it("goes to the tab picked", () => {
        press(trigger());
        press(menuItems()[0]);

        expect(items[0].onSelect).toHaveBeenCalledOnce();
        expect(items[1].onSelect).not.toHaveBeenCalled();
    });
});

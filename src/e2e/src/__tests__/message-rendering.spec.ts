import test, { expect, Page } from "@playwright/test";
import { signInKeycloakIfNeeded } from "../utils-test";

/**
 * What the message frame shows of an HTML body: the nodes the sanitizer
 * checked, unquoted and linkified. Seeded by `e2e_demo`
 * (`_create_inbox_rendered_thread`).
 */

const openThread = async (page: Page, subject: string) => {
  await page.getByRole("option", { name: subject }).first().click();
  await page.getByRole("heading", { name: subject, level: 2 }).waitFor({ state: "visible" });
};

test.describe("Message rendering", () => {
  test.beforeEach(async ({ page, browserName }) => {
    await signInKeycloakIfNeeded({ page, username: `user.e2e.${browserName}` });
    await page.waitForLoadState("networkidle");
    await openThread(page, "Rendered HTML thread");
  });

  test("should show the tree the sanitizer checked, once", async ({ page }) => {
    const body = page.locator("iframe.thread-message__body").last().contentFrame();
    await expect(body.getByText("Cell text")).toHaveCount(1);
    // Parsed again from HTML, the p would end before the table.
    await expect(body.locator("#quirks > table")).toHaveCount(1);
    await expect(body.locator("img")).toHaveCount(1);
    await expect(body.locator("img[onerror]")).toHaveCount(0);
  });

  test("should link a bare URL", async ({ page }) => {
    const body = page.locator("iframe.thread-message__body").last().contentFrame();
    const link = body.getByRole("link", { name: "https://rendered.example/page" });
    await expect(link).toHaveAttribute("href", "https://rendered.example/page");
    await expect(link).toHaveAttribute("target", "_blank");
    await expect(link).toHaveAttribute("rel", "noopener noreferrer");
  });

  test("should fold the quote", async ({ page }) => {
    const body = page.locator("iframe.thread-message__body").last().contentFrame();
    const quote = body.locator("details.email-quoted-content");
    await expect(quote).toContainText("Quoted reply");
    await expect(quote).not.toHaveAttribute("open");
    await expect(body.getByText("Quoted reply")).toBeHidden();
  });

  test("should drop the viewport heights of the message", async ({ page }) => {
    const body = page.locator("iframe.thread-message__body").last().contentFrame();
    await expect(body.getByText("Tall block")).toBeVisible();
    await expect(body.locator("#tall")).not.toHaveAttribute("style", /vh/);
  });
});

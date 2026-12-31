import test, { expect, Page } from "@playwright/test";
import { signInKeycloakIfNeeded } from "../utils-test";

/**
 * Parts the server withholds, because they could not be read as the spam
 * filter read them, are announced instead of shown blank. Seeded by
 * `e2e_demo` (`_create_inbox_withheld_threads`).
 */

const BANNER = "Part of this message could not be read safely: it may be missing or garbled.";
const BODY_NOTICE = "This part of the message is not displayed: it could not be read safely.";
const ATTACHMENT_NOTICE = "Not available: this file could not be read safely.";

const openThread = async (page: Page, subject: string) => {
  await page.getByRole("option", { name: subject }).first().click();
  await page.getByRole("heading", { name: subject, level: 2 }).waitFor({ state: "visible" });
};

test.describe("Withheld message parts", () => {
  test.beforeEach(async ({ page, browserName }) => {
    await signInKeycloakIfNeeded({ page, username: `user.e2e.${browserName}` });
    await page.waitForLoadState("networkidle");
  });

  test("should announce a withheld HTML part and withheld attachments", async ({ page }) => {
    await openThread(page, "Withheld parts thread");

    await expect(page.getByText(BANNER)).toBeVisible();

    const body = page.locator("iframe").last().contentFrame();
    await expect(body.getByText("Visible text")).toBeVisible();
    await expect(body.getByText(BODY_NOTICE)).toBeVisible();

    const card = (name: string) => page.locator(".attachment-item", { hasText: name });

    // The readable attachment is untouched.
    await expect(card("readable.pdf").getByRole("link", { name: "Download" })).toBeVisible();
    await expect(card("readable.pdf").getByText(ATTACHMENT_NOTICE)).toHaveCount(0);

    // Withheld ones cannot be downloaded nor previewed. The invite is listed
    // with them instead of failing to load in the invite widget.
    for (const name of ["withheld.pdf", "invite.ics"]) {
      await expect(card(name).getByText(ATTACHMENT_NOTICE)).toBeVisible();
      await expect(card(name).getByRole("link", { name: "Download" })).toHaveCount(0);
      await expect(page.getByRole("button", { name: `Preview ${name}` })).toHaveCount(0);
    }
    await expect(page.locator(".calendar-invite")).toHaveCount(0);
  });

  test("should not forward withheld attachments", async ({ page }) => {
    await openThread(page, "Withheld parts thread");
    await page.getByRole("button", { name: "Forward", exact: true }).last().click();

    const form = page.locator(".message-form");
    await expect(form.getByText("2 attachments could not be read safely and are not forwarded.")).toBeVisible();
    await expect(form.locator(".attachment-item", { hasText: "readable.pdf" })).toBeVisible();
    for (const name of ["withheld.pdf", "invite.ics"]) {
      await expect(form.locator(".attachment-item", { hasText: name })).toHaveCount(0);
    }
  });

  test("should announce a withheld part among plain text parts", async ({ page }) => {
    await openThread(page, "Withheld plain text thread");

    await expect(page.getByText(BANNER)).toBeVisible();

    const body = page.locator("iframe").last().contentFrame();
    await expect(body.getByText("Visible text")).toBeVisible();
    await expect(body.getByText(BODY_NOTICE)).toBeVisible();
  });
});

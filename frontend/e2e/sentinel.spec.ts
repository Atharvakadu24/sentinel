import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { expect, test, type Page } from "@playwright/test";

const SYNTHETIC_SECRET = "ghp_" + "9X8Y7Z6W5V4U3T2S1R0Q9P8O7N6M5L4K3J2I";
const SCREENSHOTS_DIR = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../../docs/screenshots"
);

async function assertNoHorizontalOverflow(page: Page): Promise<void> {
  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth > window.innerWidth
  );
  expect(overflow).toBe(false);
}

test("complete browser user journey, screenshots, and responsive validation", async ({
  page,
}) => {
  fs.mkdirSync(SCREENSHOTS_DIR, { recursive: true });
  await page.setViewportSize({ width: 1280, height: 800 });

  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
  const serverErrors: string[] = [];

  page.on("console", (msg) => {
    if (msg.type() === "error") {
      consoleErrors.push(msg.text());
    }
  });
  page.on("pageerror", (err) => {
    pageErrors.push(err.message);
  });
  page.on("response", async (resp) => {
    if (resp.status() >= 500) {
      let body = "";
      try {
        body = await resp.text();
      } catch {
        // ignore
      }
      serverErrors.push(`${resp.status()} ${resp.url()} ${body}`);
    }
  });

  // 1. Unauthenticated access redirects to /login
  await page.goto("/");
  await expect(page).toHaveURL(/\/login$/);
  await expect(page.getByText("Sign in to Sentinel")).toBeVisible();
  await assertNoHorizontalOverflow(page);
  await page.screenshot({ path: path.join(SCREENSHOTS_DIR, "login.png") });

  // 2. GitHub OAuth flow via local test double -> HttpOnly cookie -> Dashboard
  await page.getByRole("button", { name: /Continue with GitHub/i }).click();
  await expect(page).toHaveURL(/\/$/, { timeout: 15_000 });
  await expect(page.getByRole("heading", { name: "Security Overview" })).toBeVisible();

  const localStorageKeys = await page.evaluate(() => Object.keys(window.localStorage));
  expect(localStorageKeys).toEqual([]);

  // 3. Install GitHub App, connect repo, and inspect Pull Requests + filtering
  await page.getByRole("link", { name: "Repositories", exact: true }).click();
  await expect(page).toHaveURL(/\/projects$/);
  await expect(page.getByRole("heading", { name: "Repositories" })).toBeVisible();
  await expect(page.getByText("Loading repositories...")).toBeHidden({ timeout: 15_000 });
  await assertNoHorizontalOverflow(page);
  await page.screenshot({ path: path.join(SCREENSHOTS_DIR, "repositories.png") });

  const callbackPromise = page.waitForResponse(
    (r) => r.url().includes("/integrations/github/callback") && r.status() === 200
  );
  await page.getByRole("button", { name: /Install GitHub App/i }).click();
  await callbackPromise;
  await expect(page).toHaveURL(/\/projects$/);
  await expect(page.getByRole("button", { name: /playwright-user/i })).toBeVisible();

  await page.getByRole("button", { name: /playwright-user/i }).click();
  await expect(page.getByText("playwright-user/staging-demo-repo")).toBeVisible({
    timeout: 15_000,
  });
  await expect(page.getByRole("button", { name: /Connect|Open Project/i })).toBeVisible({
    timeout: 15_000,
  });
  const connectBtn = page.getByRole("button", { name: "Connect" });
  if (await connectBtn.isVisible()) {
    await connectBtn.click();
  }
  await expect(page.getByRole("button", { name: "Open Project" })).toBeVisible({
    timeout: 15_000,
  });

  await page.getByRole("button", { name: "Open Project" }).click();
  await expect(page.getByRole("heading", { name: "staging-demo-repo" })).toBeVisible();
  await assertNoHorizontalOverflow(page);
  await page.screenshot({ path: path.join(SCREENSHOTS_DIR, "project-detail.png") });

  // Pull Requests tab + state filtering
  await page.getByRole("button", { name: "Pull Requests" }).click();
  await expect(page.getByText("Harden session cookie")).toBeVisible({ timeout: 15_000 });
  await page.screenshot({ path: path.join(SCREENSHOTS_DIR, "pull-requests.png") });
  await page.getByRole("button", { name: "Closed", exact: true }).click();
  await expect(page.getByText("Old closed PR")).toBeVisible({ timeout: 15_000 });
  await page.getByRole("button", { name: "Open", exact: true }).click();
  await expect(page.getByText("Harden session cookie")).toBeVisible({ timeout: 15_000 });

  // 4. Create manual project and run real Docker scan (Semgrep + Gitleaks)
  await page.getByRole("link", { name: "Repositories", exact: true }).click();
  await page.getByRole("button", { name: /New Manual Project/i }).click();
  await page.getByLabel("Project Name").fill(`e2e-proj-${Date.now()}`);
  await page.getByRole("button", { name: "Create", exact: true }).click();

  const manualCard = page.locator("a", { hasText: "e2e-proj-" }).first();
  await expect(manualCard).toBeVisible();
  await manualCard.click();

  await page.getByRole("button", { name: "Run Manual Scan" }).click();
  await page.getByLabel("Relative File Path").fill("app/secrets_and_eval.py");
  await page
    .getByLabel("Source Content")
    .fill(
      `import hashlib\nGITHUB_TOKEN = "${SYNTHETIC_SECRET}"\ndef run(x: str) -> object:\n    return eval(x), hashlib.md5(x.encode()).hexdigest()\n`
    );
  await page.getByRole("button", { name: /Enqueue Scan/i }).click();

  // 5. ScanDetailPage polls until JobWorker finishes real Docker Semgrep + Gitleaks
  await expect(page).toHaveURL(/\/scans\/[0-9a-f-]+$/);
  await expect(page.getByText("succeeded", { exact: true })).toBeVisible({ timeout: 60_000 });
  await expect(page.getByText("Scan Findings")).toBeVisible();
  const firstFindingLink = page.locator('a[href^="/findings/"]').first();
  await expect(firstFindingLink).toBeVisible({ timeout: 10_000 });

  const pageText = await page.locator("body").innerText();
  expect(pageText).not.toContain(SYNTHETIC_SECRET);
  await assertNoHorizontalOverflow(page);
  await page.screenshot({ path: path.join(SCREENSHOTS_DIR, "scan-detail.png") });

  // 6. Open a finding -> test reason validation -> transition status -> verify history
  await firstFindingLink.click();
  await expect(page).toHaveURL(/\/findings\/[0-9a-f-]+$/);
  await expect(page.getByText("Code Evidence")).toBeVisible();

  await page.getByLabel(/Reason/i).fill("no");
  await page.getByRole("button", { name: /Apply Status/i }).click();
  await expect(
    page.getByText(/Please provide a reason of at least 3 characters/i)
  ).toBeVisible();

  await page.getByLabel(/Reason/i).fill("Accepted during Playwright E2E");
  await page.getByRole("button", { name: /Apply Status/i }).click();
  await expect(
    page.getByRole("main").getByText('Updated status to "accepted".')
  ).toBeVisible();
  await expect(page.getByText("Accepted during Playwright E2E")).toBeVisible();
  await expect(page.locator("[data-sonner-toast]")).toHaveCount(0, { timeout: 6_000 });
  await assertNoHorizontalOverflow(page);
  await page.screenshot({ path: path.join(SCREENSHOTS_DIR, "finding-detail.png") });

  // 7. Scans page, Dashboard, and mobile responsive navigation screenshots (toast-free)
  await page.getByRole("link", { name: "Scans", exact: true }).click();
  await expect(page).toHaveURL(/\/scans$/);
  await expect(page.getByRole("heading", { name: "Scans" })).toBeVisible();
  await expect(page.locator("table")).toBeVisible();
  await assertNoHorizontalOverflow(page);
  await page.screenshot({ path: path.join(SCREENSHOTS_DIR, "scans.png") });

  await page.getByRole("link", { name: "Dashboard", exact: true }).click();
  await expect(page).toHaveURL(/\/$/);
  await expect(page.getByText("Recent Security Activity")).toBeVisible();
  await expect(page.locator("[data-sonner-toast]")).toHaveCount(0, { timeout: 6_000 });
  await assertNoHorizontalOverflow(page);
  await page.screenshot({ path: path.join(SCREENSHOTS_DIR, "dashboard.png") });

  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole("button", { name: "Open navigation" }).click();
  await expect(page.getByRole("button", { name: "Close navigation" })).toBeVisible();
  await page.waitForTimeout(250);
  await assertNoHorizontalOverflow(page);
  await page.screenshot({ path: path.join(SCREENSHOTS_DIR, "mobile-nav.png") });
  await page.getByRole("button", { name: "Close navigation" }).click();

  // 8. Settings (1440px Dark), Paper Light suite (1440px & 390px) + Logout
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await expect(page).toHaveURL(/\/settings$/);
  await expect(page.getByText("Account & Sessions")).toBeVisible();
  await assertNoHorizontalOverflow(page);
  await page.screenshot({ path: path.join(SCREENSHOTS_DIR, "settings.png") });

  await page.getByRole("radio", { name: /Paper Light/i }).click();
  await expect(page.locator("html")).toHaveClass(/light/);
  await assertNoHorizontalOverflow(page);
  await page.screenshot({ path: path.join(SCREENSHOTS_DIR, "settings-light.png") });

  await page.getByRole("link", { name: "Dashboard", exact: true }).click();
  await expect(page).toHaveURL(/\/$/);
  await expect(page.getByRole("heading", { name: "Security Overview" })).toBeVisible();
  await assertNoHorizontalOverflow(page);
  await page.screenshot({ path: path.join(SCREENSHOTS_DIR, "dashboard-light.png") });

  await page.setViewportSize({ width: 390, height: 844 });
  await assertNoHorizontalOverflow(page);
  await page.screenshot({ path: path.join(SCREENSHOTS_DIR, "dashboard-light-mobile.png") });

  await page.setViewportSize({ width: 1440, height: 900 });
  await page.getByRole("link", { name: "Repositories", exact: true }).click();
  await expect(page).toHaveURL(/\/projects$/);
  await expect(page.getByRole("heading", { name: "Repositories" })).toBeVisible();
  await expect(page.getByText("Loading repositories...")).toBeHidden({ timeout: 15_000 });
  await assertNoHorizontalOverflow(page);
  await page.screenshot({ path: path.join(SCREENSHOTS_DIR, "repositories-light.png") });

  await page.locator("a", { hasText: "staging-demo-repo" }).first().click();
  await page.getByRole("button", { name: "Pull Requests" }).click();
  await expect(page.getByText("Harden session cookie")).toBeVisible({ timeout: 15_000 });
  await assertNoHorizontalOverflow(page);
  await page.screenshot({ path: path.join(SCREENSHOTS_DIR, "pull-requests-light.png") });

  await page.getByRole("link", { name: "Scans", exact: true }).click();
  await expect(page).toHaveURL(/\/scans$/);
  await expect(page.locator("table")).toBeVisible();
  await assertNoHorizontalOverflow(page);
  await page.screenshot({ path: path.join(SCREENSHOTS_DIR, "scans-light.png") });

  await page.locator("tbody tr").first().click();
  await expect(page).toHaveURL(/\/scans\/[0-9a-f-]+$/);
  await expect(page.getByText("Scan Findings")).toBeVisible();
  await assertNoHorizontalOverflow(page);
  await page.screenshot({ path: path.join(SCREENSHOTS_DIR, "scan-detail-light.png") });

  await page.locator('a[href^="/findings/"]').first().click();
  await expect(page).toHaveURL(/\/findings\/[0-9a-f-]+$/);
  await expect(page.getByText("Code Evidence")).toBeVisible();
  await assertNoHorizontalOverflow(page);
  await page.screenshot({ path: path.join(SCREENSHOTS_DIR, "finding-detail-light.png") });

  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await page.getByRole("button", { name: /Log out current session/i }).click();
  await expect(page).toHaveURL(/\/login$/);
  await expect(page.getByText("Sign in to Sentinel")).toBeVisible();
  await assertNoHorizontalOverflow(page);
  await page.screenshot({ path: path.join(SCREENSHOTS_DIR, "login-light.png") });

  await page.goto("/projects");
  await expect(page).toHaveURL(/\/login$/);

  const unexpectedConsoleErrors = consoleErrors.filter(
    (msg) => !msg.includes("401 (Unauthorized)")
  );
  expect(unexpectedConsoleErrors).toEqual([]);
  expect(pageErrors).toEqual([]);
  expect(serverErrors).toEqual([]);
});

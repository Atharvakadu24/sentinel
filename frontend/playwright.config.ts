import fs from "fs";
import path from "path";
import { defineConfig } from "@playwright/test";

function findCachedChromiumExecutable(): string | undefined {
  const localAppData = process.env.LOCALAPPDATA;
  if (!localAppData) return undefined;
  const msPlaywrightDir = path.join(localAppData, "ms-playwright");
  if (!fs.existsSync(msPlaywrightDir)) return undefined;
  const dirs = fs
    .readdirSync(msPlaywrightDir)
    .filter((d) => d.startsWith("chromium-"))
    .sort()
    .reverse();
  for (const dir of dirs) {
    const candidate = path.join(msPlaywrightDir, dir, "chrome-win64", "chrome.exe");
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return undefined;
}

export default defineConfig({
  testDir: "./e2e",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 120_000,
  use: {
    baseURL: "http://127.0.0.1:5173",
    headless: true,
    launchOptions: {
      executablePath: findCachedChromiumExecutable(),
    },
    trace: "retain-on-failure",
  },
  webServer: [
    {
      command: "..\\backend\\.venv\\Scripts\\python.exe e2e/staging_server.py",
      url: "http://127.0.0.1:8000/healthz",
      reuseExistingServer: false,
      timeout: 30_000,
    },
    {
      command: "npm.cmd run dev -- --host 127.0.0.1 --port 5173",
      url: "http://127.0.0.1:5173/login",
      reuseExistingServer: false,
      timeout: 30_000,
    },
  ],
});

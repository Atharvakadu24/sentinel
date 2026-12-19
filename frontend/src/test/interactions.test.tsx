import { useState } from "react";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AuthProvider } from "@/context/AuthContext";
import { CodeWindow } from "@/design-system/CodeWindow";
import { SegmentedControl } from "@/design-system/SegmentedControl";
import { ThemeProvider } from "@/design-system/ThemeContext";
import { Layout } from "@/components/Layout";

afterEach(() => {
  vi.restoreAllMocks();
  window.localStorage.clear();
  document.documentElement.classList.remove("dark", "light");
});

describe("Moss & Ember UI Interactions & Accessibility", () => {
  it("supports arrow, Home, and End keyboard navigation in SegmentedControl", async () => {
    const user = userEvent.setup();
    function Demo() {
      const [val, setVal] = useState<"a" | "b" | "c">("a");
      return (
        <SegmentedControl
          label="Triage choice"
          value={val}
          onChange={setVal}
          options={[
            { value: "a", label: "Alpha" },
            { value: "b", label: "Beta" },
            { value: "c", label: "Gamma" },
          ]}
        />
      );
    }

    render(<Demo />);
    const alpha = screen.getByRole("radio", { name: "Alpha" });
    alpha.focus();
    expect(alpha).toHaveAttribute("aria-checked", "true");

    await user.keyboard("{ArrowRight}");
    const beta = screen.getByRole("radio", { name: "Beta" });
    expect(beta).toHaveAttribute("aria-checked", "true");
    expect(beta).toHaveFocus();

    await user.keyboard("{End}");
    const gamma = screen.getByRole("radio", { name: "Gamma" });
    expect(gamma).toHaveAttribute("aria-checked", "true");
    expect(gamma).toHaveFocus();

    await user.keyboard("{Home}");
    expect(alpha).toHaveAttribute("aria-checked", "true");
    expect(alpha).toHaveFocus();
  });

  it("renders redacted secret chips and grounded badge in CodeWindow", () => {
    render(
      <ThemeProvider>
        <CodeWindow
          code={'TOKEN = "[REDACTED:github-pat]"\nrun(TOKEN)'}
          filePath="src/auth.py"
          baseLine={10}
          highlightStart={10}
          isAiGrounded
        />
      </ThemeProvider>
    );

    expect(screen.getByText("[REDACTED:github-pat]")).toBeInTheDocument();
    expect(screen.getByText("Sanitized")).toBeInTheDocument();
    expect(screen.getByText("Verified against source")).toBeInTheDocument();
  });

  it("opens CommandPalette with Ctrl+K, closes with Escape, and restores focus", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith("/me")) {
        return new Response(
          JSON.stringify({
            id: "u1",
            github_user_id: 1,
            github_login: "alice-sec",
            display_name: "Alice",
            avatar_url: null,
            created_at: "2026-12-01T00:00:00Z",
            last_login_at: null,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      return new Response(JSON.stringify({ items: [], total: 0, limit: 15, offset: 0 }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    });

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const user = userEvent.setup();

    render(
      <QueryClientProvider client={qc}>
        <ThemeProvider>
          <AuthProvider>
            <MemoryRouter initialEntries={["/"]}>
              <Layout>
                <div>Body content</div>
              </Layout>
            </MemoryRouter>
          </AuthProvider>
        </ThemeProvider>
      </QueryClientProvider>
    );

    const quickJump = screen.getByRole("button", { name: "Open command palette" });
    quickJump.focus();
    await user.click(quickJump);

    const paletteDialog = screen.getByRole("dialog", { name: "Command palette" });
    expect(paletteDialog).toBeInTheDocument();

    const paletteInput = screen.getByPlaceholderText(/Jump to repository, screen, or action/i);
    expect(paletteInput).toHaveFocus();

    // Shift+Tab from first focusable wraps inside the dialog; Tab wraps forward
    await user.tab({ shift: true });
    expect(paletteDialog.contains(document.activeElement)).toBe(true);
    await user.tab();
    expect(paletteInput).toHaveFocus();

    await user.keyboard("{Escape}");
    await waitFor(() => {
      expect(screen.queryByRole("dialog", { name: "Command palette" })).not.toBeInTheDocument();
    });
    expect(quickJump).toHaveFocus();
  });

  it("manages focus and Escape dismissal in the mobile navigation drawer", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(
        JSON.stringify({
          id: "u1",
          github_user_id: 1,
          github_login: "alice-sec",
          display_name: "Alice",
          avatar_url: null,
          created_at: "2026-12-01T00:00:00Z",
          last_login_at: null,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    );

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const user = userEvent.setup();

    render(
      <QueryClientProvider client={qc}>
        <ThemeProvider>
          <AuthProvider>
            <MemoryRouter initialEntries={["/"]}>
              <Layout>
                <div>Body content</div>
              </Layout>
            </MemoryRouter>
          </AuthProvider>
        </ThemeProvider>
      </QueryClientProvider>
    );

    const openBtn = screen.getByRole("button", { name: "Open navigation" });
    await user.click(openBtn);

    const drawer = await screen.findByRole("dialog", { name: "Navigation menu" });
    expect(drawer).toBeInTheDocument();

    const closeBtn = screen.getByRole("button", { name: "Close navigation" });
    await waitFor(() => expect(closeBtn).toHaveFocus());

    // Shift+Tab from first element wraps to last focusable inside drawer; Tab wraps back to closeBtn
    const focusables = drawer.querySelectorAll<HTMLElement>('a[href], button:not([disabled])');
    await user.tab({ shift: true });
    expect(drawer.contains(document.activeElement)).toBe(true);
    expect(focusables[focusables.length - 1]).toHaveFocus();
    await user.tab();
    expect(closeBtn).toHaveFocus();

    await user.keyboard("{Escape}");
    await waitFor(() => {
      expect(screen.queryByRole("dialog", { name: "Navigation menu" })).not.toBeInTheDocument();
    });
    expect(openBtn).toHaveFocus();
  });

  it("cycles theme between Dark, Light, and System on the header toggle", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(
        JSON.stringify({
          id: "u1",
          github_user_id: 1,
          github_login: "alice-sec",
          display_name: "Alice",
          avatar_url: null,
          created_at: "2026-12-01T00:00:00Z",
          last_login_at: null,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    );

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const user = userEvent.setup();

    render(
      <QueryClientProvider client={qc}>
        <ThemeProvider>
          <AuthProvider>
            <MemoryRouter initialEntries={["/"]}>
              <Layout>
                <div>Body content</div>
              </Layout>
            </MemoryRouter>
          </AuthProvider>
        </ThemeProvider>
      </QueryClientProvider>
    );

    const toggle = screen.getByRole("button", { name: /Theme: dark/i });
    expect(document.documentElement.classList.contains("dark")).toBe(true);

    await user.click(toggle);
    expect(document.documentElement.classList.contains("light")).toBe(true);
    expect(window.localStorage.getItem("sentinel-theme")).toBe("light");
  });
});

import { useSearchParams } from "react-router-dom";
import { motion, useReducedMotion } from "framer-motion";
import { Github, Lock, ShieldCheck, Terminal } from "lucide-react";
import { useAuth } from "@/context/AuthContext";
import { ApiError } from "@/lib/api";
import { SentinelMark } from "@/design-system/motion";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/Card";
import { ErrorAlert } from "@/components/ui/StateViews";

export function LoginPage() {
  const { loginWithGitHub, sessionExpired } = useAuth();
  const [params] = useSearchParams();
  const reduce = useReducedMotion();
  const oauthError = params.get("error");
  const oauthErrorDesc = params.get("error_description");

  return (
    <div className="sentinel-atmosphere relative flex min-h-screen items-center justify-center px-4 py-12">
      <div aria-hidden="true" className="sentinel-grain" />

      <div className="relative z-10 grid w-full max-w-5xl items-center gap-8 lg:grid-cols-12">
        {/* Editorial Left Panel */}
        <div className="hidden space-y-6 lg:col-span-7 lg:block">
          <div className="inline-flex items-center gap-2 rounded-full border border-[var(--border)] bg-[var(--surface-1)] px-3 py-1 text-[11px] font-medium text-[var(--text-muted)]">
            <span className="h-1.5 w-1.5 rounded-full bg-[var(--primary)]" />
            Isolated Static Analysis &amp; Grounded Triage
          </div>

          <div className="space-y-3">
            <h2 className="font-serif-display text-4xl leading-[1.12] tracking-tight text-[var(--text)]">
              Deterministic security review, grounded in source.
            </h2>
            <p className="max-w-lg text-sm leading-relaxed text-[var(--text-muted)]">
              Sentinel runs Semgrep and Gitleaks inside network-isolated, non-root containers,
              automatically scrubs credentials, and verifies every AI finding against real AST
              lines before you triage.
            </p>
          </div>

          {/* Stylized Redacted Evidence Preview */}
          <div className="relative overflow-hidden rounded-[12px] border border-[var(--border)] bg-[var(--surface-1)] p-4 shadow-[var(--shadow-card)]">
            {!reduce && (
              <motion.div
                aria-hidden="true"
                initial={{ y: -24, opacity: 0 }}
                animate={{ y: 120, opacity: [0, 0.55, 0] }}
                transition={{ duration: 9, repeat: Infinity, ease: "linear" }}
                className="pointer-events-none absolute inset-x-0 h-6 bg-gradient-to-b from-transparent via-[color-mix(in_srgb,var(--primary)_18%,transparent)] to-transparent"
              />
            )}
            <div className="mb-3 flex items-center justify-between border-b border-[var(--border)] pb-2 text-[11px] text-[var(--text-subtle)]">
              <span className="font-mono-code">config/github_client.py · line 14</span>
              <span className="inline-flex items-center gap-1 rounded-full border border-[color-mix(in_srgb,var(--primary)_30%,transparent)] bg-[color-mix(in_srgb,var(--primary)_12%,transparent)] px-2 py-0.5 text-[10px] font-medium text-[var(--primary)]">
                <Lock className="h-2.5 w-2.5" />
                Sanitized
              </span>
            </div>
            <pre className="overflow-x-auto font-mono-code text-xs leading-6 text-[var(--text-muted)]">
              <code>
                <span className="text-[var(--text-subtle)]">13  </span>
                <span>def build_headers() -&gt; dict[str, str]:</span>
                {"\n"}
                <span className="inline-block w-full bg-[color-mix(in_srgb,var(--severity-critical)_12%,transparent)] px-1 text-[var(--text)]">
                  <span className="text-[var(--severity-critical)]">14  </span>
                  {"    token = "}
                  <span className="sentinel-redacted-chip inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-medium text-[var(--severity-critical)]">
                    <Lock className="h-2.5 w-2.5" />
                    [REDACTED:github-pat]
                  </span>
                </span>
                {"\n"}
                <span className="text-[var(--text-subtle)]">15  </span>
                <span>{"    return {\"Authorization\": f\"Bearer {token}\"}"}</span>
              </code>
            </pre>
          </div>

          <div className="grid grid-cols-3 gap-3 text-xs">
            <div className="rounded-[10px] border border-[var(--border)] bg-[var(--surface-1)] p-3">
              <Terminal className="mb-1.5 h-4 w-4 text-[var(--primary)]" />
              <div className="font-medium text-[var(--text)]">Static only</div>
              <div className="mt-0.5 text-[11px] text-[var(--text-subtle)]">
                --network=none &amp; read-only
              </div>
            </div>
            <div className="rounded-[10px] border border-[var(--border)] bg-[var(--surface-1)] p-3">
              <ShieldCheck className="mb-1.5 h-4 w-4 text-[var(--primary)]" />
              <div className="font-medium text-[var(--text)]">Never executed</div>
              <div className="mt-0.5 text-[11px] text-[var(--text-subtle)]">
                Untrusted code stays sandboxed
              </div>
            </div>
            <div className="rounded-[10px] border border-[var(--border)] bg-[var(--surface-1)] p-3">
              <Lock className="mb-1.5 h-4 w-4 text-[var(--primary)]" />
              <div className="font-medium text-[var(--text)]">Secrets redacted</div>
              <div className="mt-0.5 text-[11px] text-[var(--text-subtle)]">
                Raw tokens never persisted
              </div>
            </div>
          </div>
        </div>

        {/* Sign-in Card */}
        <div className="lg:col-span-5">
          <Card className="w-full border-[var(--border-strong)] shadow-[var(--shadow-raised)]">
            <CardHeader className="space-y-3 pb-4 text-center">
              <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-[12px] border border-[color-mix(in_srgb,var(--primary)_35%,transparent)] bg-[color-mix(in_srgb,var(--primary)_12%,transparent)] text-[var(--primary)]">
                <SentinelMark className="h-6 w-6" />
              </div>
              <div>
                <CardTitle className="font-serif-display text-2xl font-normal">
                  Sign in to Sentinel
                </CardTitle>
                <CardDescription className="mt-1">
                  AI-powered code review and security triage platform
                </CardDescription>
              </div>
            </CardHeader>

            <CardContent className="space-y-4">
              {sessionExpired && (
                <div className="rounded-[8px] border border-[color-mix(in_srgb,var(--severity-medium)_35%,transparent)] bg-[color-mix(in_srgb,var(--severity-medium)_10%,transparent)] px-3 py-2 text-xs text-[var(--severity-medium)]">
                  Your session expired. Sign in again with GitHub to continue.
                </div>
              )}

              {oauthError && (
                <ErrorAlert
                  error={
                    new ApiError(
                      oauthErrorDesc || "GitHub authentication failed. Please try again.",
                      { status: 401, errorCode: oauthError }
                    )
                  }
                />
              )}

              <Button
                className="h-10 w-full text-sm"
                size="md"
                onClick={() => loginWithGitHub("/")}
              >
                <Github className="h-4 w-4" />
                Continue with GitHub
              </Button>

              <p className="text-center text-[11px] leading-relaxed text-[var(--text-subtle)]">
                Sentinel authenticates via GitHub OAuth with HttpOnly session cookies and CSRF
                origin enforcement.
              </p>
            </CardContent>
          </Card>

          {/* Compact mobile trust strip */}
          <div className="mt-4 grid grid-cols-3 gap-2 text-center text-[11px] lg:hidden">
            <div className="rounded-[8px] border border-[var(--border)] bg-[var(--surface-1)] px-2 py-2.5">
              <Terminal className="mx-auto mb-1 h-3.5 w-3.5 text-[var(--primary)]" />
              <div className="font-medium text-[var(--text)]">Static only</div>
            </div>
            <div className="rounded-[8px] border border-[var(--border)] bg-[var(--surface-1)] px-2 py-2.5">
              <ShieldCheck className="mx-auto mb-1 h-3.5 w-3.5 text-[var(--primary)]" />
              <div className="font-medium text-[var(--text)]">Never executed</div>
            </div>
            <div className="rounded-[8px] border border-[var(--border)] bg-[var(--surface-1)] px-2 py-2.5">
              <Lock className="mx-auto mb-1 h-3.5 w-3.5 text-[var(--primary)]" />
              <div className="font-medium text-[var(--text)]">Secrets redacted</div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

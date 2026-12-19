import { useEffect, useMemo, useState, type ReactNode } from "react";
import { Check, Copy, Lock, ShieldCheck } from "lucide-react";
import { cn } from "@/lib/utils";
import { useTheme } from "./ThemeContext";

interface CodeWindowProps {
  code: string;
  filePath: string;
  baseLine?: number;
  highlightStart?: number | null;
  highlightEnd?: number | null;
  isAiGrounded?: boolean;
  className?: string;
}

const REDACTED_RE = /(\[REDACTED(?::[A-Za-z0-9_.-]+)?\]|[A-Za-z0-9_]*\[REDACTED(?::[A-Za-z0-9_.-]+)?\])/g;

function inferLanguage(filePath: string): string {
  const lower = filePath.toLowerCase();
  if (lower.endsWith(".py")) return "python";
  if (lower.endsWith(".tsx")) return "tsx";
  if (lower.endsWith(".ts")) return "typescript";
  if (lower.endsWith(".jsx")) return "jsx";
  if (lower.endsWith(".js") || lower.endsWith(".mjs") || lower.endsWith(".cjs")) return "javascript";
  if (lower.endsWith(".json")) return "json";
  if (lower.endsWith(".yaml") || lower.endsWith(".yml")) return "yaml";
  if (lower.endsWith(".sql")) return "sql";
  return "text";
}

function renderWithRedactionChips(text: string): ReactNode {
  const parts = text.split(REDACTED_RE);
  if (parts.length === 1) return text;
  return parts.map((part, idx) => {
    if (!part) return null;
    if (part.includes("[REDACTED")) {
      return (
        <span
          key={idx}
          className="sentinel-redacted-chip mx-0.5 inline-flex items-center gap-1 rounded-[4px] border border-[color-mix(in_srgb,var(--severity-critical)_35%,transparent)] px-1.5 py-0.5 align-middle font-mono-code text-[11px] font-medium text-[var(--severity-critical)]"
          title="Secret value redacted before storage and display"
        >
          <Lock className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
          {part}
        </span>
      );
    }
    return <span key={idx}>{part}</span>;
  });
}

export function CodeWindow({
  code,
  filePath,
  baseLine = 1,
  highlightStart = null,
  highlightEnd = null,
  isAiGrounded = false,
  className,
}: CodeWindowProps) {
  const { resolved } = useTheme();
  const [copied, setCopied] = useState(false);
  const [tokenLines, setTokenLines] = useState<Array<Array<{ content: string; color?: string }>> | null>(
    null
  );

  const lines = useMemo(() => code.split("\n"), [code]);
  const lang = useMemo(() => inferLanguage(filePath), [filePath]);

  useEffect(() => {
    let active = true;
    if (lang === "text") {
      setTokenLines(null);
      return;
    }

    // Lazy-load Shiki so initial bundle stays lean
    void (async () => {
      try {
        const shiki = await import("shiki");
        const themeName = resolved === "light" ? "vitesse-light" : "vitesse-dark";
        const tokens = await shiki.codeToTokensBase(code, {
          lang: lang as Parameters<typeof shiki.codeToTokensBase>[1]["lang"],
          theme: themeName,
        });
        if (active) {
          setTokenLines(tokens);
        }
      } catch {
        if (active) setTokenLines(null);
      }
    })();

    return () => {
      active = false;
    };
  }, [code, lang, resolved]);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard unavailable
    }
  };

  return (
    <div
      className={cn(
        "overflow-hidden rounded-[10px] border border-[var(--border)] bg-[var(--surface-1)] shadow-[var(--shadow-soft)]",
        className
      )}
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border)] bg-[var(--surface-2)] px-4 py-2.5">
        <div className="flex min-w-0 items-center gap-2">
          <span className="truncate font-mono-code text-xs text-[var(--text)]">{filePath}</span>
          <span className="inline-flex items-center gap-1 rounded-full border border-[color-mix(in_srgb,var(--primary)_30%,transparent)] bg-[color-mix(in_srgb,var(--primary)_12%,transparent)] px-2 py-0.5 text-[10px] font-medium text-[var(--primary)]">
            <Lock className="h-2.5 w-2.5" aria-hidden="true" />
            Sanitized
          </span>
          {isAiGrounded && (
            <span className="inline-flex items-center gap-1 rounded-full border border-[color-mix(in_srgb,var(--success)_30%,transparent)] bg-[color-mix(in_srgb,var(--success)_12%,transparent)] px-2 py-0.5 text-[10px] font-medium text-[var(--success)]">
              <ShieldCheck className="h-2.5 w-2.5" aria-hidden="true" />
              Verified against source
            </span>
          )}
        </div>
        <button
          type="button"
          onClick={() => void handleCopy()}
          className="inline-flex items-center gap-1.5 rounded-[6px] border border-[var(--border)] bg-[var(--surface-1)] px-2 py-1 text-[11px] font-medium text-[var(--text-muted)] transition-colors hover:border-[var(--border-strong)] hover:text-[var(--text)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--primary)]"
          aria-label="Copy sanitized code snippet"
        >
          {copied ? (
            <>
              <Check className="h-3 w-3 text-[var(--success)]" />
              <span>Copied</span>
            </>
          ) : (
            <>
              <Copy className="h-3 w-3" />
              <span>Copy</span>
            </>
          )}
        </button>
      </div>

      <div className="overflow-x-auto bg-[var(--canvas)] py-2.5 font-mono-code text-xs leading-5">
        {lines.map((lineText, idx) => {
          const lineNum = baseLine + idx;
          const isFlagged =
            highlightStart !== null &&
            lineNum >= highlightStart &&
            lineNum <= (highlightEnd ?? highlightStart);
          const shikiLine = tokenLines?.[idx];
          const hasRedaction = lineText.includes("[REDACTED");

          return (
            <div
              key={idx}
              className={cn(
                "flex min-w-max px-4 py-0.5",
                isFlagged &&
                  "border-l-2 border-[var(--severity-critical)] bg-[color-mix(in_srgb,var(--severity-critical)_12%,transparent)]"
              )}
            >
              <span
                className={cn(
                  "mr-4 w-9 shrink-0 select-none text-right tabular-nums",
                  isFlagged ? "font-semibold text-[var(--severity-critical)]" : "text-[var(--text-subtle)]"
                )}
              >
                {lineNum}
              </span>
              <span className="whitespace-pre text-[var(--text)]">
                {hasRedaction
                  ? renderWithRedactionChips(lineText)
                  : shikiLine && shikiLine.length > 0
                    ? shikiLine.map((tok, tIdx) => (
                        <span key={tIdx} style={tok.color ? { color: tok.color } : undefined}>
                          {tok.content}
                        </span>
                      ))
                    : lineText || " "}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

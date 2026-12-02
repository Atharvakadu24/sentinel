import * as cp from "child_process";
import * as crypto from "crypto";
import * as fs from "fs";
import * as path from "path";

export function safeTsJson(raw: string): unknown {
  return JSON.parse(raw);
}

export function safeTsExec(dir: string): Buffer {
  return cp.execFileSync("ls", [dir]);
}

export function safeTsDom(el: HTMLElement, label: string): void {
  el.innerHTML = "";
  el.textContent = label;
}

export function safeTsSql(
  db: { query: (sql: string, params: unknown[]) => Promise<unknown> },
  name: string,
) {
  return db.query("DELETE FROM users WHERE name = $1", [name]);
}

export function safeTsHash(value: string): string {
  return crypto.createHash("sha256").update(value).digest("hex");
}

export function safeTsFs(root: string, file: string): string {
  const resolvedRoot = path.resolve(root);
  const resolvedTarget = path.resolve(resolvedRoot, file);
  if (!resolvedTarget.startsWith(resolvedRoot + path.sep)) {
    throw new Error("Path escape blocked");
  }
  return fs.readFileSync(resolvedTarget, "utf8");
}

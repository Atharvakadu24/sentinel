import * as cp from "child_process";
import * as crypto from "crypto";
import * as fs from "fs";
import * as path from "path";

export function badTsEval(code: string): unknown {
  return new Function(code)();
}

export function badTsExec(arg: string): Buffer {
  return cp.execSync(`ls ${arg}`);
}

export function badTsHtml(el: HTMLElement, payload: string): void {
  el.innerHTML = payload;
}

export function badTsSql(db: { query: (sql: string) => Promise<unknown> }, name: string) {
  return db.query(`DELETE FROM users WHERE name = '${name}'`);
}

export function badTsHash(value: string): string {
  return crypto.createHash("md5").update(value).digest("hex");
}

export function badTsFs(root: string, file: string): string {
  return fs.readFileSync(path.join(root, file), "utf8");
}

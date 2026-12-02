const cp = require("child_process");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

function safeParse(input) {
  return JSON.parse(input);
}

function safeExec(host) {
  cp.execFile("ping", ["-c", "1", host]);
}

function safeDom(el, text) {
  el.innerHTML = "";
  el.textContent = text;
}

function safeSql(db, id) {
  return db.query("SELECT * FROM items WHERE id = $1", [id]);
}

function safeHash(data) {
  return crypto.createHash("sha256").update(data).digest("hex");
}

function safeRead(baseDir, userPath) {
  const safeTarget = path.resolve(baseDir, userPath);
  if (!safeTarget.startsWith(path.resolve(baseDir) + path.sep)) {
    throw new Error("Path traversal blocked");
  }
  return fs.readFileSync(safeTarget, "utf8");
}

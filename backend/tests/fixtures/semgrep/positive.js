const cp = require("child_process");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

function badEval(input) {
  return eval(input);
}

function badExec(host) {
  cp.exec(`ping -c 1 ${host}`);
}

function badDom(el, html) {
  el.innerHTML = html;
}

function badSql(db, id) {
  return db.query(`SELECT * FROM items WHERE id = ${id}`);
}

function badHash(data) {
  return crypto.createHash("sha1").update(data).digest("hex");
}

function badRead(baseDir, userPath) {
  return fs.readFileSync(path.join(baseDir, userPath), "utf8");
}

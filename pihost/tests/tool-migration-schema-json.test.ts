// Guard: every builtin tool migration must embed syntactically valid JSON for
// its schema / agents columns. A typo in the SQL string literal only surfaces
// when runMigrations() executes on a fresh database (0162 shipped with
// `"task":"{"type":"string"}` and broke fresh installs).
import test from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";

const dir = path.resolve(import.meta.dirname, "../migrations");

test("tool migrations embed valid JSON schema and agents literal", () => {
  const files = readdirSync(dir).filter((f) => f.endsWith(".sql")).sort();
  let checked = 0;
  for (const file of files) {
    const sql = readFileSync(path.join(dir, file), "utf8");
    if (!/INSERT INTO tools\s*\(/i.test(sql)) continue;
    // Every JSON object/array literal in a tools migration is a schema or agents value.
    const literals = [...sql.matchAll(/'(\{".*?\}|\[".*?\])'(?:::\s*jsonb)?/g)].map((m) => m[1]);
    if (/::jsonb/i.test(sql)) assert.ok(literals.length > 0, `${file}: expected JSON literals`);
    for (const lit of literals) {
      try {
        JSON.parse(lit);
      } catch (err) {
        assert.fail(`${file}: invalid JSON literal ${lit.slice(0, 120)}: ${String(err)}`);
      }
    }
    checked += 1;
  }
  assert.ok(checked > 0, "expected at least one tool migration");
});

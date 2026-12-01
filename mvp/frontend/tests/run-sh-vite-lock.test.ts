// Issue #1004: vite 8.4 added a per-project dev-server lock. run.sh gives every stack its own
// ports, so it must start vite with --bypass-lock or a second stack (or the Playwright suite,
// whose webServer runs run.sh) cannot start from a checkout that already has one running.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

test("run.sh starts the vite dev server with --bypass-lock", () => {
  const sh = readFileSync(new URL("../../run.sh", import.meta.url), "utf8");
  const lines = sh.split("\n").filter((l) => /\bnpx vite\b/.test(l) && !l.trimStart().startsWith("#"));
  assert.ok(lines.length > 0, "run.sh no longer starts vite with npx");
  for (const l of lines) assert.match(l, /--bypass-lock\b/, `vite started without --bypass-lock: ${l}`);
});

import { execFileSync } from "node:child_process";
import test from "node:test";

test("isolated SQLite rollback utilities", { skip: process.platform === "win32" }, () => {
  execFileSync("python3", ["-B", "test_rollback.py"], {
    cwd: new URL("../tools/sqlite-rollback/", import.meta.url),
  });
});

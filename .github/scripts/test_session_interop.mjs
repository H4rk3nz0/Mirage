import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { check } from "./check_session_interop.mjs";

const paths = ["private-fixture-previous", "private-fixture-candidate"];
const id = path => ({
  wire_version: 1, version: path === paths[0] ? "0.1.8-alpha.1" : "0.2.0-alpha.3",
  binary_sha256: (path === paths[0] ? "a" : "b").repeat(64),
});
const ok = { status: "ok", initiator_exit: 0, responder_exit: 0 };

test("both roles and formats require the EOF extension with a JSON report", async () => {
  const calls = [];
  const report = await check(paths, true, id, async (...args) => {
    calls.push(args);
    return ok;
  });
  assert.equal(report.status, "ok");
  assert.deepEqual(report.builds, paths.map(id));
  assert.deepEqual(calls, [
    [paths[0], paths[1], "legacy", true], [paths[0], paths[1], "fs", true],
    [paths[1], paths[0], "legacy", true], [paths[1], paths[0], "fs", true],
  ]);
  assert.ok(!JSON.stringify(report).includes("private-fixture"));
  assert.equal((await check(paths.slice(0, 1), true, id, async () => ok)).checks.length, 2);
});

test("different wire versions return an action before starting the peers", async () => {
  const report = await check(paths, true, path => ({
    ...id(path), wire_version: path === paths[0] ? 1 : 2,
  }), () => assert.fail("an incompatible pair must not launch"));
  assert.equal(report.status, "incompatible_wire_versions");
  assert.match(report.action, /same session wire version/);
  assert.deepEqual(report.checks, []);
});

test("one failed pair does not erase its status or skip later trials", async () => {
  let calls = 0;
  const outcome = { status: "timeout", initiator_exit: null, responder_exit: 1 };
  const report = await check(paths, true, id, () => ++calls === 2 ? outcome : ok);
  assert.equal(report.status, "failed");
  assert.equal(report.checks.length, 4);
  assert.deepEqual(report.checks[1], { initiator: 1, responder: 2, token: "fs", ...outcome });
  assert.equal(report.checks[3].status, "ok");
});

test("missing fixture is an input error and reveals no local path", () => {
  const result = spawnSync(process.execPath, [
    ".github/scripts/check_session_interop.mjs", "--json", paths[0],
  ], { windowsHide: true, encoding: "utf8", timeout: 5000 });
  assert.equal(result.status, 2);
  assert.equal(result.stdout, "");
  assert.ok(!result.stderr.includes(paths[0]));
});

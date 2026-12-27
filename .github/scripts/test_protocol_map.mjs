// Offline checker tests. No compiled daemons, network or configuration files.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { checkCoverage, coverageTable } from "./check_protocol_map.mjs";

const read = path => readFileSync(path, "utf8").replaceAll("\r\n", "\n");
const index = JSON.parse(read(".github/fixtures/protocol-coverage.json"));
const map = {
  entries: index.entries.map(({ name, bit, kind }) => ({ name, bit, kind })),
  assigned_mask: 0x3fff,
  carrier_mask: 0x05bf,
};

function altered(name, changes) {
  const copy = structuredClone(index);
  Object.assign(copy.entries.find(e => e.name === name), changes);
  return copy;
}

test("all active entries name acceptance and rejection cases", () => {
  assert.deepEqual(checkCoverage(index, map), { assigned: 14, active: 37 });
  assert.equal(index.entries.length, 39);
  const table = coverageTable(index.entries);
  assert.ok(read("docs/protocol-coverage.md").includes(
    "<!-- coverage:start -->\n" + table + "\n<!-- coverage:end -->"));
});

test("unassigned components are checked independently of map order", () => {
  checkCoverage(index, { ...map, entries: [...map.entries].reverse() });
  for (const changes of [{ name: "new-interface" }, { kind: "layer" }, { bit: 17 }]) {
    const copy = structuredClone(map);
    Object.assign(copy.entries.find(e => e.name === "management"), changes);
    assert.throws(() => checkCoverage(index, copy), /differs from the daemon registry/);
  }
  assert.throws(() => checkCoverage(index, { ...map, entries: map.entries.slice(0, -1) }),
    /differs from the daemon registry/);
});

test("duplicate names, reassigned bits and changed masks fail", () => {
  assert.throws(() => checkCoverage(altered("management", { name: "invite" }), map),
    /duplicate coverage entry/);
  assert.throws(() => checkCoverage(altered("obfs4", { bit: 5 }), map),
    /duplicate or missing discovery bit/);
  assert.throws(() => checkCoverage(index, { ...map, assigned_mask: 0x1fff }), /assigned mask/);
  assert.throws(() => checkCoverage(index, { ...map, carrier_mask: map.carrier_mask | 64 }),
    /carrier mask/);
});

test("retirement, target scope and crate review ownership are mandatory", () => {
  assert.throws(() => checkCoverage(altered("hls", { level: "integrated" }), map),
    /retirement status/);
  assert.throws(() => checkCoverage(altered("hls", { platforms: ["linux"] }), map),
    /cannot have a runtime target/);
  assert.throws(() => checkCoverage(altered("tun", { platforms: [] }), map),
    /no platform scope/);
  assert.throws(() => checkCoverage(altered("tun", { level: "unknown" }), map), /level/);
  const wrongPackage = path => path === "crates/tun/Cargo.toml"
    ? 'name = "mirage-other"' : read(path);
  assert.throws(() => checkCoverage(index, map, wrongPackage), /review owner/);
});

test("references must identify one active test in the review crate", () => {
  for (const reject of [null, "src/lib.rs#missing_test", "../client/src/lib.rs#outside"]) {
    assert.throws(() => checkCoverage(altered("padding", { reject }), map));
  }
  const name = "pad_reader_rejects_truncated_default_frame";
  const example = "#[test]\nfn " + name + "() {}";
  for (const substitute of ["fn " + name + "() {}", "#[ignore]\n" + example,
    example + "\n" + example]) {
    const load = path => path === "crates/transport-pad/src/lib.rs"
      ? read(path).replace(name, "removed_test") + "\n" + substitute : read(path);
    assert.throws(() => checkCoverage(index, map, load), /must name one non-ignored Rust test/);
  }
});

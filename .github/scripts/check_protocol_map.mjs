// Run after building both daemons, or use --fixtures-only for a source checkout.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const indexPath = ".github/fixtures/protocol-coverage.json";
const docPath = "docs/protocol-coverage.md";
const read = path => readFileSync(path, "utf8").replaceAll("\r\n", "\n");

function readMap(role, profile) {
  const name = "mirage-" + role + (process.platform === "win32" ? ".exe" : "");
  const bin = resolve(process.env.CARGO_TARGET_DIR || "target", profile, name);
  const run = (...args) => {
    const result = spawnSync(bin, ["--protocol-map", ...args], {
      encoding: "utf8",
      timeout: 10000,
    });
    if (result.error) throw result.error;
    assert.equal(result.signal, null, name + " terminated unexpectedly");
    return result;
  };
  const invalid = run("private-input-for-test");
  assert.notEqual(invalid.status, 0, name + " accepted an invalid map argument");
  assert.ok(!(invalid.stdout + invalid.stderr).includes("private-input-for-test"),
    name + " echoed a rejected argument");
  const json = run("--json");
  assert.equal(json.status, 0, name + " failed to emit the protocol map");
  const map = JSON.parse(json.stdout);
  assert.equal(map.schema_version, 1, name + " map schema changed");
  return map;
}

// Check a named Rust test declaration rather than matching a mention in a comment.
// These source references do not establish that the test was built or passed.
function checkFixture(root, ref, load) {
  assert.equal(typeof ref, "string", "missing fixture in " + root);
  assert.match(ref, /^(?:src|tests)\/(?:[a-z0-9_-]+\/)*[a-z0-9_-]+\.rs#[a-z][a-z0-9_]*$/);
  const [file, test] = ref.split("#");
  const body = load(root + "/" + file);
  const declarations = body.matchAll(/^((?:[ \t]*#\[[^\n]+\][ \t]*\n)+)[ \t]*(?:async )?fn (\w+)\s*\(/gm);
  const matches = [...declarations].filter(([, attributes, name]) =>
    name === test && /#\[(?:tokio::)?test(?:\(.*\))?\]/.test(attributes)
      && !attributes.includes("#[ignore"));
  assert.equal(matches.length, 1, root + "/" + ref + " must name one non-ignored Rust test");
}

function identity(entries) {
  return entries.map(({ name, bit, kind }) => [name, bit, kind])
    .sort(([a], [b]) => a.localeCompare(b));
}

export function checkCoverage(index, map, load = read) {
  assert.equal(index.schema_version, 1, "unsupported coverage index");
  const entries = index.entries;
  assert.ok(Array.isArray(entries) && entries.length > 0, "missing coverage entries");
  const names = new Set();
  let active = 0;
  for (const entry of entries) {
    const { name, bit, kind, level, platforms, owner, accept, reject, scope } = entry;
    assert.match(name, /^[a-z][a-z0-9-]*$/);
    assert.ok(!names.has(name), "duplicate coverage entry " + name);
    names.add(name);
    assert.ok(["carrier", "feature", "discovery", "interface", "layer", "retired", "requirement"].includes(kind), name + " kind");
    assert.ok(bit === null || (Number.isInteger(bit) && bit >= 0 && bit < 32), name + " bit");
    assert.ok(["integrated", "test", "adapter", "reserved", "experimental"].includes(level), name + " level");
    assert.equal(kind === "retired", level === "reserved", name + " retirement status");
    assert.ok(typeof scope === "string" && scope.trim() && !/[|\r\n]/.test(scope), name + " scope");
    assert.match(owner, /^mirage-[a-z0-9-]+$/);
    const root = "crates/" + owner.slice("mirage-".length);
    const cargo = load(root + "/Cargo.toml");
    assert.equal(cargo.match(/^name\s*=\s*"([^"]+)"/m)?.[1], owner, name + " review owner");
    assert.ok(Array.isArray(platforms) && platforms.every(p => ["linux", "macos", "windows"].includes(p))
      && platforms.length === new Set(platforms).size, name + " platforms");
    if (level === "reserved") {
      assert.deepEqual(platforms, [], name + " cannot have a runtime target");
      assert.equal(accept, null, name + " cannot have a positive runtime fixture");
      assert.notEqual(bit, null, name + " needs its original assignment");
    } else {
      assert.ok(platforms.length, name + " has no platform scope");
      checkFixture(root, accept, load);
      active += 1;
    }
    checkFixture(root, reject, load);
  }
  const documented = [...load("docs/protocol-map.md").matchAll(/^\| (\d+) \| `([^`]+)` \| (\w+) \|/gm)]
    .map(([, bit, name, kind]) => [Number(bit), name, kind.toLowerCase()]);
  const assigned = entries.filter(e => e.bit !== null);
  assert.ok(assigned.length > 0, "no discovery assignments");
  assert.deepEqual(assigned.map(e => e.bit), assigned.map((_, i) => i), "duplicate or missing discovery bit");
  assert.deepEqual(assigned.map(e => [e.bit, e.name, e.kind]), documented,
    "Update the discovery assignments in docs/protocol-map.md");
  if (map) {
    assert.deepEqual(identity(map.entries), identity(entries), "coverage differs from the daemon registry");
    const mask = rows => rows.reduce((m, e) => m + 2 ** e.bit, 0);
    assert.equal(map.assigned_mask, mask(assigned), "assigned mask");
    assert.equal(map.carrier_mask, mask(assigned.filter(e => e.kind === "carrier")), "carrier mask");
  }
  return { assigned: assigned.length, active };
}

export function coverageTable(entries) {
  const rows = entries.map(({ name, level, owner, platforms, accept, reject, scope }) => {
    const dir = "../crates/" + owner.slice("mirage-".length);
    const link = (label, ref) => {
      const [path, test] = ref.split("#");
      return `[${label}](${dir}/${path} "${test}")`;
    };
    const cases = !accept ? link("Reserved", reject)
      : accept === reject ? link("Both", accept)
      : link("Accept", accept) + " / " + link("Reject", reject);
    const target = platforms.map(p => ({linux:"L", macos:"M", windows:"W"})[p]).join(" ") || "—";
    return `| \`${name}\` | ${level} | ${target} | [${owner}](${dir}/Cargo.toml) | ${cases} | ${scope} |`;
  });
  return [
    "| Registry entry | Level | Target | Review crate | Fixtures | Evidence boundary |",
    "|---|---|---|---|---|---|",
    ...rows,
  ].join("\n");
}

function main(args) {
  assert.ok(args.length === 0 || (args.length === 1 &&
    ["--fixtures-only", "--release", "--print-table"].includes(args[0])),
    "Choose --fixtures-only, --release or --print-table");
  const index = JSON.parse(read(indexPath));
  let map;
  if (!args.length || args[0] === "--release") {
    const profile = args.length ? "release" : "debug";
    map = readMap("client", profile);
    assert.deepEqual(readMap("bridge", profile), map, "Client and bridge inventories differ");
  }
  const { assigned, active } = checkCoverage(index, map);
  const table = coverageTable(index.entries);
  if (args[0] === "--print-table") return console.log(table);
  const section = read(docPath).match(/<!-- coverage:start -->\n([\s\S]+?)\n<!-- coverage:end -->/);
  assert.ok(section && section[1] === table, "Refresh " + docPath + " using --print-table");
  console.log(map ? "Both daemons agree on" : "Source index contains", index.entries.length,
    "entries and", assigned, "documented bits.", active, "entries have paired fixture references.");
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2));
}

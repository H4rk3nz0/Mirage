// Node 24.8+ supplies a second implementation (OpenSSL) for both signature types.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { subtle } from "node:crypto";
import { mkdtempSync, readFileSync, readdirSync, rmdirSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const dir = mkdtempSync(join(tmpdir(), "mirage-sign-test-"));
const target = resolve(process.env.CARGO_TARGET_DIR || "target", "debug");
function run(tool, args, expectSuccess = true) {
  const path = join(target, "mirage-" + tool + (process.platform === "win32" ? ".exe" : ""));
  const result = spawnSync(path, args, { cwd: dir, timeout: 20000, stdio: "ignore" });
  if (result.error) throw result.error;
  assert.equal(result.signal, null);
  // Key generation prints a private document. Never pipe it to the CI logs.
  assert.equal(result.status === 0, expectSuccess, tool + " " + args[0] + " returned " + result.status);
}

// This format check is independent of the Rust serializer.
const input = (key, document) => Buffer.concat([
  Buffer.from("mirage-file-ed25519-ml-dsa-65-v1\0"), Buffer.from([1]), key, document,
]);
const algorithms = ["Ed25519", "ML-DSA-65"];
const formats = ["raw", "raw-public"];
try {
  run("keygen", ["--hysteria2", "--write-client-config", "client.json"]);
  run("sign", ["keygen", "fixture.key"]);
  run("sign", ["public", "fixture.key", "fixture.pub"]);
  run("sign", ["sign", "client-config", "fixture.key", "client.json", "client.sig"]);
  const doc = readFileSync(join(dir, "client.json"));
  const key = readFileSync(join(dir, "fixture.pub"));
  const signature = readFileSync(join(dir, "client.sig"));
  assert.equal(key.subarray(0, 8).toString(), "MRPK0001");
  assert.equal(signature.subarray(0, 8).toString(), "MRSG0001");
  const rawKeys = [key.subarray(8, 40), key.subarray(40)];
  const parts = [signature.subarray(8, 72), signature.subarray(72)];
  const pairs = [];
  const otherKeys = [];
  for (const [i, name] of algorithms.entries()) {
    const verifier = await subtle.importKey(formats[i], rawKeys[i], name, false, ["verify"]);
    assert.ok(await subtle.verify(name, verifier, parts[i], input(key, doc)), name + " rejected Rust output");
    const pair = await subtle.generateKey(name, true, ["sign", "verify"]);
    pairs.push(pair);
    otherKeys.push(Buffer.from(await subtle.exportKey(formats[i], pair.publicKey)));
  }
  const check = (pub, sig, expected) =>
    run("client", ["client.json", "--check-config", "--signed-config", pub, sig], expected);
  check("fixture.pub", "client.sig", true);
  const other = Buffer.concat([Buffer.from("MRPK0001"), ...otherKeys]);
  const signed = [Buffer.from("MRSG0001")];
  for (const [i, name] of algorithms.entries()) {
    signed.push(Buffer.from(await subtle.sign(name, pairs[i].privateKey, input(other, doc))));
  }
  writeFileSync(join(dir, "other.pub"), other);
  writeFileSync(join(dir, "other.sig"), Buffer.concat(signed));
  check("other.pub", "other.sig", true);
  check("fixture.pub", "other.sig", false);
  writeFileSync(join(dir, "client.json"), Buffer.concat([doc, Buffer.from("\n")]));
  check("fixture.pub", "client.sig", false);
  console.log("Both providers verified each other's signatures. Signed client config checks passed.");
} finally {
  for (const name of readdirSync(dir)) unlinkSync(join(dir, name));
  rmdirSync(dir);
}

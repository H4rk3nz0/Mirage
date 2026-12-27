// Independent v1 ML-KEM-768 encoding and shared-secret agreement check.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { subtle } from "node:crypto";
import { resolve } from "node:path";

const algorithm = "ML-KEM-768";
const pair = await subtle.generateKey(algorithm, true, ["encapsulateBits", "decapsulateBits"]);
const publicKey = Buffer.from(await subtle.exportKey("raw-public", pair.publicKey));
assert.equal(publicKey.length, 1184);
const path = resolve(process.env.CARGO_TARGET_DIR || "target", "debug/examples",
  "mlkem_compat" + (process.platform === "win32" ? ".exe" : ""));
const peer = spawn(path, [], { stdio: ["pipe", "pipe", "inherit"], timeout: 15000, windowsHide: true });
const status = new Promise((accept, reject) => {
  peer.on("error", reject);
  peer.stdin.on("error", reject);
  peer.on("close", code => code === 0 ? accept() : reject(new Error("ML-KEM peer failed")));
});
async function exchange() {
  let bytes = Buffer.alloc(0);
  let expected;
  for await (const chunk of peer.stdout) {
    bytes = Buffer.concat([bytes, chunk]);
    assert.ok(bytes.length <= 1184 + 1088 + 64);
    if (!expected && bytes.length >= 1184) {
      const pub = await subtle.importKey("raw-public", bytes.subarray(0, 1184), algorithm, false, ["encapsulateBits"]);
      const { sharedKey, ciphertext } = await subtle.encapsulateBits(algorithm, pub);
      assert.equal(ciphertext.byteLength, 1088);
      expected = Buffer.from(await subtle.digest("SHA-256", sharedKey));
      peer.stdin.end(Buffer.concat([publicKey, Buffer.from(ciphertext)]));
    }
  }
  assert.equal(bytes.length, 1184 + 1088 + 64);
  const secret = await subtle.decapsulateBits(algorithm, pair.privateKey, bytes.subarray(1184, -64));
  const digest = Buffer.from(await subtle.digest("SHA-256", secret));
  assert.ok(expected.equals(bytes.subarray(-64, -32)), "Rust decapsulation disagreed");
  assert.ok(digest.equals(bytes.subarray(-32)), "OpenSSL decapsulation disagreed");
}
try {
  await Promise.all([status, exchange()]);
  console.log("ML-KEM-768: Rust and OpenSSL agreed in both directions.");
} finally {
  if (peer.exitCode === null && !peer.signalCode) peer.kill();
}

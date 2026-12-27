// Build each checkout with cargo build --locked -p mirage-session --example wire_compat.
// Supply one binary for a self-test or two binaries for both version orderings.
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

function describe(path) {
  const result = spawnSync(path, ["--describe"], {
    stdio: ["ignore", "pipe", "ignore"], windowsHide: true,
    timeout: 5000, maxBuffer: 512, encoding: "utf8",
  });
  const match = result.status === 0 && !result.error &&
    /^stream-eof-v1 ([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9a-zA-Z.-]+)?) ([1-9][0-9]{0,4})\r?\n$/.exec(result.stdout);
  if (!match || Number(match[2]) > 65535) throw new Error("Invalid fixture");
  return {
    version: match[1], wire_version: Number(match[2]),
    binary_sha256: createHash("sha256").update(readFileSync(path)).digest("hex"),
  };
}

async function exchange(initiator, responder, token, eof) {
  const peers = [];
  let reason;
  function cancel(category) {
    reason ??= category;
    for (const child of peers) {
      if (child.pid && child.exitCode === null && !child.signalCode && !child.killed) child.kill("SIGKILL");
    }
  }
  function start(path, role) {
    const child = spawn(path, eof ? [role, token, "--stream-eof"] : [role, token], {
      stdio: ["pipe", "pipe", "ignore"],
      windowsHide: true,
    });
    peers.push(child);
    return new Promise(accept => {
      let bytes = 0;
      child.stdout.on("data", chunk => { bytes += chunk.length; });
      child.on("error", () => cancel("launch"));
      child.stdin.on("error", () => cancel("pipe"));
      child.stdout.on("error", () => cancel("pipe"));
      child.on("close", code => {
        if (code !== 0 || bytes === 0) cancel("exchange");
        accept(code);
      });
    });
  }

  const timeout = setTimeout(() => cancel("timeout"), 15000);
  try {
    const done = Promise.all([start(initiator, "initiator"), start(responder, "responder")]);
    peers[0].stdout.pipe(peers[1].stdin);
    peers[1].stdout.pipe(peers[0].stdin);
    const [initiator_exit, responder_exit] = await done;
    return { initiator_exit, responder_exit, status: reason ?? "ok" };
  } finally {
    clearTimeout(timeout);
    cancel("cleanup");
  }
}

export async function check(paths, structured, identify = describe, run = exchange) {
  if (paths.length < 1 || paths.length > 2) throw new Error("Expected one or two builds");
  const builds = structured ? paths.map(path => identify(path)) : [];
  const report = { schema_version: 1, builds, status: "ok", checks: [] };
  if (builds.some(build => build.wire_version !== builds[0].wire_version)) {
    report.status = "incompatible_wire_versions";
    report.action = "Use builds supporting the same session wire version.";
    return report;
  }
  for (const [i, initiator] of paths.entries()) {
    const j = paths.length - 1 - i;
    for (const token of ["legacy", "fs"]) {
      if (!structured) console.log("Session v1 %s token, initiator %d, responder %d", token, i + 1, j + 1);
      const outcome = await run(initiator, paths[j], token, structured);
      report.checks.push({ initiator: i + 1, responder: j + 1, token, ...outcome });
      if (outcome.status !== "ok" || outcome.initiator_exit !== 0 || outcome.responder_exit !== 0) {
        report.status = "failed";
      }
    }
  }
  return report;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const structured = args[0] === "--json";
  if (structured) args.shift();
  try {
    const report = await check(args.map(p => resolve(p)), structured);
    if (structured) console.log(JSON.stringify(report, null, 2));
    if (report.status !== "ok") {
      if (!structured) console.error("Session exchange failed. Check both builds and fixture versions.");
      process.exitCode = 1;
    } else if (!structured) {
      console.log("Passed authenticated bidirectional session and epoch rollover checks.");
    }
  } catch {
    console.error("Use one or two local wire_compat binaries. For --json, build the matching EOF fixture in each checkout.");
    process.exitCode = 2;
  }
}

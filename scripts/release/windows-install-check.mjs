// Runs only on a clean, disposable Windows hosted runner in the verification fork.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  appendFileSync,
  existsSync,
  lstatSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  renameSync,
} from "node:fs";
import { basename, join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

const env = process.env;
assert.equal(process.platform, "win32");
assert.equal(process.arch, "x64");
assert.equal(env.GITHUB_ACTIONS, "true");
assert.equal(env.RUNNER_ENVIRONMENT, "github-hosted");
assert.equal(env.GITHUB_REPOSITORY, "MiAo2048/mesh-talk");
assert.equal(
  env.GITHUB_REF,
  "refs/heads/verify/embedded-tailscale-windows-7c83d64c",
);
assert.equal(env.TARGET, "x86_64-pc-windows-msvc");
const root = mkdtempSync(join(env.RUNNER_TEMP, "mt-install-"));
const release = join("target", env.TARGET, "release");
const pin = env.MESH_TALK_TSNET_SHA256;
assert.match(pin, /^[0-9a-f]{64}$/);
const notices = "Tailscale-NOTICES.txt";
const digest = (file) =>
  createHash("sha256").update(readFileSync(file)).digest("hex");
const noticeHash = digest(join("tmp", "tsnet", env.TARGET, notices));
const registered = String.raw`
$keys = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'
$items = @(Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match '^mesh[- ]talk( |$)' })
Write-Output $items.Count
`;

function run(exe, args, expected = 0, timeout = 180000) {
  const r = spawnSync(exe, args, {
    windowsHide: true,
    encoding: "utf8",
    timeout,
  });
  if (r.error) throw r.error;
  if (r.status !== expected)
    console.error(r.stderr?.slice(-1500), r.stdout?.slice(-1500));
  assert.equal(
    r.status,
    expected,
    basename(exe) + " expected " + expected + " got " + r.status,
  );
  return r.stdout.trim();
}
const registrations = () =>
  run(
    "powershell.exe",
    ["-NoProfile", "-NonInteractive", "-Command", registered],
    0,
    30000,
  );

async function verify(kind) {
  const msi = kind === "msi";
  const dir = join(release, "bundle", kind);
  const files = readdirSync(dir).filter((f) =>
    f.endsWith(msi ? ".msi" : ".exe"),
  );
  assert.equal(files.length, 1);
  const file = join(process.cwd(), dir, files[0]);
  assert.ok(lstatSync(file).isFile());
  const destination = join(root, kind);
  const app = join(destination, "mesh-talk.exe");
  const helper = join(destination, "mesh-talk-net-tailscale.exe");
  const license = join(destination, notices);
  const uninstaller = join(destination, "uninstall.exe");
  const installedFiles = [app, helper, license];
  const clean = () => ![...installedFiles, uninstaller].some(existsSync);
  const info = {
    kind,
    file: basename(file),
    bytes: lstatSync(file).size,
    sha256: digest(file),
  };
  console.log(JSON.stringify(info));
  for (const round of [1, 2]) {
    assert.equal(registrations(), "0", "Pre-existing product registration");
    assert.ok(clean(), "Unexpected installation at test destination");
    assert.equal(digest(file), info.sha256);
    console.log("Installing", kind, "round", round, "to", destination);
    if (msi)
      run("msiexec.exe", [
        "/i",
        file,
        "/qn",
        "/norestart",
        "INSTALLDIR=" + destination,
      ]);
    else run(file, ["/S", "/D=" + destination]);
    const evidence = { ...info, round };
    try {
      assert.equal(
        registrations(),
        "1",
        "Missing or duplicate product registration",
      );
      for (const f of installedFiles)
        assert.ok(lstatSync(f).isFile(), basename(f));
      evidence.payloadBytes = installedFiles.reduce(
        (sum, f) => sum + lstatSync(f).size,
        0,
      );
      evidence.helperSha256 = digest(helper);
      evidence.noticesSha256 = digest(license);
      assert.equal(evidence.helperSha256, pin);
      assert.equal(evidence.noticesSha256, noticeHash);
      const probe = (code) =>
        run(app, ["--verify-embedded-tailscale"], code, 45000);
      probe(0);
      renameSync(helper, helper + ".held");
      try {
        probe(1);
      } finally {
        renameSync(helper + ".held", helper);
      }
      probe(0);
      evidence.probeExitCodes = [0, 1, 0];
    } finally {
      if (msi) run("msiexec.exe", ["/x", file, "/qn", "/norestart"]);
      else run(uninstaller, ["/S"]);
      // NSIS can delegate removal to a child process in the temp directory.
      for (let n = 0; n < 180 && !clean(); n++) await sleep(500);
      assert.ok(clean(), "Uninstall left product files behind");
      assert.equal(
        registrations(),
        "0",
        "Uninstall left a product registration",
      );
    }
    evidence.removed = true;
    console.log(JSON.stringify(evidence));
    appendFileSync(
      env.GITHUB_STEP_SUMMARY,
      kind.toUpperCase() +
        " round " +
        round +
        " passed. Installed helper accepted, missing helper rejected, restored helper accepted. Files and registration removed.\n\n",
    );
  }
}

await verify("msi");
await verify("nsis");

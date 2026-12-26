import { strict as assert } from "node:assert";
import { after, test } from "node:test";
import { spawn, spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ENTRY = path.join(__dirname, "..", "src", "index.ts");
const TS_ENTRY_ARGS = ["--import", "tsx", ENTRY];
const FIXTURES = path.join(__dirname, "fixtures", "cli-exit");
const TEST_TEMP_ROOTS = new Set<string>();

after(() => {
  for (const root of TEST_TEMP_ROOTS) {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

function makeTrackedTempRoot(prefix: string): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  TEST_TEMP_ROOTS.add(root);
  return root;
}

function genericProviderCredential(): string {
  return ["s", "k", "-", "fixture", "_", "E".repeat(32)].join("");
}

const RUNTIME_CRITICAL_FIXTURE = makeTrackedTempRoot(
  "shippingszn-cli-critical-",
);
fs.writeFileSync(
  path.join(RUNTIME_CRITICAL_FIXTURE, "leak.ts"),
  `export const OPENAI_KEY = "${genericProviderCredential()}";\n`,
);

function fixturePath(fixture: string): string {
  return fixture === "critical"
    ? RUNTIME_CRITICAL_FIXTURE
    : path.join(FIXTURES, fixture);
}

function runCliTarget(
  target: string,
  extraArgs: string[] = [],
  env: Record<string, string> = {},
) {
  return spawnSync(
    process.execPath,
    [...TS_ENTRY_ARGS, target, "--json", "--no-color", ...extraArgs],
    {
      encoding: "utf8",
      env: {
        ...process.env,
        GITHUB_ACTIONS: "",
        SHIPPINGSZN_BASE_URL: "http://127.0.0.1:9",
        ...env,
      },
    },
  );
}

function runCli(
  fixture: string,
  extraArgs: string[] = [],
  env: Record<string, string> = {},
) {
  return runCliTarget(fixturePath(fixture), extraArgs, env);
}

function runHumanCli(
  fixture: string,
  extraArgs: string[] = [],
  env: Record<string, string> = {},
) {
  return spawnSync(
    process.execPath,
    [...TS_ENTRY_ARGS, fixturePath(fixture), "--no-color", ...extraArgs],
    {
      encoding: "utf8",
      env: {
        ...process.env,
        GITHUB_ACTIONS: "",
        SHIPPINGSZN_BASE_URL: "http://127.0.0.1:9",
        ...env,
      },
    },
  );
}

function runRawCli(args: string[]) {
  return spawnSync(process.execPath, [...TS_ENTRY_ARGS, ...args], {
    encoding: "utf8",
    env: {
      ...process.env,
      GITHUB_ACTIONS: "",
    },
  });
}

interface FreeReport {
  score: number;
  band: "no_go" | "fix_first" | "verify_before_launch" | "launchable";
  counts: {
    critical: number;
    high: number;
    medium: number;
    lower: number;
  };
  filesScanned: number;
  scannerVersion: string;
  privateReportUrl: string;
  findings: Array<{
    itemId?: string;
    severity?: string;
    title: string;
    file?: string;
    location?: string;
    evidence?: string;
    fixInstructions: string;
    aiBuilderPrompt: string;
    verificationStep: string;
  }>;
  wall: {
    status: "skipped";
  };
  scanHandoff: {
    status: "skipped";
  };
}

function parseReport(res: ReturnType<typeof runCli>): FreeReport {
  return JSON.parse(res.stdout);
}

async function startSpyServer() {
  const script = `
    const http = require("node:http");
    let requests = 0;
    const server = http.createServer((req, res) => {
      if (req.method === "GET" && req.url === "/_requests") {
        res.setHeader("content-type", "application/json");
        res.end(JSON.stringify({ requests }));
        return;
      }
      requests += 1;
      res.statusCode = 200;
      res.end("ok");
    });
    server.listen(0, "127.0.0.1", () => {
      process.stdout.write(JSON.stringify({ port: server.address().port }) + "\\n");
    });
  `;

  const child = spawn(process.execPath, ["-e", script], {
    stdio: ["ignore", "pipe", "pipe"],
  });
  const port = await new Promise<number>((resolve, reject) => {
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      reject(new Error(`spy server did not start: ${stderr}`));
    }, 5000);
    child.stdout.on("data", (chunk) => {
      stdout += String(chunk);
      const line = stdout.split("\n")[0];
      if (line) {
        clearTimeout(timer);
        resolve(JSON.parse(line).port);
      }
    });
    child.stderr.on("data", (chunk) => {
      stderr += String(chunk);
    });
    child.on("error", reject);
  });
  const baseUrl = `http://127.0.0.1:${port}`;
  return {
    baseUrl,
    async requestCount(): Promise<number> {
      const data = (await (
        await fetch(`${baseUrl}/_requests`)
      ).json()) as { requests: number };
      return data.requests;
    },
    close() {
      child.kill();
    },
  };
}

test("CLI rejects malformed options instead of scanning an unintended target", () => {
  const cases = [
    { args: ["--cwd"], message: /--cwd requires a value/ },
    { args: ["--base-url", "--json"], message: /--base-url requires a value/ },
    { args: ["--unknown"], message: /Unknown option/ },
    {
      args: ["--base-url", "file:///tmp", "--help"],
      message: /must use http:\/\/ or https:\/\//,
    },
    {
      args: ["--base-url", "https://user:pass@example.test"],
      message: /must not contain credentials/,
    },
    {
      args: [FIXTURES, path.join(FIXTURES, "clean"), "--help"],
      message: /exactly one scan target/,
    },
  ];

  for (const { args, message } of cases) {
    const res = runRawCli(args);
    assert.equal(res.status, 2, `args=${JSON.stringify(args)}\n${res.stderr}`);
    assert.match(res.stderr, message);
  }
});

test("CLI help and version output match the offline free contract", () => {
  const help = runRawCli(["--help"]);
  assert.equal(help.status, 0, help.stderr);
  assert.match(help.stdout, /result is free/i);
  assert.match(help.stdout, /exact findings/i);
  assert.match(help.stdout, /AI-builder prompts/i);
  assert.match(help.stdout, /offline by default/i);
  assert.doesNotMatch(help.stdout, /\$49/);

  const ver = runRawCli(["--version"]);
  assert.equal(ver.status, 0, ver.stderr);
  assert.match(ver.stdout.trim(), /^\d+\.\d+\.\d+$/);
});

test("CLI rejects a nonexistent scan target instead of reporting a partial score", () => {
  const missing = path.join(os.tmpdir(), `shippingszn-missing-${Date.now()}`);
  const res = runRawCli([missing, "--json"]);
  assert.equal(res.status, 2);
  assert.match(res.stderr, /Scan target does not exist/);
  assert.equal(res.stdout, "");
});

test("CLI canonicalizes trailing slashes in generated checklist links", () => {
  const res = runCli("clean", ["--base-url", "https://example.test///"]);
  assert.equal(res.status, 0, res.stderr);
  const report = parseReport(res);
  assert.equal(report.privateReportUrl, "https://example.test/checklist");
});

test("CLI exits non-zero when a critical finding is present", () => {
  const res = runCli("critical", ["--cwd", fixturePath("critical")]);
  // Note: passing both positional and --cwd is rejected; verify --cwd alone works:
  assert.equal(res.status, 2);

  const valid = runRawCli([
    "--cwd",
    fixturePath("critical"),
    "--json",
    "--no-color",
  ]);
  assert.equal(valid.status, 1, `stderr: ${valid.stderr}\nstdout: ${valid.stdout}`);
  const report = JSON.parse(valid.stdout) as FreeReport;
  assert.ok(report.counts.critical > 0);
  assert.equal(report.band, "no_go");
  assert.equal(report.scanHandoff.status, "skipped");
  assert.equal(report.wall.status, "skipped");
  assert.ok(report.findings.length > 0);
  assert.ok(!valid.stdout.includes(genericProviderCredential()));
});

test("CLI exits 0 when no critical findings are present", () => {
  const res = runCli("clean");
  assert.equal(res.status, 0, `stderr: ${res.stderr}\nstdout: ${res.stdout}`);
  const report = parseReport(res);
  assert.equal(report.counts.critical, 0);
  assert.equal(report.counts.high, 0);
  assert.equal(report.band, "launchable");
  assert.equal(report.findings.length, 0);
  assert.equal(report.privateReportUrl, "http://127.0.0.1:9/checklist");
  assert.equal(report.scanHandoff.status, "skipped");
  assert.equal(report.wall.status, "skipped");
  assert.ok(report.score >= 90);
});

test("CLI exits 0 when only non-critical findings are present", () => {
  const res = runCli("non-critical", ["--", ]);
  assert.equal(res.status, 0, `stderr: ${res.stderr}\nstdout: ${res.stdout}`);
  const report = parseReport(res);
  assert.equal(report.counts.critical, 0);
  const nonCritical =
    report.counts.high + report.counts.medium + report.counts.lower;
  assert.ok(nonCritical > 0);
  assert.ok(report.findings.length > 0);
  assert.equal(report.band, "fix_first");
  assert.ok(report.score >= 60 && report.score <= 79);
});

test("human CLI output renders clean, non-critical, and critical diagnoses offline", () => {
  const clean = runHumanCli("clean");
  assert.equal(clean.status, 0);
  assert.match(clean.stdout, /Verdict:\s+LAUNCHABLE/);
  assert.match(clean.stdout, /A clean scan is not a verified-safe app/);
  assert.match(clean.stdout, /Open the free 58-item launch checklist:/);

  const nonCrit = runHumanCli("non-critical");
  assert.equal(nonCrit.status, 0);
  assert.match(nonCrit.stdout, /Verdict:\s+FIX FIRST/);
  assert.match(nonCrit.stdout, /\nFindings:/);
  assert.match(nonCrit.stdout, /AI-builder prompt:/);
  assert.match(nonCrit.stdout, /Verify:/);
  assert.doesNotMatch(nonCrit.stdout, /\$49/);

  const crit = runHumanCli("critical");
  assert.equal(crit.status, 1);
  assert.match(crit.stdout, /Verdict:\s+FIX NOW/);
  assert.match(crit.stdout, /Critical launch debt found/);
  assert.match(crit.stdout, /leak\.ts:1/);
});

test("CLI makes zero network calls by default and with legacy flags", async () => {
  const server = await startSpyServer();
  try {
    for (const flags of [
      [],
      ["--no-telemetry"],
      ["--no-wall"],
      ["--no-publish"],
      ["--proof"],
    ]) {
      const res = runCli("non-critical", ["--base-url", server.baseUrl, ...flags]);
      assert.equal(res.status, 0, res.stderr);
      const report = parseReport(res);
      assert.equal(report.scanHandoff.status, "skipped");
      assert.equal(report.wall.status, "skipped");
      assert.equal(report.privateReportUrl, `${server.baseUrl}/checklist`);
      assert.equal(res.stderr, "");
    }
    assert.equal(
      await server.requestCount(),
      0,
      "CLI must never make remote telemetry or upload calls",
    );
  } finally {
    server.close();
  }
});

test("CLI omits matched source lines and local project identity from JSON output", (t) => {
  const scanRoot = fs.mkdtempSync(path.join(os.tmpdir(), "ssz-private-line-"));
  t.after(() => fs.rmSync(scanRoot, { recursive: true, force: true }));
  fs.mkdirSync(path.join(scanRoot, "src"), { recursive: true });
  fs.writeFileSync(
    path.join(scanRoot, "src", "ai.ts"),
    'const privateContext = "DO_NOT_EXPOSE_MATCHED_SOURCE_LINE"; export const config = { model: "gpt-4-turbo" };\n',
  );

  const res = runCliTarget(scanRoot);
  assert.equal(res.status, 1, `stderr: ${res.stderr}\nstdout: ${res.stdout}`);
  const report = parseReport(res);
  const serialized = JSON.stringify(report);
  assert.equal(serialized.includes(scanRoot), false);
  assert.equal(serialized.includes("DO_NOT_EXPOSE_MATCHED_SOURCE_LINE"), false);
  assert.equal(serialized.includes("const privateContext"), false);

  const modelFinding = report.findings.find(
    (finding) => finding.itemId === "model-freshness",
  );
  assert.ok(modelFinding, "expected model-freshness finding");
  assert.equal(modelFinding.location, "src/ai.ts:1");
  assert.match(modelFinding.evidence ?? "", /matched source line is intentionally omitted/i);
});

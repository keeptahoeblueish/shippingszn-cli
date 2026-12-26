#!/usr/bin/env node
import * as path from "node:path";
import process from "node:process";
import { createRequire } from "node:module";
import { ALL_CHECKS, type Finding } from "./checks.js";
import { listFiles, getTrackedFiles } from "./scan.js";
import { CHECKLIST_ITEMS, permalinkFor, type Severity } from "./items.js";
import { runVisibilityCommand } from "./visibility/command.js";
import {
  assessLaunchReadiness,
  normalizeLaunchFinding,
  type LaunchReadinessSource,
  type NormalizedLaunchFinding,
  type ScoreBandId,
} from "./vendor/launch-readiness/index.js";
import { CHECKLIST_BY_ID } from "./vendor/checklist-data/index.js";

const UNTRACKED_DOWNGRADE: Record<Severity, Severity> = {
  critical: "lower",
  high: "lower",
  medium: "lower",
  lower: "lower",
};

const UNTRACKED_SUFFIX =
  " (Note: this file is not tracked in git, so it cannot leak through a repo push and severity is softened. Re-scan before committing or bundling it.)";

function applyTrackingAwareSeverity(
  findings: Finding[],
  tracked: Set<string> | null,
): Finding[] {
  if (!tracked) return findings;
  return findings.map((f) => {
    if (!f.file) return f;
    if (tracked.has(f.file)) return f;
    const nextSeverity = UNTRACKED_DOWNGRADE[f.severity];
    if (nextSeverity === f.severity) return f;
    return {
      ...f,
      severity: nextSeverity,
      message: f.message + UNTRACKED_SUFFIX,
    };
  });
}

interface CliOptions {
  cwd: string;
  json: boolean;
  baseUrl: string;
  help: boolean;
  version: boolean;
  noColor: boolean;
}

const DEFAULT_BASE_URL = "https://shippingszn.com";
const PKG_VERSION = ((): string => {
  const require = createRequire(import.meta.url);
  const pkg = require("../package.json") as { version: string };
  return pkg.version;
})();

class CliInputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CliInputError";
  }
}

function normalizeBaseUrl(raw: string): string {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new CliInputError(`Invalid --base-url value: ${raw}`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new CliInputError("--base-url must use http:// or https://");
  }
  if (parsed.username || parsed.password) {
    throw new CliInputError("--base-url must not contain credentials");
  }
  parsed.hash = "";
  parsed.search = "";
  parsed.pathname = parsed.pathname.replace(/\/+$/, "") || "/";
  return parsed.toString().replace(/\/+$/, "");
}

function parseArgs(argv: string[]): CliOptions {
  const opts: CliOptions = {
    cwd: process.cwd(),
    json: false,
    baseUrl:
      process.env.SHIPPINGSZN_BASE_URL ??
      process.env.VIBE_LAUNCH_CHECK_BASE_URL ??
      DEFAULT_BASE_URL,
    help: false,
    version: false,
    noColor: !!process.env.NO_COLOR,
  };
  let targetWasSet = false;
  let positionalOnly = false;

  const requireValue = (flag: string, index: number): string => {
    const value = argv[index + 1];
    if (!value || value.startsWith("-")) {
      throw new CliInputError(`${flag} requires a value`);
    }
    return value;
  };

  const setTarget = (raw: string): void => {
    if (targetWasSet) {
      throw new CliInputError("Specify exactly one scan target");
    }
    opts.cwd = path.resolve(raw);
    targetWasSet = true;
  };

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (positionalOnly) {
      setTarget(a);
      continue;
    }
    if (a === "--") {
      positionalOnly = true;
      continue;
    }
    if (a === "--help" || a === "-h") opts.help = true;
    else if (a === "--version" || a === "-v") opts.version = true;
    else if (a === "--json") opts.json = true;
    else if (a === "--no-color") opts.noColor = true;
    else if (
      a === "--no-telemetry" ||
      a === "--no-wall" ||
      a === "--no-publish" ||
      a === "--proof"
    ) {
      // Accepted as backward-compatible no-ops. Scans always run offline.
    } else if (a === "--base-url") {
      opts.baseUrl = requireValue(a, i);
      i += 1;
    } else if (a === "--cwd") {
      setTarget(requireValue(a, i));
      i += 1;
    } else if (a.startsWith("-")) {
      throw new CliInputError(`Unknown option: ${a}`);
    } else {
      setTarget(a);
    }
  }
  opts.baseUrl = normalizeBaseUrl(opts.baseUrl);
  return opts;
}

function color(enabled: boolean) {
  const wrap = (codes: string) => (s: string) =>
    enabled ? `\x1b[${codes}m${s}\x1b[0m` : s;
  return {
    bold: wrap("1"),
    dim: wrap("2"),
    red: wrap("31"),
    yellow: wrap("33"),
    blue: wrap("34"),
    cyan: wrap("36"),
    green: wrap("32"),
    gray: wrap("90"),
  };
}

const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "lower"];

function pluralize(count: number, singular: string, plural = `${singular}s`) {
  return count === 1 ? singular : plural;
}

function findingVerb(count: number) {
  return count === 1 ? "is" : "are";
}

type FreeFinding = Finding &
  NormalizedLaunchFinding & {
    permalink: string;
    itemTitle: string;
  };

function printHelp(): void {
  process.stdout.write(
    `shippingszn v${PKG_VERSION}

Free, read-only offline launch inspector that checks the current project
against high-signal launch-readiness controls.

Usage:
  npx shippingszn@latest [path] [options]
  npx shippingszn@latest visibility <url> [--engines openai,anthropic] [--yes]

Options:
  --json                Output machine-readable score, launch band, severity
                        counts, and complete findings.
  --no-telemetry        Backward-compatible alias. Scans always run offline
                        with zero network calls. (--no-wall is an alias.)
  --proof               Backward-compatible alias (no-op; scans stay offline).
  --base-url <url>      Base URL used to build checklist links.
                        (default: ${DEFAULT_BASE_URL})
  --cwd <path>          Directory to scan. Default: current working directory.
  --no-color            Disable ANSI colors in the human-readable summary.
  -h, --help            Show this help.
  -v, --version         Print version.

The result is free and includes the score, launch band, exact findings,
evidence, fix instructions, AI-builder prompts, verification steps, and links
to the free 58-item launch workbook. Read-only on disk and offline by default
with zero telemetry requests.
The visibility command calls OpenAI and Anthropic locally using keys from
OPENAI_API_KEY and ANTHROPIC_API_KEY. It shows a spend preflight and requires
confirmation before making calls. ShippingSZN never receives those keys.
Exit code non-zero if any critical findings.
`,
  );
}

function scanSource(): Extract<LaunchReadinessSource, "cli" | "github"> {
  return process.env.GITHUB_ACTIONS === "true" ? "github" : "cli";
}

async function run(): Promise<number> {
  const rawArgs = process.argv.slice(2);
  if (rawArgs[0] === "visibility") {
    return runVisibilityCommand(rawArgs.slice(1));
  }
  const opts = parseArgs(rawArgs);
  if (opts.help) {
    printHelp();
    return 0;
  }
  if (opts.version) {
    process.stdout.write(`${PKG_VERSION}\n`);
    return 0;
  }

  const c = color(!opts.noColor && process.stdout.isTTY === true && !opts.json);

  const files = await listFiles(opts.cwd);
  const tracked = getTrackedFiles(opts.cwd);
  const ctx = { rootDir: opts.cwd, files };
  const all: Finding[] = [];
  for (const check of ALL_CHECKS) {
    try {
      const out = await check.run(ctx);
      all.push(...out);
    } catch {
      all.push({
        checkId: `${check.id}:error`,
        itemId: "ai-audit",
        severity: "lower",
        message: `Check ${check.id} could not complete. Re-run the scan after confirming the target is readable.`,
      });
    }
  }

  const trimmedBaseUrl = opts.baseUrl.replace(/\/$/, "");
  const checklistUrl = `${trimmedBaseUrl}/checklist`;
  const trackedAware = applyTrackingAwareSeverity(all, tracked);

  const source = scanSource();
  const enriched: FreeFinding[] = trackedAware.map((f) => {
    const item = CHECKLIST_ITEMS[f.itemId];
    const checklistItem = CHECKLIST_BY_ID[f.itemId];
    const prompt = checklistItem?.cliPrompt;
    const itemTitle = item?.title ?? f.itemId;
    const permalink = permalinkFor(f.itemId, opts.baseUrl);
    const normalized = normalizeLaunchFinding(
      {
        severity: f.severity,
        title: itemTitle,
        body: f.message,
        message: f.message,
        evidence: f.evidence,
        file: f.file,
        line: f.line,
        permalink,
        itemTitle,
      },
      source,
    );
    return {
      ...f,
      severity: normalized.severity,
      title: normalized.title,
      body: normalized.body,
      message: normalized.message,
      evidence: normalized.evidence,
      confidence: normalized.confidence,
      ...(normalized.location ? { location: normalized.location } : {}),
      ...(normalized.file ? { file: normalized.file } : {}),
      ...(normalized.line ? { line: normalized.line } : {}),
      itemTitle,
      permalink,
      whatFailed: prompt?.whatFailed ?? normalized.body,
      whyItBlocksLaunch:
        prompt?.whyItBlocksLaunch ??
        checklistItem?.why ??
        "This launch-readiness gap needs review before public traffic.",
      fixInstructions:
        prompt?.fixInstructions ??
        checklistItem?.steps.join(" ") ??
        "Review the finding, correct the affected launch control, and scan again.",
      aiBuilderPrompt:
        prompt?.aiBuilderPrompt ??
        checklistItem?.prompt ??
        `Fix the ${itemTitle} launch-readiness finding and verify the result.`,
      verificationStep:
        prompt?.verificationStep ??
        "Run shippingszn again and confirm this finding is gone.",
      fixPrompt:
        prompt?.aiBuilderPrompt ??
        checklistItem?.prompt ??
        `Fix the ${itemTitle} launch-readiness finding and verify the result.`,
      verify:
        prompt?.verificationStep ??
        "Run shippingszn again and confirm this finding is gone.",
    };
  });
  enriched.sort((a, b) => {
    const sa = SEVERITY_ORDER.indexOf(a.severity);
    const sb = SEVERITY_ORDER.indexOf(b.severity);
    if (sa !== sb) return sa - sb;
    if (a.itemId !== b.itemId) return a.itemId.localeCompare(b.itemId);
    return a.checkId.localeCompare(b.checkId);
  });

  const totals: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    lower: 0,
  };
  for (const f of enriched) totals[f.severity]++;

  const assessment = assessLaunchReadiness({
    source,
    findings: enriched,
    counts: totals,
  });

  const SCORE_BAND_LABEL: Record<ScoreBandId, string> = {
    blocked: "FIX NOW",
    fix_first: "FIX FIRST",
    verify_first: "VERIFY BEFORE LAUNCH",
    launchable: "LAUNCHABLE",
  };
  const CLI_BAND_ID: Record<
    ScoreBandId,
    "no_go" | "fix_first" | "verify_before_launch" | "launchable"
  > = {
    blocked: "no_go",
    fix_first: "fix_first",
    verify_first: "verify_before_launch",
    launchable: "launchable",
  };
  const band = CLI_BAND_ID[assessment.band.id];
  const bandLabel = SCORE_BAND_LABEL[assessment.band.id];

  if (opts.json) {
    const scoreSummary = {
      score: assessment.score,
      band,
      counts: { ...totals },
      filesScanned: files.length,
      scannerVersion: PKG_VERSION,
      findings: enriched,
      privateReportUrl: checklistUrl,
      wall: { status: "skipped" as const },
      scanHandoff: { status: "skipped" as const },
    };
    process.stdout.write(JSON.stringify(scoreSummary, null, 2) + "\n");
    return totals.critical > 0 ? 1 : 0;
  }

  const bandColor =
    band === "no_go"
      ? c.red
      : band === "fix_first"
        ? c.yellow
        : band === "verify_before_launch"
          ? c.blue
          : c.green;

  process.stdout.write(
    `\n${c.bold("shippingszn")} ${c.dim(`v${PKG_VERSION}`)}\n`,
  );
  process.stdout.write(c.dim(`Scanned ${files.length} files.\n\n`));

  process.stdout.write(
    `${c.bold("Verdict:")} ${bandColor(c.bold(bandLabel))}\n`,
  );
  process.stdout.write(`${c.bold("Readiness Score:")} ${assessment.score}/100\n`);
  process.stdout.write(c.dim("Higher is better.\n\n"));

  process.stdout.write(`${c.bold("Findings detected:")}\n`);
  process.stdout.write(`  ${c.red(`${totals.critical} critical`)}\n`);
  process.stdout.write(`  ${c.yellow(`${totals.high} high`)}\n`);
  process.stdout.write(`  ${c.blue(`${totals.medium} medium`)}\n`);
  process.stdout.write(`  ${c.gray(`${totals.lower} lower`)}\n\n`);

  const totalFindings =
    totals.critical + totals.high + totals.medium + totals.lower;
  if (totalFindings > 0) {
    if (totals.critical > 0) {
      process.stdout.write(c.red("Critical launch debt found.\n"));
      process.stdout.write(
        `This scan found ${totalFindings} ${pluralize(totalFindings, "issue")} that should be fixed before more public traffic.\n\n`,
      );
      process.stdout.write(`${c.bold("What that means:")}\n`);
      process.stdout.write(
        c.dim(
          "Critical launch debt can expose users, break signup or payment paths, or make the launch unsafe until fixed.\n\n",
        ),
      );
    } else {
      process.stdout.write("No critical findings found.\n");
      if (totals.high === 0) {
        process.stdout.write("No high findings found.\n");
      }
      process.stdout.write(
        `But ${totalFindings} ${pluralize(totalFindings, "issue")} ${findingVerb(totalFindings)} still holding this back from a clean day-1 posture.\n\n`,
      );
      process.stdout.write(`${c.bold("What that means:")}\n`);
      if (totals.high > 0) {
        process.stdout.write(
          c.dim(
            "High and medium launch gaps can expose trust gaps, break conversion moments, or make the project feel unfinished.\n\n",
          ),
        );
      } else if (totals.medium > 0) {
        process.stdout.write(
          c.dim(
            "Medium launch gaps usually will not crash the app, but they can make users hesitate, miss conversion moments, or make the project feel unfinished.\n\n",
          ),
        );
      } else {
        process.stdout.write(
          c.dim(
            "Lower launch gaps usually will not break the app, but they can still make the project feel rough or unfinished.\n\n",
          ),
        );
      }
    }
  } else {
    process.stdout.write(
      c.yellow("A clean scan is not a verified-safe app.\n"),
    );
    process.stdout.write(
      c.dim(
        "It means the scanner found nothing in the parts of your stack it can read statically. It does not confirm runtime auth, row-level-security scoping, rotated leaked keys, or business logic. Treat a clean result as a pre-launch signal, not a guarantee, and re-run it after AI-assisted changes.\n\n",
      ),
    );
  }

  if (totalFindings > 0) {
    process.stdout.write(`${c.bold("Findings:")}\n\n`);
    for (const finding of enriched) {
      const location = finding.location ?? finding.file;
      process.stdout.write(
        `${c.bold(`[${finding.severity.toUpperCase()}] ${finding.title}`)}\n`,
      );
      if (location) process.stdout.write(`${c.dim(`Location: ${location}`)}\n`);
      process.stdout.write(`Evidence: ${finding.evidence}\n`);
      process.stdout.write(`Why it matters: ${finding.whyItBlocksLaunch}\n`);
      process.stdout.write(`Fix: ${finding.fixInstructions}\n`);
      process.stdout.write(`AI-builder prompt: ${finding.aiBuilderPrompt}\n`);
      process.stdout.write(`Verify: ${finding.verificationStep}\n\n`);
    }
  } else {
    process.stdout.write(
      c.green("No automated findings detected. Nothing to remediate.\n"),
    );
  }

  process.stdout.write(
    `${c.bold("Open the free 58-item launch checklist:")} ${c.cyan(checklistUrl)}\n\n`,
  );

  return totals.critical > 0 ? 1 : 0;
}

run().then(
  (code) => {
    process.exitCode = code;
  },
  (err) => {
    process.stderr.write(
      `shippingszn failed: ${err instanceof Error ? err.message : String(err)}\n`,
    );
    process.exitCode = 2;
  },
);

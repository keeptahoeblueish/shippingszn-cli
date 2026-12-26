import * as path from "node:path";
import { isTextFile, readFileSafe } from "../scan.js";
import type { CheckContext, Finding } from "./types.js";
import {
  findLine,
  isLikelyNonRuntimePath,
  isScanExempt,
  lineContainsIgnoreMarker,
  relPosix,
} from "./helpers.js";
import { makeFinding } from "./make-finding.js";

/**
 * Hardcoded AI model IDs rot. Providers retire older generations and dated
 * snapshots on a regular cadence, and calls to retired IDs fail at runtime.
 *
 * Evergreen design:
 * 1. Known retired legacy model IDs (all retired on or before late 2026) flag
 *    critical. No future "scheduled" dates are stored here so this rule never
 *    goes stale.
 * 2. Any literal model ID ending in a dated snapshot (-YYYY-MM-DD or -MMDD)
 *    flags lower so teams drive model selection from configuration or stable
 *    aliases instead of hardcoded snapshot literals.
 */
interface RetiredModel {
  id: string;
  date: string;
  provider: string;
}

const RETIRED_MODELS: readonly RetiredModel[] = [
  { id: "gpt-5-chat-latest", date: "2026-07-23", provider: "OpenAI" },
  { id: "gpt-5-codex", date: "2026-07-23", provider: "OpenAI" },
  { id: "gpt-5.1-codex", date: "2026-07-23", provider: "OpenAI" },
  { id: "gpt-5.1-codex-max", date: "2026-07-23", provider: "OpenAI" },
  { id: "gpt-5.1-codex-mini", date: "2026-07-23", provider: "OpenAI" },
  { id: "o3-deep-research", date: "2026-07-23", provider: "OpenAI" },
  { id: "o4-mini-deep-research", date: "2026-07-23", provider: "OpenAI" },
  { id: "gpt-3.5-turbo-0125", date: "2026-10-23", provider: "OpenAI" },
  { id: "gpt-4-0613", date: "2026-10-23", provider: "OpenAI" },
  { id: "gpt-4-turbo", date: "2026-10-23", provider: "OpenAI" },
  { id: "gpt-4o-2024-05-13", date: "2026-10-23", provider: "OpenAI" },
  { id: "gpt-4.1-nano", date: "2026-10-23", provider: "OpenAI" },
  { id: "o1", date: "2026-10-23", provider: "OpenAI" },
  { id: "o3-mini", date: "2026-10-23", provider: "OpenAI" },
  { id: "o4-mini", date: "2026-10-23", provider: "OpenAI" },
  { id: "gpt-image-1", date: "2026-10-23", provider: "OpenAI" },
  { id: "chatgpt-4o-latest", date: "2026-02-17", provider: "OpenAI" },
  { id: "claude-3-opus", date: "2026-01-05", provider: "Anthropic" },
  { id: "claude-3-haiku", date: "2026-04-20", provider: "Anthropic" },
  { id: "claude-sonnet-4", date: "2026-06-15", provider: "Anthropic" },
  { id: "claude-opus-4", date: "2026-06-15", provider: "Anthropic" },
  { id: "claude-opus-4-1", date: "2026-08-05", provider: "Anthropic" },
  { id: "gemini-2.0-flash", date: "2026-06-01", provider: "Google" },
  { id: "gemini-2.0-flash-001", date: "2026-06-01", provider: "Google" },
  { id: "gemini-2.0-flash-lite", date: "2026-06-01", provider: "Google" },
  { id: "gemini-2.0-flash-lite-001", date: "2026-06-01", provider: "Google" },
  { id: "gemini-2.5-pro", date: "2026-10-16", provider: "Google" },
  { id: "gemini-2.5-flash", date: "2026-10-16", provider: "Google" },
  { id: "gemini-2.5-flash-lite", date: "2026-10-16", provider: "Google" },
];

const RETIRED_BY_LENGTH = [...RETIRED_MODELS].sort(
  (a, b) => b.id.length - a.id.length,
);

const MODEL_KEY =
  /\b(model|model_id|model_name|modelname|deployment|engine)\b\s*[:=]/i;

const MODEL_LITERAL =
  /["'`]((?:gpt-|o[1-9]|claude-|gemini-|text-embedding-|dall-e|davinci|chatgpt-)[\w.\-]*)["'`]/gi;

const DATED_SNAPSHOT = /-(?:20\d{2}-\d{2}-\d{2}|\d{4})$/;

const CODE_EXTS = new Set([
  ".ts",
  ".tsx",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".py",
  ".rb",
  ".go",
  ".java",
  ".kt",
  ".php",
  ".cs",
  ".rs",
  ".env",
]);

function classify(
  candidate: string,
): { status: "retired"; hit: RetiredModel } | { status: "dated" } | null {
  const lower = candidate.toLowerCase();
  for (const dep of RETIRED_BY_LENGTH) {
    if (lower === dep.id) {
      return { status: "retired", hit: dep };
    }
    if (lower.startsWith(`${dep.id}-`)) {
      const suffix = lower.slice(dep.id.length);
      if (DATED_SNAPSHOT.test(suffix)) {
        return { status: "retired", hit: dep };
      }
    }
  }
  if (DATED_SNAPSHOT.test(lower)) return { status: "dated" };
  return null;
}

function safeLifecycleEvidence(
  verdict: NonNullable<ReturnType<typeof classify>>,
): string {
  if (verdict.status === "retired") {
    return `Matched model-lifecycle category: retired; provider: ${verdict.hit.provider}; lifecycle date: ${verdict.hit.date}. The matched source line is intentionally omitted.`;
  }
  return "Matched model-lifecycle category: dated snapshot. The matched source line is intentionally omitted.";
}

export async function checkModelFreshness(
  ctx: CheckContext,
): Promise<Finding[]> {
  const findings: Finding[] = [];
  for (const file of ctx.files) {
    if (!isTextFile(file)) continue;
    if (isScanExempt(file.relPath)) continue;
    if (isLikelyNonRuntimePath(file.relPath)) continue;
    const ext = path.extname(file.relPath).toLowerCase();
    if (!CODE_EXTS.has(ext)) continue;
    const content = await readFileSafe(file);
    if (!content) continue;
    if (!MODEL_KEY.test(content)) continue;

    let lineStart = 0;
    for (const rawLine of content.split("\n")) {
      const lineOffset = lineStart;
      lineStart += rawLine.length + 1;
      if (!MODEL_KEY.test(rawLine)) continue;
      MODEL_LITERAL.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = MODEL_LITERAL.exec(rawLine)) !== null) {
        const candidate = m[1] as string;
        const charIndex = lineOffset + m.index;
        if (lineContainsIgnoreMarker(content, charIndex)) continue;
        const verdict = classify(candidate);
        if (!verdict) continue;

        if (verdict.status === "retired") {
          findings.push(
            makeFinding({
              checkId: "model-freshness",
              itemId: "model-freshness",
              severity: "critical",
              message: `Model "${candidate}" was retired by ${verdict.hit.provider} on ${verdict.hit.date}. Calls to it fail at runtime.`,
              file: relPosix(file.relPath),
              line: findLine(content, charIndex),
              evidence: safeLifecycleEvidence(verdict),
            }),
          );
        } else {
          findings.push(
            makeFinding({
              checkId: "model-freshness",
              itemId: "model-freshness",
              severity: "lower",
              message: `Model "${candidate}" is a pinned dated snapshot. Dated snapshots retire on a schedule; drive the model ID from configuration or a stable alias instead of a hardcoded literal.`,
              file: relPosix(file.relPath),
              line: findLine(content, charIndex),
              evidence: safeLifecycleEvidence(verdict),
            }),
          );
        }
      }
    }
  }
  return findings.slice(0, 25);
}

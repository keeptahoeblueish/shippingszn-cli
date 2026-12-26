# shippingszn

Free, read-only offline launch inspection for AI-built apps. It scans your
working tree locally, finds common launch blockers, and prints the evidence,
fix instructions, AI-builder prompt, and verification step for every finding.

```bash
npx shippingszn@latest
```

Every scan runs offline on your machine with zero telemetry uploads.

## Launch scan

```text
shippingszn [path] [options]

  --json                Machine-readable score, launch band, counts, and findings.
  --no-telemetry        Backward-compatible alias (scans are always offline).
  --no-wall             Backward-compatible alias (scans are always offline).
  --proof               Backward-compatible alias (no-op; scans stay offline).
  --base-url <url>      Base URL for checklist links.
  --cwd <path>          Directory to scan. Default: current directory.
  --no-color            Disable terminal colors.
  -h, --help            Show help.
  -v, --version         Print version.
```

Each finding includes its severity, title, sanitized relative file location and
evidence, why it blocks launch, concrete fix instructions, a prompt for your AI
builder, and a verification step. Pair the scan with the free 58-item browser
workbook at `https://shippingszn.com/checklist`.

## Local AI visibility with BYOK

Visibility checks call providers directly from your machine with your own API
keys. ShippingSZN never receives or stores those keys.

```bash
export OPENAI_API_KEY=...
export ANTHROPIC_API_KEY=...
npx shippingszn@latest visibility https://example.com

# Non-interactive execution requires explicit confirmation:
npx shippingszn@latest visibility https://example.com \
  --engines openai,anthropic --yes --output ./shippingszn-visibility
```

The preflight lists selected and missing providers, prompt count, maximum call
count, and warns that your provider account may be charged. Compiled limits are
five prompts per provider, fifteen answer calls total, concurrency of two, one
retry for transient failures, and a 45-second request timeout.

Keys are accepted only through `OPENAI_API_KEY` and `ANTHROPIC_API_KEY`.
Credential command-line flags are rejected because process listings and shell
history can expose them. Reports write locally as JSON and Markdown into a new
or empty output directory. Missing providers produce explicit partial coverage;
ShippingSZN never substitutes an operator account.

## Privacy

Launch scans execute strictly offline on your machine and make zero network
requests. Your repository URL, project name, paths, source code, and secrets
never leave your machine.

## Coding agent skill

This repository includes `SKILL.md` so coding agents (Claude Code, Codex,
Cursor, Antigravity) can invoke `npx shippingszn@latest --json` as a pre-launch
audit step.

## Coverage

Checks include hardcoded credentials, environment-file exposure, crawl assets,
browser security headers, unsafe code patterns, auth/OTP readiness, rate
limits, paid-API spend guards, file uploads, payment webhook validation,
dependency integrity, error monitoring, legal pages, retired or pinned dated AI
model IDs, placeholder content, and unfinished-work markers.

The scanner respects `.gitignore`. Inline `shippingszn:ignore` and
`shippingszn:ignore-next-line` markers suppress eligible code-pattern findings;
hardcoded-secret findings cannot be suppressed.

A clean result is not a launch certificate. Runtime behavior, database
row-level-security policies, provider dashboards, and authenticated journeys
still require end-user verification.

## Exit codes

- `0`: no Critical findings, or a completed visibility scan.
- `1`: one or more Critical launch findings.
- `2`: invalid input, unconfirmed visibility spend, or scanner error.

License: MIT

## Business knowledge

[Business documentation](docs/business/README.md) explains this component, its public source contract, and known limits independently of agent configuration.

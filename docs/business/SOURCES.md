# Business documentation sources

Reviewed on 2026-12-26. This public document uses only files in the generated
repository. It contains no private records, local agent memory, credentials,
or account details.

| Source path | Date/status | Knowledge retained | Canonical destination | Conflict/disposition |
|---|---|---|---|---|
| [Package README](../../README.md) | Current source contract, reviewed 2026-12-26 | Free offline findings, audience, BYOK, privacy and limits | README.md, Purpose through Constraints | Source description; registry state needs separate verification. |
| [Agent Skill](../../SKILL.md) | Current generated skill guide | Offline JSON pre-launch audit workflow for coding agents | README.md, Purpose / Customers | Read-only guidance; does not bypass human production signoff. |
| [CLI source](../../src/index.ts) | Current generated implementation | Complete findings, offline execution, backward-compatible flags | README.md, Workflows / Constraints | No network calls during launch scans. |
| [Visibility command](../../src/visibility/command.ts) | Current generated implementation | Provider selection, spend confirmation, credential-flag rejection, local reports | README.md, Products / Workflows / Constraints | Provider charges require confirmation; missing providers are disclosed. |
| [Export manifest](../../export-manifest.json) | Generated for this source commit | Version, source commit, cleanliness, file hashes | README.md, Systems / Open questions | Identifies the export, not the npm latest tag. |
| [Package metadata](../../package.json) | Generated package contract | Distribution identity and npm file allowlist | README.md, Purpose / Systems | Full source docs and skill stay in this repository. |
| [Export verifier](../../scripts/verify-export.mjs) | Generated verification contract | Manifest completeness, privacy boundaries, installed artifact, clean provenance | README.md, Source map / Open questions | Verification does not publish npm. |
| [License](../../LICENSE) | Existing public license | Source licensing | README.md, Source map | MIT license preserved. |

## Checked locations and gaps

- Reviewed the README, SKILL.md, package contract, manifest/verifier, launch
  command, and visibility command represented by this export.
- No private records, machine-local memory, customer data, or credentials
  are included.
- The supported exporter and hash manifest include these business files.
  Generating them does not publish npm.

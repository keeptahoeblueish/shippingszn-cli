# ShippingSZN CLI business documentation

Source contract reviewed on 2026-12-26. This document describes the generated
source; it does not establish what a registry or website currently serves.
No private business records or machine-local agent memory are included.

## Purpose and scope

ShippingSZN is a free, read-only offline launch inspector for developers and
founders shipping AI-built applications. This repository contains standalone
source for the `shippingszn` npm package and its companion `SKILL.md` agent
skill. It is an open-source reference tool, not a separate paid business.

## Customers and users

Developers, founders, and AI coding agents inspecting applications before
launch in a local terminal or continuous-integration workflow.

## Products, services and business model

The source provides complete findings, evidence, fix instructions, AI-builder
prompts, and verification steps for free with zero telemetry or server uploads.
Optional local visibility uses the user's own OpenAI or Anthropic credentials;
calls may incur provider charges and require explicit spend confirmation. The
manifest's version identifies this export, not the registry's `latest` version.

## Core business workflows

1. Inspect a local working tree offline without modifying its files or making
   network calls.
2. Review the score, severity counts, launch band, and complete findings.
3. Apply remediation, rescan locally, and verify owner-only controls in the
   static browser checklist at `https://shippingszn.com/checklist`.

For visibility, choose providers, review the preflight, confirm spend, and keep
JSON and Markdown reports locally. Missing providers mean explicit partial
coverage; ShippingSZN does not substitute its own provider account.

## Adopted decisions and constraints

Launch scans run 100% offline by default. Output excludes raw matched source
lines, absolute project paths, and unredacted secrets. Legacy flags such as
`--no-telemetry`, `--no-wall`, and `--proof` remain accepted as no-ops so
existing CI pipelines continue working without modification.

Provider keys are accepted only through environment variables, never credential
command-line flags. Visibility responses stay local on disk. The inspector does
not auto-fix a project, verify live authentication journeys, or inspect cloud
provider dashboards. A clean scan is not a launch certificate, security
certification, or compliance attestation.

## Systems of record

| Record | Authoritative home |
|---|---|
| Public component context | This document and the linked source contract |
| Exported source provenance | [Export manifest](../../export-manifest.json) |
| Inspected project content | User's own working tree |
| Local visibility credentials and reports | User's machine |
| Interactive 58-item checklist | Static site at `https://shippingszn.com/checklist` (`localStorage`) |
| Published package version | npm registry, independently verified for a release |

## Terminology

**Finding:** issue with severity, evidence, and remediation. **Launch band:**
summary readiness category. **BYOK:** bring your own provider key for local
visibility checks.

## Source map and conflicts

[SOURCES.md](SOURCES.md) lists only files in this generated repository. Its
README and implementation describe free offline findings and local visibility.
Older published versions (`<=0.12.0`) defaulted to remote handoff and Wall
requests. A source export does not prove npm publication.

## Open questions

Every source file, including these business documents and `SKILL.md`, is
included in the generated hash manifest. Private records and agent memories are
outside this public repository.

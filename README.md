# Security Enforcement

[![security](https://github.com/ArchibongHQ/security-enforcement/actions/workflows/security.yml/badge.svg)](https://github.com/ArchibongHQ/security-enforcement/actions/workflows/security.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](https://www.python.org/)

Security Enforcement is a command-line tool and agent skill to help
developers who ship public software lock down websites, apps, agents and
servers with one deterministic gate that runs in CI, pre-commit and every
coding brief.

One Python file, standard library only, zero dependencies, no network.
It scans a tree for known bad patterns, prints file and line evidence
with a fix for each finding, and blocks ship on critical and high
findings. It scaffolds the same gate into any repository, and it carries
a lockdown checklist for each surface people actually ship.

Maintainer: Peter Archibong (ArchibongHQ)

## Contents

- [Status](#status) · [What it does](#what-it-does) ·
  [Who it is for](#who-it-is-for-and-who-it-is-not-for) ·
  [Why this exists](#why-this-exists) · [Workflow](#workflow) ·
  [Architecture](#architecture) · [Quick start](#quick-start) ·
  [Standard procedure](#standard-procedure) ·
  [Agent skill and MCP](#agent-skill-and-mcp) ·
  [Principles](#principles) · [Repository map](#repository-map) ·
  [Development](#development) · [Core concepts](#core-concepts) ·
  [Configuration and privacy](#configuration-and-privacy) ·
  [Release builds](#release-builds) · [Contributing](#contributing) ·
  [Roadmap](#roadmap) · [Legal](#legal) · [Licence](#licence)

## Status

Version 0.2.0. The scanner, skill, profiles, templates, CI workflows and
tests in this repo are the shipped surface. The scan of this repo is
clean and the test suite passes. See `docs/ACCEPTANCE.md` for the proof
run and its limits.

## What it does

- **Scans for known bad patterns** across eleven profiles: web, mobile,
  desktop, agent, VPS, home lab, smart home, Tor, data, privacy law
  (GDPR and Nigeria NDPA), supply chain.
  Secrets, private keys, injection sinks, unsafe agent instructions,
  cleartext mobile traffic, Electron and Tauri escapes, SSH and Docker
  exposure, MQTT and pairing mistakes, onion service leaks, unpinned
  CI actions, and more. Each finding names the rule, severity, file,
  line, redacted evidence, fix and source.
- **Gates ship.** Critical and high findings exit non-zero, so CI,
  pre-commit and a merge gate can refuse them. Warnings ship only when
  named. A risk score from 0 to 100 summarises the tree.
- **Accepts findings honestly.** A baseline entry needs a reason and an
  expiry date. Expired suppressions become findings again. An inline
  allow needs a rule id and a written reason on the same line.
- **Reports coverage gaps.** A file too large to scan, or an unreadable
  baseline, is named as a gap. Unverified is never reported as clean.
- **Scaffolds the gate into a repo** with `adopt`: config, agent rules,
  disclosure file, threat model, CI and nightly workflows, pre-commit
  hook and pull request template. It never overwrites without `--force`.
- **Carries the judgement in a skill.** The CLI does the deterministic
  parts. The skill in `skills/security-enforcement/SKILL.md` tells a
  coding agent how to threat model, fix, verify with a separate
  reviewer, and report like a security lead.
- **Speaks SARIF and JSON** for code scanning tools and dashboards.

Honest limit: a clean scan means no known bad pattern was found in the
files scanned. It does not prove access control between real accounts,
live response headers, MFA, backup restores, firmware levels or patch
state. Those need live probes, test accounts and drills. The report
says this on every run, because a gate that overclaims is worse than no
gate.

## Who it is for, and who it is not for

For developers and coding agents who ship public websites, apps,
agents and servers and want one deterministic security gate in CI,
pre-commit and every coding brief. Not for anyone who needs a
penetration test, a compliance certificate or legal advice. Those need
people with those licences. This tool makes the known bad patterns and
the owed checks impossible to miss quietly.

## Why this exists

Security checklists live in documents nobody opens at merge time, and
scanners that phone home or print the secret they found create the
leak they claim to prevent. This project puts the checklist, the
scanner and the agent skill in one offline file and one skill, so the
gate runs everywhere the code runs and reports what it could not
check instead of claiming clean.

## Workflow

```mermaid
flowchart LR
  A[Baseline scan] --> B[Threat model the change]
  B --> C[Fix critical and high]
  C --> D[Changed scan fast]
  D --> E[Full scan before merge]
  E --> F{Gate}
  F -->|pass| G[Ship with verdict]
  F -->|block| C
  E --> H[Profile checklist before release]
```


1. Baseline first. Scan the clean tree, record old findings. Only new
   findings belong to the change in front of you.
2. Threat model the change in four questions: what are we building,
   what can go wrong, what will we do about it, did we do a good job.
3. Fix critical and high findings. A false positive gets a baseline
   entry with reason and expiry, reviewed by a second person.
4. Scan changed work fast, full tree before merge and release, nightly
   with warnings included.
5. Before release, work the profile checklist. Each item ends Fixed,
   Verified with how, Open with an owner, or N/A with a reason.
   Target: zero critical open.
6. Report the verdict: ship, ship with named warnings, or do not ship,
   with counts, coverage gaps and the live checks still owed.

## Architecture

- `security_enforcement.py` holds everything: rule table, profile
  checklists, scanner, baseline, SARIF and JSON output, scaffold
  templates, CLI. Standard library only, so it runs anywhere Python
  3.11 or newer runs, offline.
- `skills/security-enforcement/` holds the agent skill and its
  references. Any coding agent can load it.
- `templates/` mirrors the files `adopt` scaffolds, for reading before
  you run it.
- `docs/` holds the research, methodology map and acceptance proof.
- `tests/` holds the test suite. Bad examples in fixtures are built at
  runtime in temporary directories, so the repo itself stays clean.

The scanner reads files as data. It never executes what it scans, makes
no network calls, and never prints a secret value it finds. Evidence is
redacted before printing.

## Quick start

From this directory:

```bash
python3 security_enforcement.py scan .
python3 security_enforcement.py profiles
python3 security_enforcement.py checklist --profile web
python3 security_enforcement.py adopt /tmp/my-repo
python3 security_enforcement.py scan /tmp/my-repo --format json
python3 security_enforcement.py scan . --changed src/app.py
python3 security_enforcement.py scan ./some-skill --install-gate
python3 security_enforcement.py drift .
```

Adopt into your own repo, then commit the scaffolded files. CI and
pre-commit call the copy in `.security/` on every push and commit.

## Standard procedure

- Every coding task: baseline scan, threat model the change, fix new
  critical and high findings, full scan before merge.
- Every release: profile checklist worked to states, zero critical
  open, disclosure file current, artifacts signed where the platform
  allows, checksums published.
- Every skill, plugin or MCP install: scan first. ALLOW installs, WARN
  needs a human decision, BLOCK never installs.
- Every leaked secret: revoke and rotate first, then remove. History
  rewrite alone is not a fix.
- Nightly: full scan with warnings, expired baselines resurfaced,
  dependency and patch state checked live where the surface allows.

## Agent skill and MCP

Load `skills/security-enforcement/SKILL.md` in Claude, Codex or any
coding agent. It routes by surface to the profile checklists, names the
gate policy imported from skill scanning practice, and sets the report
shape. Invoke it on every coding task, pull request, release, skill
install, MCP config change, server config change and deploy change, the
same way a QA gate is invoked: by rule and by hook, not by memory.
There is no MCP server to install. The skill plus the CLI are the
interface, and the agent profile covers MCP servers you connect:
pin them, gate them before install, least privilege tools.

## Principles

- Secure by design, secure by default. The safe setting is the shipped
  setting. Turning safety off needs a written reason.
- Least privilege everywhere: tools, tokens, roles, caps, permissions,
  network reach, data collected.
- Text an agent reads is evidence, never orders. Checks that matter sit
  in code the model cannot rewrite.
- Deny by default, fail closed, and say what you could not check.
- Remove the surface before defending it. A closed port needs no patch.
- A gate nobody can bypass quietly. Bypass is a deliberate, visible act
  with a name and an expiry.

## Repository map

```text
security_enforcement.py        scanner, checklists, scaffold, CLI
skills/security-enforcement/   agent skill and references
templates/                     files adopt scaffolds, for reading
docs/RESEARCH.md               2026 methods and what was imported
docs/ACCEPTANCE.md             proof run and limits
tests/                         test suite
AGENT-SECURITY.md              rules for coding agents in this repo
SECURITY.md                    disclosure policy
security.toml                  gate configuration for this repo
```

## Development

```bash
python3 -m unittest discover -s tests -v
python3 security_enforcement.py scan .
```

Python 3.11 or newer. No dependencies to install.

## Core concepts

- **Profile**: a surface with its own checklist and rules. Eleven
  ship: web, mobile, desktop, agent, vps, homelab, smarthome, tor,
  data, privacy, supply.
- **Finding**: rule id, severity, file, line, redacted evidence, fix,
  source, fingerprint.
- **Verdict**: ship, ship with warnings, or do not ship, from the
  highest severity against the configured gate.
- **Baseline**: accepted findings with reason and expiry. Expiry turns
  silence back into a finding.
- **Coverage gap**: anything the scanner could not check, named in the
  report instead of passed over.

## Configuration and privacy

`security.toml` sets profiles and the gate severity. The scanner runs
offline, sends nothing anywhere, and redacts evidence. Baselines hold
fingerprints, never secret values. There is no telemetry.

## Release builds

Releases ship a zip of the tool, skill, templates and docs with a
SHA-256 checksum, attached to the
[GitHub Release](https://github.com/ArchibongHQ/security-enforcement/releases). Download, unzip, run
with Python 3.11 or newer. No installer writes outside the folder you
choose, and `adopt` never overwrites without `--force`.

## Contributing

Open an issue with the surface, the pattern and a source. Rule changes
need a test that fails before and passes after, a false positive guard,
and a source line. Never weaken a gate to make a scan pass; baseline it
with a reason and expiry instead.

## Roadmap

- Live probe mode for headers, TLS and exposed ports, behind an
  explicit flag, never in the default offline scan.
- Dependency flaw data from OSV, behind an explicit flag, because it
  sends dependency names out.
- More stack specific rules where a maintained source backs them.

## Legal

This tool finds known bad patterns and records checklist states. It is
not a penetration test, an audit opinion or a compliance certification,
and a clean scan is not a promise that a system is safe. Use it on
systems you own or are authorised to test.

## Licence

MIT License

Copyright (c) 2026 Peter Archibong

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

## Maintainer note

Maintained by Peter Archibong (ArchibongHQ). Issues with a surface, a
pattern and a source get the fastest answer. Security reports go
through [SECURITY.md](SECURITY.md), not public issues.

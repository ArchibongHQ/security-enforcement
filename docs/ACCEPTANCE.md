# Acceptance proof

Date: 17 December 2026. Run locally on the shipped tree.

## Test suite

40 tests, all passing. Coverage: secret shapes with redaction, env and
key files, dangerous code, SQL string building, HTML sinks, TLS and
CORS, debug and bind, weak password hashing, agent instruction
override and hidden unicode, credential harvesting, mobile cleartext
backup and debuggable, Electron escapes, SSH and Docker exposure,
Tor single hop and identity key, home default password and UPnP,
unpinned CI actions and write all permissions, remote script piping,
clean tree passes, inline allow needs a reason, baseline expiry
resurfaces findings, profile detection, checklist completeness for
all ten profiles, SARIF shape, adoption scaffolds and never
overwrites, adopted workflow gates on the scan, prose ban and public
name ban across the repo.

## Seeded bad tree

A temporary tree seeded across surfaces (web code, skill text, SSH
config, Docker compose, torrc, MQTT config, CI workflow) produced
13 findings, risk score 100, verdict do-not-ship, exit code 2.
Rules fired: SEC014, SEC016, SEC017, SEC030, SEC060, SEC061, SEC062,
SEC063, SEC070, SEC071, SEC082, SEC090, SEC091. Profiles detected:
agent, vps, tor, data, supply.

## Self scan

Scanning this repository: 0 findings, risk score 0, verdict ship,
exit code 0. Profiles detected: agent, data, supply.

## Independent review

A separate reviewer seeded bad and clean trees across every surface
and returned do not ship on the first build: evidence could print a
secret value, a wrong path or skipped folder passed silently, a
critical finding could be suppressed with no trace, and the config
and printed verdict disagreed with the code. Those blockers were
fixed and covered by new tests: secret evidence withheld, missing
root refused, skipped directories and suppressions named in every
report, secret and key rules cannot be suppressed, baseline reason,
reviewer and 90 day cap enforced, config read, verdict follows the
gate, multiline formats scanned, adoption refuses symlinks.

## Limits of this proof

Seeded patterns prove the rules fire on known shapes. They do not
prove detection of novel attacks, and a clean self scan does not
prove this tool is safe. Live checks, dependency flaw data and human
review remain owed on any real surface, as the report states.

## Version 0.2.0, privacy profile

Added after a direct question about GDPR cover. The data profile
covered minimisation, retention, deletion and breach readiness, but
named no privacy law. Version 0.2.0 adds an eleventh profile,
privacy, with 17 checklist items across GDPR and the Nigeria Data
Protection Act 2023 with its GAID directive: lawful basis, consent,
privacy notice, rights within one month, erasure and export, DPIA,
processor contracts, transfers, 72 hour breach notification, DPO and
registration, cookies, children and sensitive data, marketing and
automated decisions, evidence file. New scanner rules flag pre-ticked
consent boxes, third party trackers, and personal data collection
with no privacy notice found. This is a checklist and scanner, not
legal advice and not a compliance certificate.

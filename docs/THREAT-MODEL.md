# Threat model: Security Enforcement itself

## What are we building

A scanner and skill that other people run on their own trees and
install into their agents. What must never happen: the scanner
executes scanned code, prints a found secret, sends file content
anywhere, or reports a partial scan as clean. The skill must never
carry hidden instructions, because it will be trusted by agents.

## Trust boundaries

- Scanned tree to scanner: every file is hostile data.
- Scanner to report: evidence crosses into logs and pull requests.
- Skill text to agent: instructions cross into a trusted context.
- Repo to release: zip and checksum cross to user machines.
- CI to repo: workflow token crosses into write access.

## What can go wrong, and what we do

- Spoofing: a fake release or skill copy. Control: checksummed
  release from the official repo, pinned versions.
- Tampering: rule table weakened to pass a scan. Control: tests per
  rule, second reviewer, baseline expiry, gate changes named in the
  pull request.
- Repudiation: a suppression with no owner. Control: reason and
  expiry required, expired entries resurface as findings.
- Information disclosure: secret value printed in evidence, or file
  content sent to a provider. Control: redaction before printing,
  offline by default, no model stage in the gate.
- Denial of service: huge or hostile files stall the scan. Control:
  size cap with a named coverage gap, no execution, bounded patterns.
- Elevation of privilege: scanned text instructs the agent, or the
  skill itself carries hidden orders. Control: scanned text is data,
  skill scanned by the same gate plus an external skill scanner
  before install, hidden unicode is a finding.
- Privacy: personal data in reports. Control: file and line only,
  redacted evidence, no telemetry.

## Did we do a good job

Test suite covers each rule family, redaction, baseline expiry,
adoption without overwrite, SARIF shape and prose bans. Acceptance
proof in docs/ACCEPTANCE.md. Open: live probe mode and dependency
flaw data are roadmap items behind explicit flags, owned by the
maintainer.

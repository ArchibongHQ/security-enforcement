# Gate policy

Imported from skill scanning practice, adapted to every surface.

## Verdicts

- Ship: no findings at or above the gate severity, coverage gaps named.
- Ship with warnings: only medium and low findings, each named with an
  owner or a baseline expiry.
- Do not ship: any critical or high finding, an unreadable gate file,
  or a coverage gap on a surface that is about to go public.

Risk score: critical 50, high 25, medium 10, low 5, capped at 100.
Bands for reading the score: 0 to 20 low, 21 to 50 caution, 51 to 80
high, 81 to 100 critical. The score summarises; the verdict decides.

## Install gate for skills, plugins and MCP servers

- ALLOW: scan clean, pinned version, descriptions match behaviour.
  Install.
- WARN: caution findings, or coverage gaps with no proven bad pattern.
  Pause. A human decides, in writing, with an expiry to recheck.
- BLOCK: proven bad pattern, scan error, or a gate that sent content
  to a model provider. Do not install. No agent override.

## Suppressions

- Baseline entries carry fingerprint, rule, path, reason and expiry.
- Expired or reasonless entries become findings again.
- Inline allows carry rule id and a written reason on the same line.
- A second person reviews suppressions on critical and high rules.
- Suppression is a decision with a date, never a delete key.

## Evidence

Reports name file and line and redact values. A scanner that prints a
found secret into CI logs has caused the breach it was hired to stop.

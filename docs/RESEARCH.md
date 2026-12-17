# Research: 2026 security methods behind Security Enforcement

Date: 17 December 2026. Method: current standards and guidance checked
against at least two sources where a rule depends on them, plus two
independent research slices, one on skill scanning, Tor and agentic
risk, one on scanner checkable lockdown rules per surface. Where
sources disagreed on counts, rule ids were kept and counts dropped.

## The spine

- OWASP Top 10:2025 governs web risk through the decade: broken access
  control first, security misconfiguration second, software supply
  chain failures third, mishandling of exceptional conditions tenth.
  SSRF now sits inside broken access control.
- OWASP ASVS 5.0 is the verification standard for web apps. Level 2 is
  the target for most applications that hold sensitive data.
- OWASP MASVS covers mobile storage, crypto, auth, network, platform,
  code, resilience and privacy.
- OWASP Top 10 for LLM Applications 2026 renumbered the 2025 list:
  prompt injection and sensitive disclosure stay first and second,
  excessive agency rose to third, improper output handling fell to
  tenth in rank while reported harm rose. Cite the year with the id.
- OWASP Top 10 for Agentic Applications 2026, ASI01 to ASI10: goal
  hijack, tool misuse, identity and privilege abuse, agentic supply
  chain, unexpected code execution, memory and context poisoning,
  insecure inter agent communication, cascading failures, human agent
  trust exploitation, rogue agents.
- NIST SP 800-63B-4, final July 2025: passwords 15 characters alone or
  8 with MFA, allow at least 64, no composition rules, no forced
  rotation, breach blocklist, a phishing resistant option such as
  passkeys at AAL2, session secrets at least 64 bits, codes single use
  and short lived.
- NIST SSDF SP 800-218 v1.1 final, v1.2 in draft: prepare, protect,
  produce, respond. The GenAI profile adds data and model protection.
- CISA Secure by Design: eliminate whole flaw classes, MFA on, no
  default passwords, disclosure path, accurate vulnerability records,
  logging that reaches a human.
- SLSA v1.2: build track and source track. Provenance, hardened
  builds, branch protection and review as separate attestable claims.
- OpenSSF Scorecard and Baseline: automated repo posture checks,
  pinned actions, signed releases, licence and security contact floor.
- CIS Benchmarks Level 1 as the practical server floor, Level 2 where
  the surface is sensitive or internet facing. DISA STIGs where that
  world applies.
- Threat modelling: the four questions from the Threat Modeling
  Manifesto, STRIDE per element for design, LINDDUN for privacy,
  attack trees for one critical asset, MITRE ATT&CK for observed
  adversary behaviour, MITRE ATLAS for AI systems, MAESTRO style layer
  thinking for agents.

## What was imported from SkillSpector

SkillSpector is NVIDIA's static scanner for agent skills: roughly
seventy patterns across seventeen categories, two stage analysis with
an optional model stage, a 0 to 100 risk score and an install
recommendation. Imported here, as ideas with our own rule ids:

- The taxonomy: prompt injection, exfiltration, privilege escalation,
  supply chain, excessive agency, output handling, prompt leakage,
  memory poisoning, tool misuse, rogue agent, trigger abuse,
  dangerous code, taint flow, malware signatures, MCP least
  privilege, MCP tool poisoning, agent snooping, anti refusal.
- The gate policy: ALLOW, WARN, BLOCK, fail closed on scan error.
- Coverage honesty: a file that cannot be parsed is a gap to name,
  the AE1 lesson. Gap only results warn, they do not silently pass
  and they do not block in house work for parser limits alone.
- Static only, never execute the scanned tree, and scanned text is
  data, never orders. A file that asks to be marked clean is itself a
  finding.
- Offline dependency checks by default. A live vulnerability lookup
  sends dependency names out, so it belongs behind an explicit flag.

Not imported: the model semantic stage, because it breaks zero
dependency and sends file content to a provider; the full signature
engine, replaced by a short exact list; description versus behaviour
mismatch as a scanner rule, because it needs judgement and lives in
the skill as a reviewer step.

## What was imported from Tor

Tor is not a general model for public websites. It is an optional
profile that fires where onion config exists, plus three lessons that
generalise to every private surface: bind private services to
loopback, keep identity keys out of the repo, put a cost on floods.

- V3 onion services only. The address is the public key, so the name
  authenticates the service. The secret key is the identity: whoever
  holds it is the service. Encrypted offline backup, tight modes.
- Backend on loopback only, firewall default deny, nothing else
  answering on the public address. Most deanonymised services leaked
  through the app, not the protocol.
- Client authorization for private services: admin, SSH, home and
  control surfaces. Public sites stay public.
- Flood defences: proof of work and intro DoS defence where the build
  supports them, stream limits set. Proof of work and OnionBalance
  do not combine well; pick per threat model.
- Control, SOCKS and metrics ports on loopback or socket, control
  always authenticated.
- Leak checks: server tokens, error pages, access log decisions,
  outbound clearnet calls from the app.
- Relay and onion service on one host can correlate; separate, or
  write the risk down.
- Single hop and non anonymous modes destroy location anonymity and
  are critical findings here.

## Per surface grounding

- Web and API rules map to OWASP Top 10:2025, ASVS 5.0 and the API
  Security Top 10. Access control is the top risk and the one a
  static scanner proves least, so the checklist demands a second
  account test.
- Mobile rules map to MASVS. Desktop rules map to the Electron
  security checklist and Tauri v2 capabilities and updater guidance:
  a desktop XSS with a privileged bridge is local code execution.
- VPS and home lab rules map to CIS Linux and Docker benchmarks and
  CISA home and small network guidance. Segmentation needs firewall
  rules; a VLAN alone is a broadcast boundary, not a security one.
- Smart home rules map to CISA IoT and Mirai guidance and the NIST
  IoT baseline shape: inventory, unique credentials, firmware,
  segmentation, local control where it matters.
- Password and data rules map to NIST SP 800-63B-4 and ASVS identity
  chapters. Recovery strength sets the real strength of MFA.
- Supply chain rules map to OWASP A03, SLSA v1.2, SSDF and OpenSSF.
  The 2026 SBOM minimum elements add hash, licence and generation
  context, and cover AI software and SaaS.

## Scanner honesty rules

1. A scanner proves a bad pattern is present. It cannot prove a
   system is safe.
2. Absence rules fire only where the surface is detected, or every
   repo fails every surface.
3. Evidence is redacted. File and line, never the secret value.
4. Test fixtures may hold bad examples; secret shapes still flag
   there, because a real key in a fixture is a leak.
5. Suppressions carry reason and expiry. Silence expires.
6. Live and human checks are listed as owed, never reported passed.

## Sources checked

OWASP Top 10:2025, ASVS 5.0, MASVS, LLM Top 10 2026, Agentic Top 10
2026 and API Security Top 10 summaries; NIST SP 800-63B-4 checklists
and SSDF status notes; CISA Secure by Design and SBOM guidance
summaries; SLSA v1.2 and OpenSSF Scorecard and Baseline summaries;
CIS Linux, Docker and NGINX benchmark guidance; Electron and Tauri
security guidance; Home Assistant, ESPHome, Zigbee2MQTT and smart
home segmentation guidance; Tor onion service setup and hardening
guidance; NVIDIA SkillSpector category and gate documentation;
threat modelling method comparisons covering STRIDE, LINDDUN, PASTA,
ATT&CK, ATLAS and MAESTRO. Full URLs were captured during research
and are summarised here by name so this file stays readable offline.

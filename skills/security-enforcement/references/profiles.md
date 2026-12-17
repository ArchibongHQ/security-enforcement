# Profiles at a glance

Run `security_enforcement.py checklist --profile <name>` for the full
checklist with fixes and sources. States: Fixed, Verified with how,
Open with an owner, N/A with a reason.

- web: websites, web apps and APIs. Access control, headers, auth,
  injection, uploads, database rules, disclosure.
- mobile: iOS and Android. Package secrets, storage, network,
  platform surface, privacy, signing.
- desktop: Electron, Tauri and native. Renderer privilege, bridge,
  capabilities, signed updates, keychain.
- agent: agentic workflows, skills and MCP. Fencing, least privilege
  tools, approval gates, memory, budgets, kill switch.
- vps: Linux servers. SSH, firewall, containers, systemd, TLS, logs,
  backups, patching.
- homelab: self hosted services. Exposure, segmentation, shares,
  remote access, inventory, restore drills.
- smarthome: IoT devices and hubs. Segmentation, defaults, firmware,
  broker auth, pairing, network keys, local control.
- tor: onion services and private access. Loopback backend, client
  authorization for private services, identity key custody, flood
  defences, leak checks.
- data: passwords, secrets and data exposure. Hashing, policy,
  tokens, storage rules, minimisation, recovery, breach playbook.
- privacy: data protection law, GDPR and Nigeria NDPA. Lawful basis,
  consent, privacy notice, rights on the clock, erasure and export,
  DPIA, processor contracts, transfers, 72 hour breach clock, DPO and
  registration, cookies, evidence file.
- supply: dependencies, CI and releases. Pinning, least privilege
  workflows, signed releases, SBOM, threat model upkeep.

Most public products need web or mobile or desktop, plus data,
privacy, plus supply. Add agent where a model acts, vps or homelab where you host,
smarthome where devices join, tor where private access matters.

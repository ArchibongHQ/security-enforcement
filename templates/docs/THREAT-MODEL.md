# Threat model

Update this when the surface changes: new auth, payments, uploads, admin
routes, agents, tools, data types, hosts or integrations.

## What are we building

One paragraph. Name the users, the data, and what must never happen.

## Trust boundaries

List every boundary: browser to server, server to database, agent to
tools, device to cloud, LAN to internet, build to release.

## What can go wrong

Work STRIDE per boundary: spoofing, tampering, repudiation, information
disclosure, denial of service, elevation of privilege. Add LINDDUN for
personal data. Add prompt injection, excessive agency and memory
poisoning where an agent is involved.

## What will we do about it

One control per threat, with an owner. Prefer removing the surface,
then least privilege, then detection that alerts a human.

## Did we do a good job

Tests, scans and live checks that prove each control, with dates.
Name what is still open and who owns it.

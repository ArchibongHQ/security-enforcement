# Security

## Report a vulnerability

Email the maintainer with a description, steps to reproduce, and impact.
Do not open a public issue for a live vulnerability. Expect an
acknowledgement within 3 working days and a fix plan within 10.

## Supported versions

The latest release receives security fixes. Older releases are upgraded,
not patched, unless stated otherwise in the release notes.

## How this project is built

Changes pass a security gate in CI: secret and pattern scanning, pinned
dependencies, least privilege workflow permissions, and a profile
checklist before release. Releases are signed where the platform allows
and ship with checksums.

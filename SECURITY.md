# Security policy

## Supported release

Security fixes currently target the latest `0.1.x` release on `main`.

## Reporting a vulnerability

Use this repository's private GitHub security-advisory reporting channel. Do not open a public issue
that contains credentials, cookies, control tokens, private prompts, response content, local paths,
account capability evidence, or session archives. Include a minimal reproduction with synthetic data.

## Security boundary

The default repository tests and offline receipt demo do not require a service account. The optional
managed-source transport uses browser automation and a loopback listener; it therefore carries more
risk than the file-only routes. Keep the runtime root private to one operating-system user, do not
bind the listener to a public interface, and do not copy its browser profile or state into Git.

The receipt hashes detect corruption and uncoordinated edits. They are not digital signatures and do
not protect against an attacker already authorized to replace an entire private session directory.
Transport health is not proof that a particular external response completed.

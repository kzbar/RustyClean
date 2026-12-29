# Security Policy

## Supported Versions

Security fixes are provided for the latest release on the `main` branch:

| Version | Supported |
| ------- | --------- |
| `0.1.x` | Yes       |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately using **GitHub Private Vulnerability Reporting**:

1. Navigate to the **Security** tab of the `kzbar/RustyClean` repository.
2. Click **Advisories** → **Report a vulnerability**.
3. Include a clear description of the issue, affected module/crate (e.g., `cleaner-core`, `cleaner-macos`, `cleaner-protect`), reproduction steps, and potential impact.

### Scope of High-Priority Security Reports
- Bypasses of `SafetyGuard` SIP / protected-path deny-lists or `RUSTYCLEAN_JAIL` boundaries
- Symlink / firmlink traversal or TOCTOU race conditions during deletion, Trash, or quarantine operations
- Command-injection or privilege-escalation issues in `PrivilegedOp` / `OsascriptRunner`
- Unsafe FFI memory-safety bugs in `cleaner-macos`

## Response & Disclosure

- Reports are reviewed on a best-effort basis by the repository maintainer.
- Once confirmed, a fix will be developed privately and released with a coordinated advisory.

# Security policy

## Supported versions

certpush is pre-release and has no tagged releases. For security reports,
identify the build you tested by its commit hash. Report security issues
that affect the current `main` branch; if you found the issue in an older
snapshot and haven't checked `main`, say so rather than reproducing it on
a production device. Pre-release snapshots do not have a support window
or a commitment to backported fixes.

After the first tagged release, this policy will list the versions or
release lines eligible for security fixes. A tag alone does not imply a
support period or that earlier versions will receive fixes.

## Reporting a vulnerability privately

If GitHub private vulnerability reporting is enabled for this repository,
open [Security advisories](https://github.com/dalali/certpush/security/advisories)
and select **Report a vulnerability**. GitHub has
[instructions for submitting a private report](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately).
If that button is unavailable, this route is not available. Do not post
the vulnerability or its details in a public issue, discussion, or pull
request.

Include the affected commit or version, the provider or feature, the
security impact, and enough sanitized context for a maintainer to understand
the issue. Use synthetic examples and placeholders. Omit passwords,
private keys, tokens, device identifiers, and sensitive logs or
configuration exports. If additional detail is needed, coordinate through
the private report rather than posting it publicly.

## Routine bugs and hardware testing

For ordinary bugs that do not expose a security issue, use the
[issue tracker](https://github.com/dalali/certpush/issues). For hardware
compatibility or validation results, use the
[hardware test report form](https://github.com/dalali/certpush/issues/new?template=hardware-test-report.yml).
Keep sensitive data out of both.

# Security policy

## Supported versions

CamoAI is pre-1.0 and has not published tagged releases yet. Security fixes are
made on the latest commit of `main`; older commits, forks and modified builds
are not supported. This table will be updated when versioned releases begin.

| Version | Supported |
|---|---|
| Latest commit on `main` (0.1.x development) | Yes |
| Older commits, forks and modified builds | No |

## Reporting a vulnerability

**Do not open a public GitHub issue, discussion or pull request for a suspected
vulnerability.**

Report it privately through GitHub Private Vulnerability Reporting (PVR):
[Report a vulnerability](https://github.com/sailomon/camoai/security/advisories/new).
You can also open the repository's **Security** tab and choose **Report a
vulnerability**. The maintainer is [@sailomon](https://github.com/sailomon).
GitHub PVR is the only reporting channel; please do not send sensitive details
elsewhere.

A useful report includes:

- the affected commit, release or configuration;
- the operating system, compiler and build options;
- step-by-step reproduction details, proof of concept or logs;
- the expected and observed impact.

Use synthetic data only. Never include real API keys, tokens, credentials or
personal data in a report, and do not test against systems or data you do not
own.

This is a volunteer-maintained project. Reports are handled on a best-effort
basis and **no response time, fix deadline or other SLA is guaranteed**. Please
allow reasonable time for investigation and a fix before any public disclosure.
We prefer coordinated disclosure and can use the private advisory to agree on
timing and credit.

## Scope

In scope:

- CamoAI's proxy, masking, redaction, restoration, streaming, routing,
  management and discovery paths;
- authentication or authorization bypasses affecting local endpoints;
- cases where detected credentials or masked personal data reach a provider or
  another unintended party contrary to the documented behavior;
- crashes, memory-safety bugs, denial of service or information leaks with a
  concrete security impact;
- configuration or build issues that weaken the documented security model.

Usually out of scope:

- documented detection limits and best-effort heuristics (for example, names,
  Polish PESEL numbers or passwords without a recognizable format may pass
  through; see the [privacy limits](README.md#privacy-limits) and
  [privacy guide](docs/privacy.md));
- a vulnerability that exists only in a third-party dependency and is not made
  exploitable by CamoAI's use of it — report that upstream, but tell us if
  CamoAI's integration exposes it;
- missing hardening that has no realistic security impact, or reports produced
  by scanning without a working reproduction;
- testing other people's deployments, social engineering, physical attacks and
  volumetric traffic against your own instance.

## Severity

Severity is based on demonstrated impact, with CVSS v4.0 used as one input
rather than the final decision.

| Severity | Examples |
|---|---|
| Critical | Remote code execution, or broad disclosure of provider credentials, reversal maps or live secrets. |
| High | Credentials or personal data reaching a provider despite a documented masking or redaction guarantee; authentication bypass on a management or control endpoint. |
| Medium | Denial of service, limited information disclosure, or a bypass that requires local access or a trusted configuration. |
| Low | Hardening gaps or minor documentation/error-message issues without a concrete data-exposure path. |

## Safe harbor

Good-faith security research on your own CamoAI instance and configuration is
welcome. We will not pursue or support legal action for research that avoids
privacy violations, data destruction, service disruption, social engineering
and attacks on third-party systems. Keep testing within data and systems you
are authorized to use, and give us a reasonable opportunity to fix the issue
before public disclosure.

## Secure deployment and use

- Keep the listener on the default loopback address `127.0.0.1`. Do not expose
  CamoAI directly to untrusted networks; if remote access is required, put it
  behind an authenticated TLS reverse proxy and network controls.
- Keep provider API keys in environment variables, not in configuration files,
  shell history, logs or commits. Rotate any key that may have been exposed.
- Protect the `CAMOAI_PSEUDONYM_KEY` value, rule files, allowlists and
  management settings; restrict file permissions and rotate secrets if they
  leak.
- Use HTTPS for upstream providers. Plain HTTP is appropriate only for a
  loopback service you control.
- Treat masking as pseudonymization, not anonymization. Detected credentials are
  redacted irreversibly by default; verify policies with synthetic data and the
  [offline scan](docs/offline.md) before sending sensitive prompts.
- CamoAI runs with your user's privileges and keeps reversal maps in memory for
  the duration of a request. Other local processes that can reach the proxy may
  be able to use its configured provider credentials; isolate the process where
  that threat matters.
- Build from trusted sources, verify downloaded model files (the fetch scripts
  check pinned SHA-256 digests), and keep CamoAI and its dependencies updated.

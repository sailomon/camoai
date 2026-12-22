## Summary

Describe what this pull request changes and why.

## Related issue

Link the issue or discussion, or write `None`.

## Type of change

- [ ] Bug fix
- [ ] Feature or behavior change
- [ ] Detection rule, policy or model change
- [ ] Documentation
- [ ] Build, tests or tooling

## Testing

List the commands you ran and their results. For detector changes, include synthetic
positives, benign lookalikes, restoration checks and protection/precision impact.
Mention any sanitizer presets run for memory, streaming, concurrency, caching or
request-parsing changes.

## Checklist

- [ ] Contributions are licensed under Apache-2.0 as described in CONTRIBUTING.md.
- [ ] No real secrets, credentials, prompts, customer data or personal data are included.
- [ ] Tests cover the change, and line coverage remains above 90% for production sources.
- [ ] Tests use synthetic data and local mock services only; no live provider calls or real credentials.
- [ ] User-facing behavior and documentation are updated, including `docs/privacy.md` for detector changes.
- [ ] Configuration schema and generated configuration documentation are updated when settings change.
- [ ] `NOTICE` is updated for new dependencies, bundled assets or optional models with attribution terms.
- [ ] Suspected vulnerabilities were reported privately through SECURITY.md rather than included here.

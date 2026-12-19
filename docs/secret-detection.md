# Secret-format coverage

[Documentation](README.md) · [Privacy policy](privacy.md) · [Benchmark](benchmark.md)

Secret-format coverage expands secret formats beyond the SMTP/log replay. The pinned synthetic
fixture [`tests/fixtures/secret_formats.json`](../tests/fixtures/secret_formats.json)
has 21 positive format cases (CVV/CVC/security codes, PIN/account/card PIN,
quoted prose passwords, XML/JSON credential fields, API-key prefixes, OTP/backup
keys, Bearer headers and Cookie headers) and 8 benign lookalike cases.

Run the separate aggregate-only measurement with:

```sh
python3 scripts/measure_secret_formats.py --binary build/camoai \
  --output build/secret-formats.json
```

## Synthetic format results

Measured via `camoai scan --stdin --json` with default policy; this is separate
from the SMTP log replay and the structure/leak benchmark.

| Category | Positive cases | Protected | Coverage | False positives |
|---|---:|---:|---:|---:|
| CVV / CVC / security codes | 5 | 5 | 100% | 0 |
| PIN / account PIN / card PIN | 4 | 4 | 100% | 0 |
| Passwords (quoted prose, assignments, XML) | 4 | 4 | 100% | 0 |
| API keys (vendor prefixes, fields, XML) | 6 | 6 | 100% | 0 |
| Bearer header | 1 | 1 | 100% | 0 |
| Cookie header | 1 | 1 | 100% | 0 |
| **All positives** | **21** | **21** | **100%** | — |
| Benign lookalikes | 8 | — | — | **0** |

## Added formats and defaults

- Credential field matching now covers security codes and PINs (`cvv`, `cvc`,
  `cvv2`, `cvc2`, `card_cvv`, `card_cvc`, `security_code`,
  `card_security_code`, `credit_card_security_code`, `pin`, `pin_code`,
  `account_pin`, `card_pin`, `atm_pin`, spaced variants, `passcode`, `otp`,
  `otp_secret`, `otp_secret_key`, `backup_api_key`, `http_cookie`, `set_cookie`,
  plus common non-English password/API field aliases). Default minimum value
  length is 3, so 3-digit CVVs/CVCs are protected.
- New built-in `prose_secret` recognizes quoted passwords/security codes in
  prose (`password '...'`, `password is "..."`, `'...' as your password`) and
  `payment_code` recognizes labelled numeric PIN/CVV/security-code phrases.
- New built-in `api_key` covers `sl.`, `lnkd-`, `fb-`, `sk-ant-`, `pk_`/`rk_`,
  npm, PyPI and Hugging Face key formats; `google` now consumes the complete
  `AIza...` token.
- New built-in `bearer` protects the token value after `Bearer` while keeping
  the header scheme; `cookie_header` protects full `Cookie:`/`Set-Cookie:`
  values including multiple `;`-separated attributes.
- All new credential/secret built-ins default to irreversible `redact` and
  support `disabled`, `builtin_actions` and `allowlist.builtin` like the
  existing credential rules. Benign lookalikes such as `token_count`,
  `password_policy`, `pin_code_hint`, `cvv_required`, `cookie_policy`,
  `api_key_hint`, short values (`CVV: 12`), plain `Bearer authorization`
  prose and domain-like `sl.example.com` stay untouched.

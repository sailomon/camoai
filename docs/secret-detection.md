# Secret-format coverage

[Documentation](README.md) · [Privacy policy](privacy.md) · [Benchmark](benchmark.md)

Secret-format coverage expands secret formats beyond the SMTP/log replay. The pinned synthetic
fixture [`tests/fixtures/secret_formats.json`](../tests/fixtures/secret_formats.json)
has 8 positive format cases (API-key prefixes and XML/field forms, Bearer
headers and Cookie headers) and 8 benign lookalike cases.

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
| API keys (vendor prefixes, fields, XML) | 6 | 6 | 100% | 0 |
| Bearer header | 1 | 1 | 100% | 0 |
| Cookie header | 1 | 1 | 100% | 0 |
| **All positives** | **8** | **8** | **100%** | — |
| Benign lookalikes | 8 | — | — | **0** |

## Added formats and defaults

- The `api_key` built-in covers `sl.`, `lnkd-`, `fb-`, `sk-ant-`, `pk_`/`rk_`,
  npm, PyPI and Hugging Face key formats; `google` recognizes the complete
  `AIza...` token.
- The `bearer` built-in protects the token value after `Bearer` while keeping
  the header scheme; `cookie_header` protects full `Cookie:`/`Set-Cookie:`
  values including multiple `;`-separated attributes.
- Secret built-ins default to irreversible `redact` and support `disabled`,
  `builtin_actions` and `allowlist.builtin`. Benign lookalikes such as
  `password_policy`, `token_count`, `cookie_policy`, `api_key_hint`, plain
  `Bearer authorization` prose and domain-like `sl.example.com` stay untouched.

## Additional vendor secret formats

Twenty additional built-ins recognize context-free vendor token formats
without requiring a surrounding label: `atlassian` (Cloud API tokens),
`azure_ad_secret` (Entra/Azure AD client secrets, with token-boundary
validation), `teams_webhook` (incoming webhook URLs), `sendgrid` (`SG.` keys),
`shopify` (`shpat_`/`shpca_`/`shppa_`/`shpss_` tokens), `digitalocean`
(`dop_v1_`/`doo_v1_`/`dor_v1_` tokens), `notion` (`ntn_` tokens), `linear`
(`lin_api_` keys), `hashicorp` (Vault service/batch/recovery tokens and
Terraform Cloud `atlasv1` tokens), `postman` (`PMAK-` keys), `square`
(`sq0atp-`/`sq0csp-`/`EAAA` tokens), `databricks` (`dapi` tokens), `grafana`
(`glsa_` service-account tokens), `docker` (`dckr_pat_` tokens), `doppler`
(`dp.pt.`/`dp.st.`/`dp.ct.` tokens), `onepassword` (`ops_eyJ` service-account
tokens), `mailchimp` (32-hex `-usN` keys), `groq` (`gsk_` keys), `perplexity`
(`pplx-` keys) and `mapbox` (`pk.`/`sk.` tokens). All default to `redact` and
share the same `disabled`, `builtin_actions` and allowlist controls.

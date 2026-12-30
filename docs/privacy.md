# Privacy policy

[Documentation](README.md) · [Server](server.md) · [Providers](providers.md) · [Privacy](privacy.md) · [Operations](operations.md)

## Source anonymization

Use a reversible `source` rule under `patterns` or within [project rules](discovery.md). Select trusted C++ headers or source files explicitly. Relative paths resolve from the process working directory. Either array may be omitted.

```json
{
  "patterns": {
    "internal_api": {
      "source": {
        "files": ["/work/payments/include/billing.hpp"],
        "symbols": ["privateLedger", "computeBalance"]
      }
    }
  }
}
```

At configuration load, a lexical scanner recognizes common namespace, class, struct, enum, type alias and function declarations. It skips ordinary comments and quoted literals during indexing. The resulting rule masks whole ASCII identifiers everywhere in scanned text, including references in other files, comments and patch context. A request shares its replacement map across files. The response restores exact tokens according to the active restoration policy. For separate requests, enable stable pseudonyms below. Only values present in the current request are available for reverse mapping.

This scanner does not resolve scopes or overloads. Shared names may also match public APIs. Macros, templates, raw literals, Unicode identifiers and complex declarations may produce misses or extra matches. List missing identifiers explicitly and verify representative patches with [offline scan](offline.md). Reload after changing the selected files. Each rule accepts up to 8 MiB of input and 4096 unique identifiers. Invalid files or an empty index reject the configuration.

## Mask token format

Reversible masked values use compact tokens: `CAMO_<12 hex>_<3 hex>_` for
per-request mappings (22 bytes) or `CAMO_<24 hex>_` for stable pseudonyms
(30 bytes). Shorter placeholders reduce token overhead while retaining a
48-bit per-request prefix and a 96-bit HMAC pseudonym. Permanent redactions
and shadow placeholders are not reversible.

## Stable pseudonyms

Stable HMAC pseudonyms are enabled by default so placeholders stay consistent
across requests and prompt caches can hit. Without a `pseudonyms` section,
CamoAI creates a random 64-digit hex key on first startup at
`${XDG_STATE_HOME:-$HOME/.local/state}/camoai/pseudonym.key`, falling back to
`/var/lib/camoai/pseudonym.key` when no usable home or XDG state directory is
available. The key file is created with mode `0600` in a private `0700`
directory and reused across restarts. Offline commands such as `config
validate`, `doctor` and `scan` load the key without creating a file. In
containers, keep `/var/lib/camoai` on a persistent volume.

To pin the key explicitly, set either `key_env` or `key_file`:

```json
{
  "pseudonyms": { "key_env": "CAMOAI_PSEUDONYM_KEY" }
}
```

```json
{
  "pseudonyms": { "key_file": "/var/lib/camoai/pseudonym.key" }
}
```

`key_file` must be an absolute path. A missing file is generated with mode
`0600`; an existing file must be a regular non-symlink file containing 64 hex
digits, optionally with surrounding whitespace. Generate a dedicated key once
with `openssl rand -hex 32` and supply the same 64 hex digits through the named
environment variable on each restart. A missing or malformed `key_env` or
malformed key file stops startup. Do not set both `key_env` and `key_file`.
Changing any `pseudonyms` setting requires a restart.

To restore the old behavior of fresh random tokens on every request, disable
stable pseudonyms:

```json
{
  "pseudonyms": { "enabled": false }
}
```

`enabled=false` cannot be combined with `key_env` or `key_file`. Gateway
credential fingerprints use the configured or auto-generated key with a
separate HMAC input prefix, or an ephemeral per-process key when pseudonyms are
disabled.

The HMAC-SHA256 input includes the provider name and base URL, then the exact
matched bytes. Changing the key, provider or CamoAI derivation version changes
the pseudonym. Requests to the same provider with the same key and derivation
version can be correlated. Use different keys for
different trust boundaries. Reversal uses only values seen in the current
request. Include the relevant history in later turns when restoration is
needed. A server-side conversation ID alone cannot recover prior values.

## Local named entity recognition

The optional [NER configuration](../examples/camoai.ner.example.json) uses a local cased
BERT WordPiece token classifier with BIO labels. Paths are relative to the
configuration file. Add the `ner` object to any provider configuration. Omit it
for regex-only processing. The model loads once during startup. The application
does not fetch model files or send text to a remote detector.

Run the following commands from the project root with curl and tar installed.
The script selects ONNX Runtime 1.22.0 for macOS ARM64, Linux ARM64 or Linux x86_64.

```sh
case "$(uname -s)-$(uname -m)" in
  Darwin-arm64) runtime=onnxruntime-osx-arm64-1.22.0 ;;
  Linux-x86_64) runtime=onnxruntime-linux-x64-1.22.0 ;;
  Linux-aarch64) runtime=onnxruntime-linux-aarch64-1.22.0 ;;
  *) echo "Select a runtime for your platform" >&2; exit 1 ;;
esac
mkdir -p build-assets/bert
curl -fL "https://github.com/microsoft/onnxruntime/releases/download/v1.22.0/$runtime.tgz" -o build-assets/ort.tgz
tar -xzf build-assets/ort.tgz -C build-assets
model_url=https://huggingface.co/Xenova/bert-base-NER/resolve/8e892123e8b7c2c0c2bd1dcb598b7d244c4e53aa
for file in config.json vocab.txt onnx/model_quantized.onnx
do
  curl -fL "$model_url/$file" -o "build-assets/bert/${file##*/}"
done
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
  -DCAMOAI_ONNXRUNTIME_ROOT="$PWD/build-assets/$runtime" \
  -DCAMOAI_TEST_NER_DIR="$PWD/build-assets/bert"
cmake --build build --parallel
ctest --test-dir build --output-on-failure
CAMOAI_CONFIG=./examples/camoai.ner.example.json ./build/camoai
```

The NER build requires the ONNX Runtime shared library at runtime. Select
the distribution for your OS and CPU. The model needs int64 input IDs,
attention mask and optionally token type IDs, with float logits shaped
`[1, sequence, labels]`. The example uses an English model trained on CoNLL-2003.
[Model card](https://huggingface.co/dslim/bert-base-NER) · [ONNX weights](https://huggingface.co/Xenova/bert-base-NER)

Multiple local models can run together under `ner.models`. Each named model
validates its own paths, tokenizer, inputs, outputs, labels, thresholds and
actions at startup. Predictions from all models are merged with the normal
overlap policy: the union is masked once, redaction wins over masking, blocking
wins over both, and offsets remain exact UTF-8 byte offsets for accented text,
emoji and inflected names.

```json
{
  "ner": {
    "models": {
      "english": {
        "model": "models/bert/model_quantized.onnx",
        "tokenizer": {"type": "wordpiece", "vocab": "models/bert/vocab.txt"},
        "config": "models/bert/config.json",
        "architecture": "bert",
        "max_tokens": 256,
        "thresholds": {"PER": 0.85},
        "actions": {"PER": "mask", "ORG": "redact", "LOC": "mask", "MISC": "allow"}
      },
      "multilingual": {
        "model": "models/privaite/model_int8.onnx",
        "tokenizer": {"type": "unigram", "path": "models/privaite/tokenizer.json"},
        "config": "models/privaite/config.json",
        "architecture": "xlm-roberta",
        "max_tokens": 256,
        "threshold": 0.5,
        "default_action": "mask",
        "actions": {"SECRET": "redact", "DATE": "allow"}
      }
    }
  }
}
```

A model accepts a legacy `vocab` WordPiece file, a tokenizer path string, or a
`tokenizer` object (`wordpiece` with `vocab`; `unigram`, `tokenizer_json`,
`xlm-r` or `sentencepiece` with a Hugging Face `tokenizer.json` path). `labels`
can be an ordered array or contiguous id map, overriding `id2label` metadata;
BIO and BIOES tags are decoded. `inputs` maps `input_ids`, `attention_mask` and
`token_type_ids` roles to ONNX tensor names; `output` (or `outputs.logits`)
selects the logits output. The service rejects unknown architectures,
tokenizer settings, label schemes, missing or duplicate input mappings,
missing output names and logits/label dimension mismatches at startup. Adapter
examples and model notes are in [model evaluation](model-evaluation.md).

### Core ML on Apple Silicon

The pinned PrivAiTe profile uses `backend: auto` with the fixed-shape
`pilot_ane_256.mlpackage` and an ONNX CPU `fallback_model`. Fetch and verify the
pinned assets, including the license notices, with:

```sh
python3 scripts/fetch_privaite_model.py --dest build-assets/privaite
python3 scripts/fetch_privaite_model.py --dest build-assets/privaite --check
```

On macOS 13+ ARM64 builds with Core ML, startup precompiles and warms up the
Core ML model for `cpuAndNeuralEngine`. Missing Core ML support, an unavailable
Neural Engine or load failure falls back once to Core ML CPU or the configured
ONNX fallback and logs a warning; runtime inference failure degrades once
without per-request backend switching. On other platforms `auto` uses the ONNX
fallback when Core ML is unavailable. Validate the example before starting:

```sh
./build/camoai config validate --config examples/camoai.ner.privaite.example.json
```

`backend: ane` requires a Core ML model and uses CPU fallback; `backend: cpu`
forces CPU only, and `fallback_model` requires a Core ML primary with a `.onnx`
fallback at `max_tokens: 256` matching the packaged model shape. Existing ONNX
model configurations are unchanged. The pinned revision, checksums and
BSD-3-Clause license are in
[`scripts/privaite_assets.json`](../scripts/privaite_assets.json).

| Setting | Meaning |
|---|---|
| `model`, `fallback_model`, `config` | ONNX or Core ML model file, optional ONNX CPU fallback model and BERT metadata with `id2label`. |
| `backend` | `auto` (default), `ane` or `cpu`. `auto` prefers Core ML ANE on macOS ARM64 and falls back to CPU; `ane` requires Core ML with CPU fallback; `cpu` forces CPU. |
| `threshold` | Minimum per-token softmax score, 0 to 1. Default 0.85. |
| `thresholds` | Optional category overrides in [0, 1]. Both B- and I- labels use the same cutoff. |
| `exceptions` | Optional lists of exact, case-sensitive tokenizer words per active category. Each list accepts 1–1024 distinct words of up to 256 UTF-8 bytes each. |
| `verified_samples` | Optional reviewed word annotations for [local quality metrics](operations.md#ner-quality), with optional `language` labels for per-language/category counts ([multilingual coverage](multilingual.md)). |
| `max_tokens` | Window size including special tokens, 8 to 512. Adjacent windows overlap. |
| `intra_op_threads` | ONNX Runtime intra-op threads for each local inference, 1 to 64. Defaults to up to four. |
| `default_action` | Action for unlisted entity classes. Defaults to `mask`. |
| `actions` | Map label names without BIO prefixes to actions. Unknown labels stop startup. |

Long prompts are split into overlapping windows. Full-word-aligned windows are
cached in a bounded per-detector cache (up to 32 MiB), so a growing conversation
reuses unchanged prefix windows and only evaluates new or changed suffix windows.
Short individual fields also use the shared detection cache.

`mask` replaces the entity with a reversible token. `redact` substitutes
`[REDACTED]` and discards the original from the reversal map. `block` returns
HTTP 403 before contacting the provider. `allow` skips the NER match while
regex rules still apply. Redaction wins over overlapping reversible matches.
NER also inspects tool names, identifiers and other string metadata in native
payloads. For JSON keys, validated model names, signed history and opaque
strings such as signatures, a NER match requiring masking or redaction
blocks the request with HTTP 403. Rewriting these fields could break the
protocol or invalidate a signature. Only the supplied representation is
inspected. CamoAI cannot decrypt provider ciphertext. When encoded inspection
is enabled, JSON keys share the decoding limits and budget with values.

Inference failures return HTTP 503. NER accuracy and latency depend on the
chosen model, language and input. The default benchmark uses regex only.

## Unknown JSON fields

Native Responses, Messages, Gemini and MCP requests share the field policy in
[`json_policy.hpp`](../src/core/json_policy.hpp). Protocol identifiers, text, tool
arguments, tool results, signed blocks and opaque fields are classified
consistently; tool argument and schema property objects are treated as data.
Keys, validated model identifiers, signed history and opaque values cannot be
rewritten and reject sensitive matches with HTTP 403. Encoded inspection applies
the same decoding and budget checks to keys and values.

Set `privacy.unknown_fields` to `inspect` (default) or `reject`:

```json
{
  "privacy": {"unknown_fields": "reject"}
}
```

`inspect` recursively masks and checks unknown fields. `reject` returns HTTP 400
for protocol fields outside the known adapter set before forwarding. Free-form
tool arguments, outputs and JSON Schema properties remain valid data objects in
both modes.

## Custom masking rules

Copy [camoai.example.json](../examples/camoai.example.json) to a local file, edit the
patterns for your organization, and select the file when starting the proxy.

```sh
cp examples/camoai.example.json camoai.local.json
CAMOAI_CONFIG=./camoai.local.json ./build/camoai
```

```json
{
  "disabled": [],
  "patterns": {
    "customer_ref": "\\bCUST-[0-9]{6}\\b",
    "internal_host": "(?i)\\b[a-z0-9.-]+\\.corp\\.example\\b"
  }
}
```

The example masks customer references such as `CUST-123456` and internal hosts such as
`git.corp.example`. Each entry in `patterns` names an RE2 expression. Escape
backslashes twice in JSON. The entire match is replaced, including any capture
groups. Overlapping matches from separate detectors are merged. Rules apply
to message text and stop sequences. A matching model ID causes HTTP 400.

To disable individual built-ins, set e.g. `"disabled": ["aws", "slack"]`.
`nl_bsn`, `regon`, `calendar_date` and `bic_swift` are disabled by default to
reduce false positives on unrelated numeric identifiers, ordinary calendar
dates and ambiguous BIC/SWIFT lookalikes; enable them explicitly with
`"enabled": ["nl_bsn", "regon", "calendar_date", "bic_swift"]`. An explicit
`disabled` entry still wins.
Available names are `email`, `private_key`, `openai`, `aws`, `github` (classic
tokens), `github_pat` (fine-grained tokens), `slack`, `jwt`, `gitlab`, `azure`,
`google`, `stripe`, `connection_string`, `api_key`, `cookie_header`, `bearer`,
`atlassian`, `azure_ad_secret`, `teams_webhook`, `sendgrid`, `shopify`,
`digitalocean`, `notion`, `linear`, `hashicorp`, `postman`, `square`,
`databricks`, `grafana`, `docker`, `doppler`, `onepassword`, `mailchimp`,
`groq`, `perplexity`, `mapbox`, `calendar_date`,
`filesystem_path`, `crypto_wallet`, `phone`, `ipv4`, `ipv6`, `mac_address`,
`payment_card`, `iban`, `bic_swift`, `vin`, `imei`, `iccid`, `pesel`, `nip`,
`regon`, `ssn`, `de_steuer_id`, `de_ust_idnr`, `fr_nir`, `fr_siren`,
`fr_siret`, `es_dni`, `it_codice_fiscale`, `it_partita_iva`, `nl_bsn`,
`pt_nif`, `sv_personnummer`, `sv_organisationsnummer`, `uk_nino`, `uk_nhs` and
`uk_utr`. These match selected formats such
as GitLab token prefixes, Azure AccountKey and SAS signatures, Google API
keys, Stripe secret and webhook keys, credential-bearing database URLs,
password assignments and vendor token prefixes for Atlassian Cloud, Entra/Azure
AD client secrets, Teams webhooks, SendGrid, Shopify, DigitalOcean, Notion,
Linear, HashiCorp Vault/Terraform, Postman, Square, Databricks, Grafana, Docker,
Doppler, 1Password, Mailchimp, Groq, Perplexity and Mapbox. `filesystem_path` masks username-bearing macOS/Linux
paths (`/Users/<user>/...`, `/home/<user>/...`, `/root/...`), home-relative tilde
paths (`~/...` where `~/` is followed by at least one non-space path component;
bare `~`, `~user` and `~user/...` are not matched), case-insensitive Windows
user paths (`C:\Users\<user>\...`, including `\\?\C:\...`), and UNC paths
(`\\server\share\...`, including `\\?\UNC\...`). `.` and `..` path segments are
accepted and included in the same span (for example `~/./secret.txt` and
`~/project/../secret.txt`); a final `.` or `..` segment is kept rather than
stripped as sentence punctuation, including when immediately followed by closing
punctuation or a list separator such as `)`, `]`, or `,`. Path components are
Unicode-aware and may contain spaces and common punctuation. Trailing path
separators are included in the matched span for every path form (including
multiple consecutive separators), so an allowlist entry for a path ending in a
separator must include that separator. In a non-final component (followed by a
path separator), spaces are kept. In a final component, spaces and following
words are kept as part of the path, including lowercase words such as
`/Users/alice/my project` and `C:\Users\Bob\New folder`. The match stops before
common lowercase prose connectors (for example `and`, `was`, `let`, `then` or
`continue`), so `Please inspect /Users/alice/report and let me know` leaves
` and let me know` unmasked. A final component containing a `.`, `,`, `;`, `:`, `!` or `?`
immediately followed by a space also ends the match before that punctuation,
while trailing sentence punctuation is excluded unless it belongs to a final
`.`/`..` segment. Adjacent
paths separated by `,`, `;`, or `:` (when followed by another recognized path
token such as an absolute, home, UNC, `~/`, `file://`, or drive path) are
detected as separate spans, without consuming the punctuation or the start of
the next path. In a comma- or semicolon-separated list after a `file://` URL,
any of these path forms are matched as separate spans. It also masks local
`file://` URLs with a non-empty path, including `file:///Users/alice/Documents/report.pdf`,
`file://localhost/Users/alice/Documents/report.pdf`, `file:///home/alice/...`
and `file:///C:/Users/Bob/Documents/...`, as one span from the scheme through
the path so the scheme is masked too. The `file://` scheme and `localhost` host
are case-insensitive. `file:///C:/` (a drive root with slash) is matched, while
malformed drive forms without a slash such as `file:///C:` (including with a
query or fragment) are rejected. Bare `file://`, `file://localhost` and
`file:///` without a path component are not matched, nor are `file://` URLs with
a remote host such as `file://example.com/...`. A URL whose path has no
component before a query or fragment (`file:///?q=1`, `file:///#section`) is not
matched; query and fragment text ends the matched path and is not part of the
span. Matches embedded in words or in non-file URLs (including query strings
and fragments) are skipped; commas and semicolons inside a query string or
fragment do not start a standalone path token, and a colon followed by a slash
or a Windows drive colon inside a non-file URL does not end URL context (so
`https://example.com/path:/Users/alice` and
`https://example.com/?q=C:/Users/alice` remain suppressed). A standalone
comma- or semicolon-separated `file://` or `~/...` token after another URL is
still matched, while a nested `file://` inside another scheme is not. Detection depends on the text format. `mac_address` masks 48-bit MAC addresses with one
consistent separator: six two-digit hex octets separated by colons or hyphens
(for example `00:1a:2b:3c:4d:5e` or `00-1a-2b-3c-4d-5e`), or three four-digit
16-bit hex groups separated by dots (`aabb.ccdd.eeff`), case-insensitive.
Matches adjacent to `:`, `-` or `.` that continue a separated hex run are
rejected, including IPv6-style `::` prefixes or suffixes and adjacent groups of
any hex width. `bic_swift` masks ISO 9362 BIC/SWIFT codes: an 8- or
11-character token with a four-letter institution code, an ISO 3166-1 alpha-2
country code plus the SWIFT-assigned `XK` code for Kosovo, a two-character
alphanumeric location code and an optional three-character alphanumeric branch
code (for example `DEUTDEFF`, `DEUTDEFF500`, `BPKOPLPW`, `BARCGB22`,
`CHASUS33`, `NLBXXKPR` or `DEUTXKFF500`), with token boundaries.
`bic_swift` is disabled by default because unlabeled codes overlap with
ordinary abbreviations and identifiers; enable it explicitly with
`"enabled": ["bic_swift"]`.

- Any token whose first eight characters are all hexadecimal digits or `A`-`F`
  (case-insensitively) is rejected, with or without a label. This also catches
  branched forms such as `FACEBEEFXXX` and `DEADBEEF500`.
- Ordinary English words that happen to fit the BIC shape are rejected
  case-insensitively using a compact embedded dictionary derived from Webster's
  Second International word list plus common modern terms, including regular
  plurals and verb/adjective inflections. Both the full token and, for
  11-character tokens, the 8-character base are checked, so `REPUBLIC`,
  `DISPLAYS`, `MESSAGES`, `ORDINARYXXX` and `DISPLAYS500` stay untouched.
- Label words are case-insensitive ASCII letters separated by one or more
  spaces, tabs, `-`, `_` or `/` (spaces/tabs at the phrase ends are ignored). A
  label phrase (after ignoring spaces/tabs at its ends) is at most 32 bytes and
  is either the exact phrase `bank identifier code`, or one to four words, each
  one of `BIC`, `SWIFT`, `code`, `identifier`, `id`, `number` or `no`, in any
  order with at least one `BIC` or `SWIFT`. The phrase must stand alone at a
  token boundary; an unrecognized preceding word or attached letter/digit
  rejects the label (for example `non-SWIFT:`, `fake-BIC:` and `1BIC:` are not
  labels). A label before the token uses `:` or `=` after the phrase, optionally
  with spaces, tabs and a single or double quote around the phrase or token (as
  in `BIC: DEUTDEFF`, `bic=deutdeff`, `Swift code: deutdeff500`,
  `SWIFT=BPKOPLPWXXX`, `bic/swift: DEUTDEFF` or `"bic": "DEUTDEFF"`). A label
  can instead be enclosed in matching parentheses or brackets immediately before
  the token or after it, with optional spaces and tabs between the token and the
  group and inside the parentheses/brackets around the phrase (such as
  `(BIC) DEUTDEFF`, `DEUTDEFF (BIC)`, `deutdeff (BIC)` or
  `(  bic identifier number  ) DEUTDEFF`). Only spaces and tabs are accepted as
  label whitespace; newlines and carriage returns are not.
- Lowercase and mixed-case tokens require a valid label, for example
  `BIC: deutdeff`, `SWIFT: DeUtDeFf`, `Swift code: deutdeff500` or
  `(BIC) deutdeff`. Unlabeled tokens must be uppercase, so bare `deutdeff`,
  `DeUtDeFf`, `deutdeff500` and `bpkoplpwxxx` stay untouched. Uppercase codes
  are matched with or without a label, including all-letter codes such as
  `DEUTDEFF`, `BPKOPLPW`, `BPKOPLPWXXX` and `NLBXXKPR`. Ordinary-word filtering
  still applies when labeled, so `SWIFT: messages` and `BIC: business` stay
  untouched. Labels separated from the token only by whitespace are not labels,
  and malformed label-like prefixes/suffixes or newline-separated labels reject
  the match, so prose such as `SWIFT messages`, `SWIFT branches`,
  `SWIFT deutdeff`, `BIC deutdeff`, `non-SWIFT: DEUTDEFF` or
  `BIC\n: DEUTDEFF` stays untouched.

`crypto_wallet` masks checksum-valid Bitcoin (Bech32/Bech32m and legacy
Base58Check), TRON Base58Check and EIP-55 checksummed Ethereum wallet addresses;
see [Deterministic PII detection](#deterministic-pii-detection).

Custom names are independent of built-in names. Keep at least one detector enabled.

Patterns compile once at startup. An unreadable file, invalid regex, unknown
setting, or unknown detector stops startup. Use patterns that consume text.
A zero-width match during masking causes HTTP 400. Each additional pattern
adds a scan of the input.

### Context-based credential fields

The built-in `credential` detector recognizes passwords, tokens and secrets by
field name in logs, assignments, JSON and tool output. It matches exact,
case-insensitive field names at a word boundary followed by `=`, `:`, `:=` or
`=>`; quoted values are unwrapped so masking preserves quoting. The same field
names are also applied to string and numeric JSON values, including decoded
tool arguments and results, without rewriting keys or surrounding structure.
Unrelated lookalikes such as `token_count`, `password_policy` and `public_key`
do not match.

Configure the field list, minimum matched value length and action with
`credentials`. `fields` replaces the default list; `additional_fields` appends
to it. The built-in `credential` name also works in `disabled`,
`builtin_actions` and `allowlist.builtin`; an explicit action in
`builtin_actions.credential` overrides `credentials.action`. The default action
for context-detected credentials is `redact`.

```json
{
  "credentials": {
    "additional_fields": ["mail_password", "webhook_signing_secret"],
    "min_length": 6,
    "action": "redact"
  }
}
```

Default fields cover common password, secret, token, API key, authorization,
cookie, PIN, CVV/CVC and security-code names, including `presented_key`,
`smtp_secret`, `account_pin`, `credit_card_security_code`, `otp_secret_key`,
`backup_api_key` and `http_cookie`. The default minimum value length is 3; see
[secret-format coverage](secret-detection.md) for the expanded formats and
benign lookalikes.

### Prose dates of birth

Without JSON field hints, deterministic built-ins cover free-text numeric dates
of birth (ISO and day/month/year forms, including ambiguous formats). Only the
date value is masked; month names and suffixes are not recognized. Invalid
calendar dates, future dates and version/ID lookalikes are rejected, while any
valid historical calendar date is treated as a date of birth. See
[prose coverage](prose-pii.md) for the pinned fixture and measured
precision/coverage.

### Deterministic PII detection

Regex-only scanning validates structured PII without NER: international phone
numbers (`+` or `00` forms with 7–15 digits and no leading-zero country code),
IPv4 addresses (four decimal octets, no leading zeros, loopback/multicast/
unspecified skipped, version-like context rejected), IPv6 addresses validated by
`inet_pton` (loopback/unspecified/multicast skipped), 48-bit MAC addresses in
colon, hyphen and dotted notation (case-insensitive hex octets; unseparated hex
strings and MAC-shaped slices of longer hex runs rejected), payment cards (13–19
digits with Luhn), VINs (17 uppercase ISO 3779 characters excluding `I`, `O` and
`Q`, with the check-digit and label rules below), IMEIs (exactly 15 digits with
Luhn, rejecting all-identical digits), ICCIDs (18–22 digits starting with `89`
and Luhn-valid), IBANs (country-specific length and mod-97), BIC/SWIFT codes
(ISO 9362 structure, ISO 3166-1 alpha-2 country code including SWIFT's `XK` for
Kosovo, and the ordinary-word/hex/label disambiguation above), Polish PESEL,
NIP and 9/14-digit REGON checksums, US SSN syntax/range checks, and
checksum-valid cryptocurrency wallet addresses below. National identifiers also
cover German Steuer-ID and USt-IdNr (`de_steuer_id`, `de_ust_idnr`), French NIR,
SIREN and SIRET (`fr_nir`, `fr_siren`, `fr_siret`), Spanish DNI/NIE
(`es_dni`), Italian codice fiscale and partita IVA (`it_codice_fiscale`,
`it_partita_iva`), Dutch BSN (`nl_bsn`), Portuguese NIF (`pt_nif`), Swedish
personnummer and organisationsnummer (`sv_personnummer`,
`sv_organisationsnummer`), UK NINO, NHS number and UTR (`uk_nino`, `uk_nhs`,
`uk_utr`).

By default, valid checksums and strong structural matches are masked, while
shape-only candidates with failed checksums are flagged for review and leave the
text unchanged. Set `privacy.relax_strict_detection` to mask shape-only
candidates instead. Invalid shapes, version strings and unrelated numeric values
stay untouched.

- **VIN.** A VIN is exactly 17 uppercase ASCII alphanumeric characters from the
  ISO 3779 set (`I`, `O` and `Q` excluded), on token boundaries. All-identical
  placeholders such as `00000000000000000` or `11111111111111111` are rejected,
  even when labeled. For vehicles whose WMI starts with `1`–`5` (North America)
  or `L` (China, following the Chinese GB 16735 check-digit standard rather than
  Great Britain), the check digit is required and must match, whether or not the
  VIN is labeled. For other WMIs (for example European `W`, `S` and `V` prefixes,
  where `S` is used by UK manufacturers), an explicit label such as `VIN:`,
  `VIN No.`, `vehicle identification number:`, `chassis number`, `chassis no.`,
  `(VIN)` or a JSON `"vin"` field is required; the check digit is not mandatory,
  so labeled European VINs that fail the North American check digit are still
  detected. Unlabeled values with non-North-American/Chinese WMIs are rejected
  even when the check digit happens to validate, preventing arbitrary
  17-character uppercase tokens from matching.
- **IMEI.** Exactly 15 digits passing Luhn on token boundaries; all-identical
  digits and 16-digit IMEISV values (whose trailing software version has no
  checksum) are not detected. Because some 15-digit payment cards (notably
  American Express) are also Luhn-valid, a 15-digit Luhn-valid value can match
  both `imei` and `payment_card`; overlapping matches collapse to one masked
  span and restore normally, detection counts reflect that single resolved span,
  and disabling either detector leaves the other active.
- **ICCID.** 18–22 digits (typically 19–20 for telecom SIM identifiers)
  starting with `89`, passing Luhn, on token boundaries. Longer digit runs,
  wrong prefixes, invalid checksums and non-leading `89` substrings are
  rejected.
- **Crypto wallets.** `crypto_wallet` detects checksum-valid wallet addresses
  on token boundaries:
  - Bitcoin Bech32/Bech32m SegWit (`bc1...`): HRP `bc`, all-lowercase or
    all-uppercase only (mixed case is rejected), Bech32 checksum for witness
    version 0 and Bech32m checksum for versions 1–16, witness version 0 program
    length 20 or 32 bytes, and versions 1–16 program length 2–40 bytes (including
    taproot `bc1p`).
  - Bitcoin legacy Base58Check (`1...` P2PKH with version `0x00`, `3...` P2SH
    with version `0x05`): 25–34 characters from the Base58 alphabet, 21-byte
    version plus payload, and 4-byte double-SHA-256 checksum.
  - TRON Base58Check (`T...`): 34 characters, 21-byte version plus payload
    starting with `0x41`, and 4-byte double-SHA-256 checksum.
  - Ethereum (`0x` plus 40 hex characters): precision-first policy requires
    exact EIP-55 mixed-case checksum casing (Keccak-256) with at least one
    uppercase and one lowercase hex letter. All-lowercase, all-uppercase and
    letterless inputs are rejected so unchecksummed hex-like identifiers are not
    treated as wallets; checksum mismatches are rejected.
  - Matches embedded in longer alphanumeric, hex or Base58 runs are rejected;
    arbitrary long hex without a supported checksummed format is not masked.
  - Solana wallet addresses are not detected: the 32-byte Base58 format has no
    checksum, so structural-only matching would have high false-positive risk
    without fragile denylists.

Built-in names are `phone`, `ipv4`, `ipv6`, `mac_address`, `bic_swift`, `vin`,
`imei`, `iccid`, `payment_card`, `iban`, `pesel`, `nip`, `regon`, `ssn`,
`de_steuer_id`, `de_ust_idnr`, `fr_nir`, `fr_siren`, `fr_siret`, `es_dni`,
`it_codice_fiscale`, `it_partita_iva`, `nl_bsn`, `pt_nif`,
`sv_personnummer`, `sv_organisationsnummer`, `uk_nino`, `uk_nhs`, `uk_utr`
and `crypto_wallet`; they support `disabled`, `builtin_actions` and
`allowlist.builtin`. The country-specific checks live in the shared validator
layer alongside PESEL, NIP, REGON and IBAN rules, so the same country
rules can be reused by future detectors.

### JSON field context

Use `json_context` to protect dates of birth and addresses in nested JSON,
decoded tool arguments, tool results and MCP data objects. Defaults cover common
aliases for `date_of_birth` and `address` (for example `dob`, `dateOfBirth`,
`mailing_address`). `fields` replaces the default groups; custom groups can
protect organization-specific identifiers such as record IDs. Matching is
case-insensitive and ignores `_`/`-` separators. `additional_fields` appends or
merges aliases, paths and actions; set `enabled: false` to disable JSON-context
matching.

```json
{
  "json_context": {
    "fields": {
      "record_ref": {
        "aliases": ["recordRef", "patient_ref"],
        "paths": ["customer.record_ref", "records[*].ref"]
      },
      "date_of_birth": {
        "aliases": ["dob"],
        "paths": ["customer.dob"],
        "action": "redact"
      },
      "address": {
        "aliases": ["mailing_address"],
        "paths": ["customer.addresses[*].line1", "**.shipping.address"]
      }
    }
  }
}
```

`paths` are dotted paths from the JSON root with bracket array segments
(`records[*].id`, `addresses[0].line1`), `*` matching one segment and `**`
matching any depth. Paths are evaluated relative to the decoded document inside
serialized `arguments`/`output`/tool-result content. Aliases match any data
object key; paths match without needing the key to be an alias. Matched scalar
values are replaced according to the group action (`mask`, `redact` or
`block`) while keys, JSON structure and unrelated fields—including dates,
unrelated IDs, counts and protocol fields such as `id`, `type`, `call_id`,
`tool_call_id`, `name` and schema definitions—are preserved. Serialized tool
arguments remain valid JSON after masking and restore normally on responses.

### Choose a rule action

The [rule example](../examples/camoai.rules.example.json) masks customer IDs, removes
employee IDs and rejects private keys, AWS access key IDs and one internal
project name. Add its top-level keys to the same file as your
[provider routes](providers.md). These actions apply to scanned text across
Chat Completions, Responses and Messages, including supported tool arguments
and results.

| Action | Behavior |
|---|---|
| `mask` (default for PII) | Replace with a reversible token for this request. |
| `redact` | Replace with `[REDACTED]` and omit the original from the reversal map. |
| `block` | Reject the request locally with HTTP 403. Look for `policy_blocked` in the [audit log](operations.md#active-rules-and-processing-errors). |
| `flag` | Record a detection for review without changing the text. |

Use `builtin_actions` to override enabled built-ins by name. A custom
`patterns` entry accepts a regex string or an object containing exactly one
of `regex` and `literal`, plus an optional `action`. Literals match exact,
case-sensitive substrings, including punctuation. A phrase must appear
within one scanned field. Keep configuration files private if they contain
internal terms. Only use non-sensitive rule names in configuration errors.

Blocking takes precedence over redaction, which covers the entire union of
overlapping matches. Built-ins with the same action share a scan. Disabling
a built-in and assigning it an action at the same time fails startup.

### Credential redaction defaults and migration

Detected credentials are redacted irreversibly by default. This covers
`private_key`, `openai`, `aws`, `github`, `github_pat`, `gitlab`, `azure`,
`google`, `api_key`, `cookie_header`, `stripe`, `connection_string`, `slack`,
`jwt`, `bearer`, `atlassian`, `azure_ad_secret`, `teams_webhook`, `sendgrid`,
`shopify`, `digitalocean`, `notion`, `linear`, `hashicorp`, `postman`, `square`,
`databricks`, `grafana`, `docker`, `doppler`, `onepassword`, `mailchimp`,
`groq`, `perplexity`, `mapbox` and the context-based `credential` detector,
including `presented_key`, database URI passwords and `SMTP_secret`/
`smtp_secret` values in JSON, SSE requests, tool arguments and tool results.
Their values are replaced with `[REDACTED]` and never enter the
request/local reversal map, so a provider response or streamed delta cannot
restore them. `email` and deterministic PII detectors such as `phone`, `ipv4`,
`ipv6`, `mac_address`, `bic_swift`, `vin`, `imei`, `iccid`, `payment_card`,
`iban`, `pesel`, `nip`, `regon`, `ssn`, `de_steuer_id`, `de_ust_idnr`, `fr_nir`,
`fr_siren`, `fr_siret`, `es_dni`, `it_codice_fiscale`, `it_partita_iva`,
`nl_bsn`, `pt_nif`, `sv_personnummer`, `sv_organisationsnummer`, `uk_nino`,
`uk_nhs`, `uk_utr`, `crypto_wallet`, `calendar_date` and
`filesystem_path` remain reversible masks by default.

Existing policies that depended on reversible tokens for credentials should
migrate by accepting redaction, or opt in explicitly (for example):

```json
{
  "builtin_actions": {
    "private_key": "mask",
    "openai": "mask",
    "aws": "mask",
    "github": "mask",
    "github_pat": "mask",
    "gitlab": "mask",
    "azure": "mask",
    "google": "mask",
    "api_key": "mask",
    "cookie_header": "mask",
    "stripe": "mask",
    "connection_string": "mask",
    "slack": "mask",
    "jwt": "mask",
    "bearer": "mask",
    "atlassian": "mask",
    "azure_ad_secret": "mask",
    "teams_webhook": "mask",
    "sendgrid": "mask",
    "shopify": "mask",
    "digitalocean": "mask",
    "notion": "mask",
    "linear": "mask",
    "hashicorp": "mask",
    "postman": "mask",
    "square": "mask",
    "databricks": "mask",
    "grafana": "mask",
    "docker": "mask",
    "doppler": "mask",
    "onepassword": "mask",
    "mailchimp": "mask",
    "groq": "mask",
    "perplexity": "mask",
    "mapbox": "mask",
    "credential": "mask"
  },
  "credentials": {"action": "mask"}
}
```

Allowlist exceptions require a mask action, so allowlisting a credential
built-in also requires its explicit mask override. When a credential overlaps
another detector with `mask`, redaction wins over the union; blocking wins over
both.

The `tool_guard` configuration section and the `record_id`, `payment_code`,
`prose_secret` and legacy identifier detectors were removed. Delete `tool_guard`
from existing configuration files and remove those detector names from
`disabled`, `builtin_actions` and `allowlist.builtin`; unknown configuration
fields are rejected at startup. Custom `json_context` field groups can still
protect organization-specific identifiers. The explicit
`credentials.fields`, `credentials.additional_fields`, `credentials.action` and
`credentials.min_length` options remain valid and can be used to customize the
context-based credential detector.

## Exact exceptions

See [the agent configuration](../examples/camoai.agents.example.json). `allowlist.builtin`
and `allowlist.custom` map individual rule names to nonempty arrays of exact,
case-sensitive matches. For example, allowing `public@example.org` under
`email` leaves other addresses at that domain protected. Exceptions are valid
only for reversible mask rules. A separate detector, NER action or scoped rule
can still protect the same text. Exception lists are sensitive configuration.

## Provider and application policies

Use `provider_rules.<provider>` and `application_rules.<profile>` for additional
named rules in the same format as `patterns`. Provider rules apply to all
routes reaching that alias. Select an application profile by prepending
`/apps/<profile>` to a local inference path. With the example, use
`http://127.0.0.1:8080/apps/ide/v1` for Codex or
`http://127.0.0.1:8080/apps/ide` for Claude Code. The proxy removes the
prefix before forwarding. Unknown profiles return 404.

Both layers add to the global policy. Anyone who can reach the proxy can
select a different profile or omit the prefix. Keep mandatory restrictions
global or provider-scoped. The application name is a routing hint and conveys
no authenticated identity. Requests with scoped rules bypass the shared
detection cache to prevent reuse across policies. Audit records include the
selected application and the additional rule count.

## Privacy profiles

`privacy.profile` selects NER defaults for three policies: `balanced` masks
direct identifiers and allows indirect ones; `strict` also masks `DATE`,
`AGE`, `DEMOGRAPHIC`, `LOCATION` and `ORGANIZATION` while allowing `OTHER`;
`maximum` masks every indirect category including `OTHER`. Explicit
`ner.actions.<category>` overrides the profile mapping,
`ner.default_action` overrides the profile default for unlisted categories,
and profile defaults override the built-in fallback. Profiles apply per model
under `ner.models`. Measured character recall, precision and F2 per policy are
in [detection quality](detection-quality.md).

## Calibrated thresholds

Per-category `ner.thresholds` can be calibrated on a validation fixture before
held-out evaluation; see
[`camoai.ner.calibrated.example.json`](../examples/camoai.ner.calibrated.example.json) and
[detection quality](detection-quality.md).

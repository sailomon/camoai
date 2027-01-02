# Offline checks and local detection

[Overview](../README.md) · [Privacy rules](privacy.md) · [Agent workflows](coding-agents.md) · [Operations](operations.md)

## Check a configuration or scan text

```sh
camoai config validate --config ./policy.json
camoai scan --file ./prompt.txt --config ./policy.json --json
printf '%s' 'Send to person@example.org' | camoai scan --stdin --json
```

Both commands return before curl initialization or listener startup. `--config` overrides `CAMOAI_CONFIG`. Validation loads local configuration, key references and configured models using the same loader as the server. It cannot verify remote credentials. Scan accepts one plain text input up to 16 MiB. It applies global rules and local detectors without selecting a provider or application. It treats input as text. The optional [encoded data guard](discovery.md#encoded-and-fragmented-content) checks the masked preview. Scans do not simulate tool policies.

Exit 0 means clean or valid, 1 means findings or a policy block, and 2 means invalid options, input or configuration. JSON output reports counts, detected categories and a masked preview. A block suppresses the preview. Unmatched text is visible, so avoid publishing scan output in public CI logs.

## Example policy.json

```json
{
  "restore": {
    "text": true,
    "arguments": true,
    "tools": {"Bash": false, "exec_command": false},
    "fields": {"Write": {"content": false}, "Read": {"path": false}}
  },
  "secrets": {
    "files": [".env", "app.yaml", "appsettings.json"],
    "env": ["MY_SERVICE_TOKEN"],
    "min_length": 8
  },
  "entropy": {"enabled": true, "min_length": 24, "min_bits": 4.0}
}
```

Restoration defaults to enabled. Disabling arguments overrides tool and field settings. Tool denials override field settings. Field names are case-sensitive and apply at any nesting depth. Scoped rules buffer streamed argument JSON until completion within the configured SSE size limit. Missing tool identities and malformed argument JSON stay masked. Preventing restoration does not prevent tool execution.

Secret discovery is opt-in. Paths resolve from the configuration directory. A running process only sees its own environment. Missing files and unset variables contribute no values, including after deletion. Replace files atomically. Select at most 32 sources and 1 MiB per file. YAML and JSON contribute scalar values, including ordinary settings that meet the byte length threshold. YAML aliases are rejected. Other files use one `KEY=value` assignment per line with optional quotes and no shell expansion. Values are matched literally and case-sensitively.

`secrets.refresh_seconds` controls caching. The default `0` is immediate refresh: each new masking context rereads every environment variable and file, and malformed sources fail the operation. A positive value caches the last good snapshot for that many seconds; file stat fingerprints still force a rotation-aware reload after replacement or deletion inside the window. A failed refresh keeps the last good values instead of failing requests, and stale environment values remain until the interval expires. `camo_source_bench` measures immediate versus cached source reads.

Entropy detection defaults to off. It measures Shannon entropy in bits per character for mixed-case ASCII tokens with digits, up to 256 characters. Hex strings and common checksum, generated-code and public ID contexts are excluded. This heuristic can miss real keys and flag benign data. Prefer explicit discovery for known values.

## Optional legacy BERT profile

The default [NER example](../examples/camoai.ner.example.json), `scripts/quickstart.sh` and the Homebrew package use the pinned CamoAI PII MiniLM model. The [legacy BERT example](../examples/camoai.ner.bert.example.json) remains available as an optional single-model English profile for the generic WordPiece `bert-base-NER` baseline. Quickstart and Homebrew do not download it: place `model_quantized.onnx`, `vocab.txt` and `config.json` under `build-assets/bert`, then point `CAMOAI_CONFIG` at the example when that baseline is wanted.

## Detection benchmark

```sh
cmake --build build --target camo_detection_bench
./build/camo_detection_bench
```

[The labeled corpus](../tests/detection.cpp) contains synthetic prompts, code, tool calls, output and negative controls. Each detector runs on its own positives plus all negatives. Combined mode runs all 11 samples. Each positive has one labeled secret. A leak means the original secret remains visible. False positives are modified negative samples. Precision is detected positives divided by all positive predictions. Recall is detected positives divided by labeled positives. Restoration checks exact round trips. Mean wall time covers 100 mask calls per sample with fresh contexts, excluding initialization, file loading, network and optional NER. Results describe this small regression suite only.

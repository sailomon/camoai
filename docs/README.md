# CamoAI documentation

[Diagnostics, notifications, WebSocket streams, jobs and authentication](runtime.md)

[Generated configuration reference](configuration.md) · [Versioned JSON Schema](../schema/config.schema.json)

[Privacy Discovery Mode, MCP, project rules and encoded data](discovery.md) · [Offline checks](offline.md)

Start with the [Homebrew installation](../README.md#homebrew-macos),
[build instructions](../README.md#build) and [first request](../README.md#quick-start).
Prebuilt release archives are described in [prebuilt binaries](../README.md#prebuilt-binaries).
CamoAI accepts local HTTP requests, scans supported text fields, forwards masked
JSON to the selected provider and restores matching tokens in JSON or SSE replies.
Review [compatibility](../README.md#compatibility) and [privacy limits](../README.md#privacy-limits)
before connecting an application.

| Task | Guide | Example |
|---|---|---|
| Set the port, size limits, timeouts, worker pool and detection cache | [Server and performance](server.md) | [Server JSON](../examples/camoai.example.json) |
| Build and run the minimal Docker image, compose example and GHCR publishing | [Docker image](docker.md) | [Dockerfile](../Dockerfile) or [compose](../compose.yaml) |
| Configure coding agents and tool calls | [Agent setup](coding-agents.md) | [Agent policies](../examples/camoai.agents.example.json) |
| Route Codex and Claude through one port | [Providers and clients](providers.md) | [Providers](../examples/camoai.providers.example.json) or [gateway](../examples/camoai.gateway.example.json) |
| Separate work and personal traffic on one machine | [Work and personal use](work-personal.md) | [Two local listeners](work-personal.md#example-with-two-local-listeners) |
| Mask custom identifiers, enable stable pseudonyms or use local NER | [Privacy policy](privacy.md) | [Rule actions](../examples/camoai.rules.example.json) or [NER JSON](../examples/camoai.ner.example.json) |
| Inspect logs, audit decisions, live events and metrics | [Operations](operations.md) | [Management JSON](../examples/camoai.management.example.json) |
| Compare local PII models, licenses and resource needs | [Model evaluation](model-evaluation.md) | |
| Compare NER window sizes for quality and latency | [NER window benchmark](ner-window-benchmark.md) | |
| Run synthetic or full privaite-bench scoring | [Benchmark integration](benchmark.md) | |
| Measure Polish, English and mixed-language NER samples | [Multilingual coverage](multilingual.md) | [Samples](../tests/fixtures/multilingual_ner_samples.json) |
| Compare BERT with the selected specialist PII model | [Specialist model comparison](specialist-model.md) | [Specialist JSON](../examples/camoai.ner.privaite.example.json) |
| Review secret-format coverage and benign lookalikes | [Secret-format coverage](secret-detection.md) | [Secret fixtures](../tests/fixtures/secret_formats.json) |
| Review prose postal-address and date-of-birth coverage | [Prose PII coverage](prose-pii.md) | [Prose fixtures](../tests/fixtures/prose_pii.json) |
| Review detection quality, calibration, profiles, record IDs, repeats, evidence and rechecks | [Detection quality](detection-quality.md) | [Calibration fixtures](../tests/fixtures/ner_calibration_validation.json) |
| Review multimodal handling, proxy comparison and agent replay | [Agent benchmarks](agent-benchmarks.md) | [Detector evidence](../tests/fixtures/detector_evidence.json) |
| Profile detectors and the full proxy | [Detector performance](performance.md) | [Performance input](../tests/fixtures/performance_input.txt) |

## Combine settings

CamoAI reads one JSON object at startup. Copy the relevant top-level keys into
one file. For example, add the entire `management` property to the providers
example, set each referenced environment variable and start the process with
`CAMOAI_CONFIG=./local.json ./build/camoai`. See [live reload](server.md#reload-without-a-restart) for settings you can update with SIGHUP. Example
commands assume the repository root as the working directory.
See [environment variables](../README.md#configuration) and [architecture](../README.md#architecture).

# Configuration reference

Generated from [schema/config.schema.json](../schema/config.schema.json) (`https://camoai.local/schema/config-0.1.0.json`).
Edit the schema and regenerate this file instead of editing the table by hand.

| Path | Constraints | Description |
|---|---|---|
| `server` | object, no extra keys | Listener, worker, timeout and payload limits. Restart required. |
| `server.host` | string | IPv4 address the HTTP listener binds to. Default 127.0.0.1 keeps it loopback-only; 0.0.0.0 listens on all interfaces. |
| `server.port` | integer, minimum: 0, maximum: 65535 | TCP port on the IPv4 listen address; 0 selects an ephemeral port. |
| `server.workers` | integer, minimum: 1, maximum: 256 | HTTP worker and connection count. |
| `server.max_connections` | integer, minimum: 1, maximum: 1024 | Maximum accepted local connections before overload rejection. |
| `server.stream_workers` | integer, minimum: 1, maximum: 64 | Dedicated coroutine I/O workers for long-lived SSE streams. |
| `server.max_concurrent_requests` | integer, minimum: 1, maximum: 256 | Shared routed-request processing slots; capped at server.workers. |
| `server.connect_timeout_seconds` | integer, minimum: 1, maximum: 86400 | Upstream connection timeout; capped at server.upstream_timeout_seconds. |
| `server.upstream_timeout_seconds` | integer, minimum: 1, maximum: 86400 | Upstream transfer timeout per attempt. |
| `server.client_timeout_seconds` | integer, minimum: 1, maximum: 86400 | Local read and write timeout. |
| `server.max_header_bytes` | integer, minimum: 1, maximum: 1048576 | Maximum request header bytes. |
| `server.max_request_bytes` | integer, minimum: 1, maximum: 268435456 | Maximum compressed and decoded request bytes. |
| `server.max_response_bytes` | integer, minimum: 1, maximum: 268435456 | Maximum buffered upstream JSON response bytes. |
| `server.max_sse_event_bytes` | integer, minimum: 1, maximum: 268435456 | Maximum SSE line and event bytes. |
| `server.keep_alive_timeout_seconds` | integer, minimum: 1, maximum: 3600 | Idle timeout for parked keep-alive connections. |
| `server.keep_alive_max_requests` | integer, minimum: 0, maximum: 10000 | Maximum requests served per keep-alive connection; 0 allows unlimited requests. |
| `server.upstream_max_attempts` | integer, minimum: 1, maximum: 8 | Maximum upstream attempts for retryable model-list requests. |
| `server.upstream_retry_backoff_ms` | integer, minimum: 0, maximum: 10000 | Base delay in milliseconds between retryable upstream attempts; 0 disables delay. |
| `server.shutdown_grace_seconds` | integer, minimum: 0, maximum: 600 | Seconds to drain in-flight requests and streams after SIGINT or SIGTERM; 0 stops immediately. |
| `server.overload_retry_after_seconds` | integer, minimum: 0, maximum: 3600 | Retry-After seconds added to overload 503 responses; 0 omits the header. |
| `management` | object, no extra keys | Authenticated local logs, audit, dashboard and notification settings. Restart required. |
| `management.enabled` | boolean | Enable authenticated management endpoints. |
| `management.api_key_env` | string, min length: 1, pattern: ^[A-Za-z0-9_]+$ | Environment variable holding the management bearer key. |
| `management.dashboard` | boolean | Serve the local browser dashboard and protect metrics. |
| `management.logs` | boolean | Retain request logs in memory. |
| `management.audit` | boolean | Retain privacy audit decisions in memory. |
| `management.include_timings` | boolean | Include timing fields, including upstream attempts and retry backoff, in records. |
| `management.include_detection_counts` | boolean | Include detector counts in audit records. |
| `management.level` | string, enum: info, warn | Minimum log level for output and history. |
| `management.buffer_size` | integer, minimum: 1, maximum: 100000 | Retained log and audit entry capacity. |
| `management.retention_minutes` | integer, minimum: 1, maximum: 10080 | Retention window in minutes. |
| `management.max_streams` | integer, minimum: 1, maximum: 32 | Maximum live management and discovery streams. |
| `management.log_console` | boolean | Write JSON metadata logs to stderr. |
| `management.log_file` | string | Absolute private log file path. |
| `management.log_queue` | integer, minimum: 1, maximum: 100000 | Bounded asynchronous log queue length. |
| `management.log_bytes` | integer, minimum: 1, maximum: 1073741824 | Log rotation size threshold; at least 1024 with a file. |
| `management.log_retention` | integer, minimum: 1, maximum: 100 | Number of rotated log archives to retain. |
| `gateway` | object, no extra keys | Per-installation inference credentials, scopes, rotation overlap and limits. Reload with SIGHUP; absent or empty preserves unauthenticated inference. |
| `gateway.credentials` | object, extra keys: object | Named gateway credentials presented by local installations on inference routes; never used for management, discovery or metrics. |
| `gateway.credentials.<name>` | object, no extra keys | One installation credential and its optional restrictions. |
| `gateway.credentials.<name>.api_key_env` | string, min length: 1, pattern: ^[A-Za-z0-9_]+$ | Environment variable holding the active credential token. |
| `gateway.credentials.<name>.previous_api_key_env` | string, min length: 1, pattern: ^[A-Za-z0-9_]+$ | Environment variable holding the previous token accepted during rotation. |
| `gateway.credentials.<name>.projects` | array, minimum items: 1, unique items: True | Allowed configured project scopes; omitted allows all projects. |
| `gateway.credentials.<name>.applications` | array, minimum items: 1, unique items: True | Allowed configured application scopes; omitted allows all applications. |
| `gateway.credentials.<name>.requests_per_minute` | integer, minimum: 1, maximum: 100000 | Per-credential request rate limit; unset disables the limit. |
| `gateway.credentials.<name>.max_concurrent_requests` | integer, minimum: 1, maximum: 1024 | Per-credential concurrent request limit; unset disables the limit. |
| `codex_models` | array | Local Codex model catalog metadata. |
| `codex_models[].slug` | string | Codex model slug. |
| `providers` | object, extra keys: object | Named provider endpoints selected by the client base URL. |
| `providers.<name>` | object, no extra keys | Provider endpoint and credential source. |
| `providers.<name>.base_url` | string, pattern: ^(?:https://[^\s]+|http://127\.0\.0\.1(?::[0-9]+)?(?:/[^\s]*)?)$ | HTTPS URL or loopback HTTP base URL. |
| `providers.<name>.api_key_env` | string, min length: 1, pattern: ^[A-Za-z0-9_]+$ | Environment variable holding the provider key. |
| `providers.<name>.auth` | string, enum: auto, bearer, x-api-key | Credential header policy. |
| `default_provider` | string | Provider alias for /v1/chat/completions. |
| `sensitive_provider` | string | Provider alias for requests that masked or redacted detected PII; clean requests use the normal route. |
| `sensitive_mode` | string, enum: mask, route | How sensitive requests are sent to sensitive_provider: mask detected PII before forwarding (default) or route the raw request without masking or response restoration. |
| `enforcement` | string, enum: enforce, shadow, passthrough | Policy enforcement mode: enforce blocks, masks, redacts and routes sensitive traffic (default); shadow forwards original requests and responses unchanged while auditing what would have happened; passthrough forwards original bytes unchanged without running detection (baseline only). |
| `fallback_provider` | string | Provider alias used for omitted responses and messages mappings. |
| `responses` | string | Provider alias for Responses routes. |
| `messages` | string | Provider alias for Messages routes. |
| `gemini` | string | Provider alias for Gemini routes. |
| `pseudonyms` | object, no extra keys | Deterministic HMAC pseudonym settings, enabled by default. Restart required. |
| `pseudonyms.enabled` | boolean | Use stable pseudonyms (default true). Set false for fresh per-request tokens. |
| `pseudonyms.key_env` | string, min length: 1, pattern: ^[A-Za-z0-9_]+$ | Environment variable holding a 64-digit hex HMAC key. |
| `pseudonyms.key_file` | string, min length: 1, pattern: ^/ | Absolute path to a 64-digit hex HMAC key file, created with mode 0600 when missing. |
| `restore` | object, no extra keys | Response restoration policy for text, arguments, tools and fields. |
| `restore.text` | boolean | Restore tokens in text fields. |
| `restore.arguments` | boolean | Restore tokens in tool arguments. |
| `restore.tools` | object, extra keys: boolean | Per-tool argument restoration switch. |
| `restore.tools.<name>` | boolean |  |
| `restore.fields` | object, extra keys: object | Per-tool, per-field restoration switches. |
| `restore.fields.<name>` | object, extra keys: boolean |  |
| `privacy` | object, no extra keys | Shared JSON field policy settings. |
| `privacy.unknown_fields` | string, enum: inspect, reject | Inspect unknown fields recursively or reject them with HTTP 400. |
| `privacy.profile` | string, enum: balanced, strict, maximum | Default NER action policy for direct and indirect identifiers; explicit ner.actions and ner.default_action override it. |
| `privacy.media` | string, enum: inspect, reject, strip | Handling for multimodal media parts: inspect (default) passes media after textual metadata and payload redaction, strips media when sensitive content cannot be rewritten, reject returns HTTP 400 and strip removes all media parts. |
| `privacy.ocr` | object, no extra keys | Optional local OCR command for raster media. Output is inspected as text; media is removed when OCR finds sensitive content or fails. |
| `privacy.ocr.command` | array, minimum items: 1, maximum items: 32 | Argument array; at least one argument must contain the {input} temporary file placeholder. Executed without a shell. |
| `privacy.ocr.timeout_ms` | integer, minimum: 100, maximum: 60000 | OCR process timeout in milliseconds. |
| `privacy.ocr.max_output_bytes` | integer, minimum: 1, maximum: 16777216 | Maximum OCR stdout bytes accepted before removing the raster media fail-closed. |
| `privacy.repeated_mentions` | boolean | Reuse high-confidence entity matches within one request across fields and repeated tool results. |
| `privacy.relax_strict_detection` | boolean | Mask checksum-shaped identifier candidates even when checksum validation fails. By default shape-only candidates are flagged for review and leave text unchanged. |
| `secrets` | object, no extra keys | Secret discovery sources refreshed by masking contexts. |
| `secrets.env` | array, maximum items: 32 | Environment variable names to read as literal secrets. |
| `secrets.files` | array, maximum items: 32 | Config-relative secret source file paths. |
| `secrets.min_length` | integer, minimum: 1, maximum: 1048576 | Minimum accepted secret length. |
| `secrets.refresh_seconds` | integer, minimum: 0, maximum: 86400 | Secret source cache lifetime; 0 rereads every masking context. |
| `entropy` | object, no extra keys | Entropy heuristic for mixed-case ASCII tokens. |
| `entropy.enabled` | boolean | Enable entropy detection. |
| `entropy.min_bits` | number, maximum: 6.1, exclusive minimum: 0 | Minimum Shannon entropy in bits per character. |
| `entropy.min_length` | integer, minimum: 1, maximum: 256 | Minimum token length for entropy scanning. |
| `parallelism` | object, no extra keys | Detection worker sharing settings. Restart required. |
| `parallelism.mode` | string, enum: adaptive, disabled, fixed | Work-sharing scheduling mode. |
| `parallelism.work_stealing` | boolean | Allow idle workers to assist tasks. |
| `parallelism.max_workers_per_request` | integer, minimum: 1, maximum: 256 | Workers per request including the owner; capped at server.workers. |
| `parallelism.reserved_workers` | integer, minimum: 0, maximum: 255 | Workers kept available for HTTP acceptance; must be below server.workers. |
| `parallelism.min_parallel_bytes` | integer, minimum: 0, maximum: 268435456 | Adaptive scheduling threshold in bytes. |
| `parallelism.parallel_ner` | boolean | Distribute NER windows across workers. |
| `parallelism.parallel_regex` | boolean | Distribute independent regex expressions, including sharded built-in detector groups. |
| `parallelism.parallel_strategy` | string, enum: serial, lpt, adaptive | Detector scheduling strategy: serial (default) preserves alphabetical detector order, count-based shards and in-order work dispatch; lpt schedules highest-cost detectors first with balanced shard packing; adaptive measures per-detector execution time in per-detector shards and rebalances shards at runtime with hysteresis and cooldowns (cold start falls back to lpt static weights). |
| `cache` | object, no extra keys | Shared detection cache settings. |
| `cache.enabled` | boolean | Enable the detection cache. |
| `cache.strategy` | string, enum: lru | Cache eviction strategy. |
| `cache.max_memory_mb` | integer, minimum: 1, maximum: 65536 | Estimated cache entry memory budget. |
| `cache.max_entries` | integer, minimum: 1, maximum: 10000000 | Total cache entry budget. |
| `cache.shards` | integer, minimum: 1, maximum: 1024 | Independent cache shard count. |
| `cache.ttl_seconds` | integer, minimum: 1, maximum: 31536000 | Cache entry lifetime in seconds. |
| `cache.min_fragment_bytes` | integer, minimum: 0, maximum: 268435456 | Minimum fragment size admitted to regex scans; NER fields are cached regardless. |
| `cache.negative_caching` | boolean | Cache scans with no matches. |
| `cache.single_flight` | boolean | Coalesce concurrent scans for one key. |
| `cache.detectors` | object, no extra keys |  |
| `cache.detectors.regex` | boolean | Cache regex detections. |
| `cache.detectors.ner` | boolean | Cache NER detections. |
| `ner` | object, no extra keys | Local token classification policy, single model or named models, with Core ML ANE preference and CPU fallback when supported. |
| `ner.models` | object, extra keys: #/$defs/ner_model | Named local NER models combined into one detector. |
| `ner.models.<name>` | object | Named local ONNX or Core ML token classification model. |
| `ner.models.<name>.model` | string | ONNX or Core ML model path relative to configuration. |
| `ner.models.<name>.fallback_model` | string, min length: 1 | Optional ONNX CPU fallback model path relative to configuration. |
| `ner.models.<name>.backend` | string, enum: auto, ane, cpu | Inference backend preference: auto prefers Core ML ANE on macOS and falls back to CPU; ane prefers ANE with CPU fallback; cpu forces CPU. |
| `ner.models.<name>.vocab` | string | WordPiece vocabulary path. |
| `ner.models.<name>.config` | string | Model metadata JSON path providing model_type and id2label. |
| `ner.models.<name>.tokenizer` | one of: string, object | Tokenizer configuration. |
| `ner.models.<name>.tokenizer.type` | string, enum: wordpiece, unigram, tokenizer_json, xlm-r, sentencepiece | Tokenizer kind. |
| `ner.models.<name>.tokenizer.vocab` | string | WordPiece vocabulary path. |
| `ner.models.<name>.tokenizer.path` | string | Hugging Face tokenizer.json path. |
| `ner.models.<name>.tokenizer.file` | string | Alias for tokenizer.json path. |
| `ner.models.<name>.architecture` | string, enum: token_classification, bert, bert_token_classification, xlmr, xlm-r, xlm-roberta, roberta, deberta, deberta-v2, openai_privacy_filter | Tokenizer-classification architecture compatibility family. |
| `ner.models.<name>.labels` | one of: array, object | Explicit ordered token labels (array or contiguous id map), overriding id2label metadata. |
| `ner.models.<name>.labels.<name>` | string, min length: 2, max length: 128 |  |
| `ner.models.<name>.inputs` | object, no extra keys | Optional role-to-tensor mapping for ONNX model inputs. |
| `ner.models.<name>.inputs.input_ids` | string, min length: 1 | ONNX input name for token ids. |
| `ner.models.<name>.inputs.attention_mask` | string, min length: 1 | ONNX input name for attention mask. |
| `ner.models.<name>.inputs.token_type_ids` | string, min length: 1 | ONNX input name for segment ids. |
| `ner.models.<name>.output` | string, min length: 1 | ONNX logits output tensor name; defaults to the first output. |
| `ner.models.<name>.outputs` | object, no extra keys | Named ONNX output mapping. |
| `ner.models.<name>.outputs.logits` | string, min length: 1 |  |
| `ner.models.<name>.threshold` | number, minimum: 0, maximum: 1 | Default per-token confidence threshold. |
| `ner.models.<name>.max_tokens` | integer, minimum: 8, maximum: 512 | Token window size including special tokens. |
| `ner.models.<name>.intra_op_threads` | integer, minimum: 1, maximum: 64 | ONNX intra-op threads for local NER inference; defaults to up to four. |
| `ner.models.<name>.default_action` | string, enum: allow, mask, redact, block | Action for unlisted entity classes. |
| `ner.models.<name>.actions` | object, extra keys: string | Per-category NER actions. |
| `ner.models.<name>.actions.<name>` | string, enum: allow, mask, redact, block |  |
| `ner.models.<name>.continuation_margin` | number, minimum: 0, maximum: 1 | Threshold reduction for same-category continuations after a confident token. |
| `ner.models.<name>.thresholds` | object, extra keys: number | Per-category confidence thresholds. |
| `ner.models.<name>.thresholds.<name>` | number, minimum: 0, maximum: 1 |  |
| `ner.models.<name>.recheck` | object, no extra keys | Bounded second pass on low-confidence NER fragments with surrounding context. |
| `ner.models.<name>.recheck.enabled` | boolean | Enable the bounded recheck pass. |
| `ner.models.<name>.recheck.max_fragments` | integer, minimum: 0, maximum: 64 | Maximum low-confidence fragments rechecked per window. |
| `ner.models.<name>.recheck.context_chars` | integer, minimum: 16, maximum: 2048 | Surrounding context characters included per recheck fragment. |
| `ner.models.<name>.recheck.timeout_ms` | integer, minimum: 1, maximum: 5000 | Wall-clock budget for recheck work; late fragments are discarded and timeout keeps first-pass decisions. |
| `ner.models.<name>.recheck.margin` | number, maximum: 0.5, exclusive minimum: 0 | Confidence band below the active threshold considered uncertain. |
| `ner.models.<name>.exceptions` | object, extra keys: array | Exact case-sensitive tokenizer word exceptions per active category. |
| `ner.models.<name>.exceptions.<name>` | array, minimum items: 1, maximum items: 1024, unique items: True |  |
| `ner.models.<name>.verified_samples` | array, minimum items: 1, maximum items: 128 | Reviewed word/category samples evaluated locally at model load. |
| `ner.models.<name>.verified_samples[].text` | string | Sample sentence within one model window. |
| `ner.models.<name>.verified_samples[].word` | string, min length: 1 | Unique tokenizer word to evaluate. |
| `ner.models.<name>.verified_samples[].category` | string | Active entity category. |
| `ner.models.<name>.verified_samples[].expected` | boolean | Whether the policy should detect the word. |
| `ner.models.<name>.verified_samples[].language` | string, min length: 1, max length: 32, pattern: ^[A-Za-z0-9_-]+$ | Optional sample language label (for example en, pl or mixed). |
| `ner.model` | string | ONNX or Core ML model path relative to configuration. |
| `ner.fallback_model` | string, min length: 1 | Optional ONNX CPU fallback model path relative to configuration. |
| `ner.backend` | string, enum: auto, ane, cpu | Inference backend preference: auto prefers Core ML ANE on macOS and falls back to CPU; ane prefers ANE with CPU fallback; cpu forces CPU. |
| `ner.vocab` | string | WordPiece vocabulary path. |
| `ner.config` | string | Model metadata JSON path providing model_type and id2label. |
| `ner.tokenizer` | one of: string, object | Tokenizer configuration. |
| `ner.tokenizer.type` | string, enum: wordpiece, unigram, tokenizer_json, xlm-r, sentencepiece | Tokenizer kind. |
| `ner.tokenizer.vocab` | string | WordPiece vocabulary path. |
| `ner.tokenizer.path` | string | Hugging Face tokenizer.json path. |
| `ner.tokenizer.file` | string | Alias for tokenizer.json path. |
| `ner.architecture` | string, enum: token_classification, bert, bert_token_classification, xlmr, xlm-r, xlm-roberta, roberta, deberta, deberta-v2, openai_privacy_filter | Tokenizer-classification architecture compatibility family. |
| `ner.labels` | one of: array, object | Explicit ordered token labels (array or contiguous id map), overriding id2label metadata. |
| `ner.labels.<name>` | string, min length: 2, max length: 128 |  |
| `ner.inputs` | object, no extra keys | Optional role-to-tensor mapping for ONNX model inputs. |
| `ner.inputs.input_ids` | string, min length: 1 | ONNX input name for token ids. |
| `ner.inputs.attention_mask` | string, min length: 1 | ONNX input name for attention mask. |
| `ner.inputs.token_type_ids` | string, min length: 1 | ONNX input name for segment ids. |
| `ner.output` | string, min length: 1 | ONNX logits output tensor name; defaults to the first output. |
| `ner.outputs` | object, no extra keys | Named ONNX output mapping. |
| `ner.outputs.logits` | string, min length: 1 |  |
| `ner.threshold` | number, minimum: 0, maximum: 1 | Default per-token confidence threshold. |
| `ner.max_tokens` | integer, minimum: 8, maximum: 512 | Token window size including special tokens. |
| `ner.intra_op_threads` | integer, minimum: 1, maximum: 64 | ONNX intra-op threads for local NER inference; defaults to up to four. |
| `ner.default_action` | string, enum: allow, mask, redact, block | Action for unlisted entity classes. |
| `ner.actions` | object, extra keys: string | Per-category NER actions. |
| `ner.actions.<name>` | string, enum: allow, mask, redact, block |  |
| `ner.continuation_margin` | number, minimum: 0, maximum: 1 | Threshold reduction for same-category continuations after a confident token. |
| `ner.thresholds` | object, extra keys: number | Per-category confidence thresholds. |
| `ner.thresholds.<name>` | number, minimum: 0, maximum: 1 |  |
| `ner.recheck` | object, no extra keys | Bounded second pass on low-confidence NER fragments with surrounding context. |
| `ner.recheck.enabled` | boolean | Enable the bounded recheck pass. |
| `ner.recheck.max_fragments` | integer, minimum: 0, maximum: 64 | Maximum low-confidence fragments rechecked per window. |
| `ner.recheck.context_chars` | integer, minimum: 16, maximum: 2048 | Surrounding context characters included per recheck fragment. |
| `ner.recheck.timeout_ms` | integer, minimum: 1, maximum: 5000 | Wall-clock budget for recheck work; late fragments are discarded and timeout keeps first-pass decisions. |
| `ner.recheck.margin` | number, maximum: 0.5, exclusive minimum: 0 | Confidence band below the active threshold considered uncertain. |
| `ner.exceptions` | object, extra keys: array | Exact case-sensitive tokenizer word exceptions per active category. |
| `ner.exceptions.<name>` | array, minimum items: 1, maximum items: 1024, unique items: True |  |
| `ner.verified_samples` | array, minimum items: 1, maximum items: 128 | Reviewed word/category samples evaluated locally at model load. |
| `ner.verified_samples[].text` | string | Sample sentence within one model window. |
| `ner.verified_samples[].word` | string, min length: 1 | Unique tokenizer word to evaluate. |
| `ner.verified_samples[].category` | string | Active entity category. |
| `ner.verified_samples[].expected` | boolean | Whether the policy should detect the word. |
| `ner.verified_samples[].language` | string, min length: 1, max length: 32, pattern: ^[A-Za-z0-9_-]+$ | Optional sample language label (for example en, pl or mixed). |
| `project_rules` | object, extra keys: #/$defs/rules | Named project rule maps selected with /projects/<name>. |
| `project_rules.<name>` | object | Rule entry (rules). |
| `provider_rules` | object, extra keys: #/$defs/rules | Provider-scoped rule maps. |
| `provider_rules.<name>` | object | Rule entry (rules). |
| `application_rules` | object, extra keys: #/$defs/rules | Application-scoped rule maps selected with /apps/<name>. |
| `application_rules.<name>` | object | Rule entry (rules). |
| `mcp_servers` | object, extra keys: object | Stateless HTTP MCP tool server endpoints. |
| `mcp_servers.<name>` | object, no extra keys |  |
| `mcp_servers.<name>.base_url` | string, pattern: ^(?:https://[^\s]+|http://127\.0\.0\.1(?::[0-9]+)?(?:/[^\s]*)?)$ | Complete HTTP tool endpoint. |
| `mcp_servers.<name>.api_key_env` | string, min length: 1, pattern: ^[A-Za-z0-9_]+$ | Environment variable holding the tool credential. |
| `mcp_servers.<name>.auth` | string, enum: auto, bearer, x-api-key | Credential header policy. |
| `jobs` | object, no extra keys | In-memory Responses background job settings. |
| `jobs.enabled` | boolean | Enable background Responses jobs. |
| `jobs.ttl_seconds` | integer, minimum: 1, maximum: 86400 | Job mapping lifetime in seconds. |
| `jobs.capacity` | integer, minimum: 1, maximum: 1024 | Maximum stored job mappings. |
| `notifications` | object, no extra keys | Rate-limited local policy and detector notifications. |
| `notifications.enabled` | boolean | Enable notifications. |
| `notifications.target` | string, enum: stderr, syslog | Notification sink. |
| `notifications.interval_seconds` | integer, minimum: 1, maximum: 86400 | Minimum interval per notification kind. |
| `discovery` | object, no extra keys | Asynchronous privacy discovery worker and bounded finding store. |
| `discovery.enabled` | boolean | Enable Discovery endpoints and sampling. |
| `discovery.workers` | integer, minimum: 1, maximum: 8 | Parallel discovery scan workers; defaults to up to two background threads. |
| `discovery.mode` | string, const: observe | Discovery operating mode. |
| `discovery.store_raw_values` | boolean, const: False | Raw values are never stored. |
| `discovery.max_findings` | integer, minimum: 1, maximum: 100000 | Maximum unique findings retained. |
| `discovery.max_queue_size` | integer, minimum: 1, maximum: 4096 | Maximum queued masked requests. |
| `discovery.retention_seconds` | integer, minimum: 1, maximum: 2592000 | Finding retention in seconds. |
| `discovery.sampling_rate` | number, maximum: 1, exclusive minimum: 0 | Outbound request sampling rate. |
| `discovery.min_bits` | number, maximum: 6.1, exclusive minimum: 0 | Entropy threshold for discovery. |
| `discovery.min_length` | integer, minimum: 1, maximum: 256 | Minimum entropy token length. |
| `discovery.detectors` | array, unique items: True | Enabled discovery detector names. |
| `discovery.candidate_patterns` | object, extra keys: string | Candidate RE2 patterns (up to 2048 UTF-8 bytes each) evaluated without activation. |
| `discovery.candidate_patterns.<name>` | string, min length: 1, max length: 2048 |  |
| `encoded` | object, no extra keys | Encoded and fragmented content guard settings. |
| `encoded.enabled` | boolean | Enable recursive base64, percent and JSON inspection. |
| `encoded.max_depth` | integer, minimum: 1, maximum: 6 | Maximum decoding depth. |
| `encoded.max_decoded_bytes` | integer, minimum: 1, maximum: 16777216 | Decoded byte budget per request. |
| `credentials` | object, no extra keys | Context-based credential field detection in logs, assignments, JSON and tool output. |
| `credentials.fields` | array, minimum items: 1, maximum items: 256, unique items: True | Exact case-insensitive credential field names, replacing the default list; combined with additional_fields at most 256 effective names are allowed and names must be unique ignoring case. |
| `credentials.additional_fields` | array, minimum items: 1, maximum items: 256, unique items: True | Additional credential field names appended to the defaults; combined with fields at most 256 effective names are allowed and names must be unique ignoring case. |
| `credentials.action` | string, enum: mask, redact, block, flag | Action for context-detected credential values. |
| `credentials.min_length` | integer, minimum: 1, maximum: 256 | Minimum value length for a credential field match. |
| `json_context` | object, no extra keys | Field-path and alias policy for PII in nested JSON, serialized tool arguments and results. |
| `json_context.enabled` | boolean | Enable JSON-context field detection; false clears the fields. |
| `json_context.fields` | object, extra keys: value | Named field groups replacing the default date_of_birth/address policy. |
| `json_context.fields.<name>` | one of: array, object |  |
| `json_context.fields.<name>.aliases` | array, minimum items: 1, maximum items: 256 | Case-insensitive field aliases; underscores/hyphens are normalized. |
| `json_context.fields.<name>.paths` | array, minimum items: 1, maximum items: 256 | Dotted/bracketed paths from the JSON root, supporting * and ** wildcards. |
| `json_context.fields.<name>.action` | string, enum: mask, redact, block | Action for matched scalar values. |
| `json_context.additional_fields` | object, extra keys: value | Field groups appended to or merged with the defaults or configured fields. |
| `json_context.additional_fields.<name>` | one of: array, object |  |
| `json_context.additional_fields.<name>.aliases` | array, minimum items: 1, maximum items: 256 | Case-insensitive field aliases; underscores/hyphens are normalized. |
| `json_context.additional_fields.<name>.paths` | array, minimum items: 1, maximum items: 256 | Dotted/bracketed paths from the JSON root, supporting * and ** wildcards. |
| `json_context.additional_fields.<name>.action` | string, enum: mask, redact, block | Action for matched scalar values. |
| `disabled` | array, unique items: True | Built-in detector names to disable. |
| `patterns` | object, extra keys: #/$defs/rule | Named custom regex, literal or source rules. |
| `patterns.<name>` | object | Rule entry (rule). |
| `builtin_actions` | object, extra keys: string | Per-built-in action overrides; secret built-ins default to redact, email/PII to mask. flag records detections without changing text. |
| `builtin_actions.<name>` | string, enum: mask, redact, block, flag |  |
| `allowlist` | object, no extra keys | Exact match exceptions for reversible mask rules. |
| `allowlist.builtin` | object, extra keys: array | Allowlisted built-in matches. |
| `allowlist.builtin.<name>` | array, minimum items: 1 |  |
| `allowlist.custom` | object, extra keys: array | Allowlisted custom matches. |
| `allowlist.custom.<name>` | array, minimum items: 1 |  |

## Rule objects

Each entry in `patterns`, `project_rules.*`, `provider_rules.*` or
`application_rules.*` is a regex string or an object with exactly one of
`regex`, `literal` or `source`, optionally followed by `action` for regex
and literal rules (`mask`, `redact`, `block` or `flag`; `flag` records
detections without changing text). Source rules contain a `files` and/or
`symbols` array and are always reversible masks.

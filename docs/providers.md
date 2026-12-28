# Providers and clients

[Documentation](README.md) · [Server](server.md) · [Providers](providers.md) · [Privacy](privacy.md) · [Operations](operations.md)

## Multiple providers

Use [camoai.providers.example.json](../examples/camoai.providers.example.json) to serve several
Chat Completions providers from one process. Set `OPENAI_API_KEY` and
`ANTHROPIC_API_KEY` in the proxy environment, then run

```sh
CAMOAI_CONFIG=./examples/camoai.providers.example.json ./build/camoai
```

| Client base URL | Destination in the example |
|---|---|
| `http://127.0.0.1:8080/v1` | Default provider (OpenAI) |
| `http://127.0.0.1:8080/openai/v1` | OpenAI |
| `http://127.0.0.1:8080/anthropic/v1` | Claude via Anthropic's OpenAI compatibility layer |
| `http://127.0.0.1:8080/ollama/v1` | Local Ollama without credentials |

Choose a provider through the client base URL. The model name passes through
unchanged. Unknown routes return HTTP 404. Each provider needs a `base_url`.
The optional `api_key_env` names an environment variable holding its provider
token. Omit this field for anonymous access. Missing or empty referenced keys
stop startup. Provider names accept ASCII letters, digits, underscores and
hyphens. Set `default_provider` to one of these names.

With `providers` configured, the proxy ignores the single-provider defaults
`CAMOAI_UPSTREAM` and `CAMOAI_API_KEY`. To share masking rules across all
providers, add `patterns` and `disabled` alongside `providers` in the same file.

## Share one NER host across workstations

Run the built-in detectors on each workstation and load the NER model once
on a shared machine. Only that machine needs the model files and any
accelerator supported by your build. Size it for the team's combined traffic,
including open streams. Each stage is a full CamoAI proxy with its own rules.

```text
Client → workstation CamoAI → shared CamoAI with NER → optional company gateway → LLM
```

For Chat Completions, start the shared instance from the repository root
with the [NER example](../examples/camoai.ner.example.json) and its model files.
Set `CAMOAI_API_KEY` on this host to the gateway credential. To skip the gateway,
use the provider's base URL and key here instead.

```sh
CAMOAI_PORT=9000 CAMOAI_CONFIG=./examples/camoai.ner.example.json \
  CAMOAI_UPSTREAM=https://gateway.example.com/v1 ./build/camoai
```

On each workstation, forward a loopback port to the shared listener over SSH.
Use the same port at both ends to satisfy [Host validation](server.md#server-limits).
Keep the tunnel open and run the second command in another terminal with
`CAMOAI_CONFIG` and `CAMOAI_API_KEY` unset.

```sh
ssh -N -L 127.0.0.1:9000:127.0.0.1:9000 user@ner-host
CAMOAI_PORT=8080 CAMOAI_UPSTREAM=http://127.0.0.1:9000/v1 ./build/camoai
```

Point the client at `http://127.0.0.1:8080/v1`. The workstation forwards
**the entire locally masked request**. Trust the shared host with everything
local rules miss. For example, the workstation can replace an email with a
token while leaving a person's name visible to the shared host. NER can then
mask the name before the gateway sees the prompt. If the model echoes both
tokens, the shared proxy restores the name and the workstation restores the
email. Values removed by `redact` stay redacted.

The example blocks detected locations. A block on the shared host stops the
request before the gateway and can appear as HTTP 403 `upstream_http` on the
workstation. A tunnel outage also stops delivery. Test both cases with synthetic
prompts before rollout. If you configure `providers`, set the next hop in the
provider's `base_url` on each instance because `CAMOAI_UPSTREAM` is ignored.

## Route sensitive requests to a local model

Set top-level `sensitive_provider` to a configured provider name to keep prompts
with detected PII on a local upstream while clean prompts use the normal provider:

```json
{
  "default_provider": "cloud",
  "sensitive_provider": "local",
  "providers": {
    "cloud": {
      "base_url": "https://api.openai.com/v1",
      "api_key_env": "OPENAI_API_KEY"
    },
    "local": {
      "base_url": "http://127.0.0.1:11434/v1"
    }
  }
}
```

Requests with at least one masked or redacted detection use the local provider
with the same route path suffix, protocol, provider rules and credential policy.
Clean requests use their configured cloud route. Blocked requests are still
rejected before any upstream call. Local provider failures are returned directly
and never retried against the cloud provider. The same rule applies to Chat
Completions, Responses, Messages and Gemini routes, streaming responses,
WebSocket turns and background Responses jobs (including polling). Provider
routes only; MCP routes stay on their configured server. The local provider must
serve the client protocol used on the selected route.

Add top-level `sensitive_mode` to choose how detected-sensitive requests are
sent to the local provider:

- `"mask"` (default) masks or redacts detected PII before forwarding to the local
  provider and restores the original values in the response.
- `"route"` forwards the decompressed raw request without masking tokens or
  response restoration. Detection and policy validation still run first, so
  blocked, protected or invalid requests are rejected and clean requests still
  use the normal provider. The local provider therefore receives the original
  sensitive values.

```json
{
  "default_provider": "cloud",
  "sensitive_provider": "local",
  "sensitive_mode": "route",
  "providers": {
    "cloud": {"base_url": "https://api.openai.com/v1", "api_key_env": "OPENAI_API_KEY"},
    "local": {"base_url": "http://127.0.0.1:11434/v1"}
  }
}
```

## One port for Codex and Claude Desktop

The [multi-provider example](../examples/camoai.providers.example.json) routes by HTTP path.
The same model alias can appear on both routes. The proxy uses the original
protocol and appends the corresponding suffix to the provider base URL.

| Local POST path | Configuration key | Upstream suffix |
|---|---|---|
| `/v1/chat/completions` | `default_provider` | `/chat/completions` |
| `/v1/responses` | `responses` | `/responses` |
| `/v1/responses/compact` | `responses` | `/responses/compact` |
| `/v1/responses/input_tokens` | `responses` | `/responses/input_tokens` |
| `/v1/messages/count_tokens` | `messages` | `/messages/count_tokens` |
| `/v1/messages` or `/v1/messages?beta=true` | `messages` | `/messages` |

For a shared corporate gateway, copy [the gateway example](../examples/camoai.gateway.example.json),
replace its base URL and set `COMPANY_GATEWAY_KEY`. The gateway must serve the
protocols used by the clients. Set `fallback_provider` to supply omitted
`responses` and `messages` mappings. Explicit mappings win. Unknown paths return
404. Upstream errors never trigger a retry with another provider.

Provider `auth` accepts `bearer`, `x-api-key`, or `auto` (default). Auto selects
`x-api-key` for Messages and bearer for the other routes. CamoAI supplies the
provider credential from its environment. Client subscription credentials
are ignored.

For Codex, merge the following into the user-level `~/.codex/config.toml`.
Set the model to an ID accepted by the gateway.

```toml
model_provider = "camoai"

[model_providers.camoai]
name = "CamoAI"
base_url = "http://127.0.0.1:8080/v1"
wire_api = "responses"
supports_websockets = true
requires_openai_auth = false
```

Codex requests `GET /v1/models?client_version=...`. The local response contains
the top-level `codex_models` array from your configuration. Supply complete
Codex model metadata records with a `slug` for custom models. The default empty
array lets the CLI use fallback metadata for the selected model.

For Claude Code, set `ANTHROPIC_BASE_URL=http://127.0.0.1:8080` and use API key
mode with a local placeholder key. For Claude Desktop on 3P, select the gateway
provider and set `inferenceGatewayBaseUrl` to `http://127.0.0.1:8080` where local
HTTP is permitted. The app appends `/v1/messages`. CamoAI forwards
`GET /v1/models` to the Messages provider, including cursor pagination.
Alternatively, set `inferenceModels` to full Claude model IDs. The listener is
plain HTTP on IPv4 loopback by default (`CAMOAI_HOST` can change the bind
address for a trusted reverse proxy or container). Deployments requiring HTTPS
need a TLS terminator.

The native routes handle JSON and HTTP SSE for text and tool workflows.
See [coding agents](coding-agents.md) for the Responses WebSocket bridge and
Gemini routes. For compressed JSON requests, see [server limits](server.md#compressed-json-requests).
Local smoke tests used Codex CLI 0.178.0 and Claude Code 2.1.345 against a
simulated provider. Both clients read a file through a tool call and returned
the result on a second turn. Claude Desktop and live provider accounts have
not been tested. Subscription credential forwarding, binary
attachments and asynchronous job retrieval are
outside this HTTP interface.

CamoAI decodes serialized tool arguments and JSON tool results before scanning.
It preserves signed thinking and encrypted fields and rejects matching sensitive
values in protected history. Regular expressions matching protocol identifiers
can disrupt requests. Numeric values and encoded data can pass through unchanged.

## Gateway credentials

When CamoAI fronts a corporate provider key for local installations, add a
top-level `gateway` object as shown in [the gateway example](../examples/camoai.gateway.example.json).
Absent or empty `gateway.credentials` preserves unauthenticated inference.
Each named credential declares `api_key_env`; optional `previous_api_key_env`
accepts the old token during rotation, optional `projects` and `applications`
restrict scoped routes, and optional `requests_per_minute` and
`max_concurrent_requests` bound one installation. Names accept ASCII letters,
digits, underscores and hyphens. Credentials matching the management key are
rejected at startup and reload.

Inference requests present the credential in exactly one of
`Authorization: Bearer <token>`, `x-api-key: <token>` or
`x-goog-api-key: <token>`. Missing, duplicate, malformed or conflicting
credentials return 401 `authentication_failed` without forwarding upstream.
A credential with `projects` or `applications` may only use matching
`/projects/<name>` and `/apps/<name>` prefixes; other scopes return 403
`gateway_scope_denied`. Per-credential `requests_per_minute` returns 429
`rate_limited` and `max_concurrent_requests` returns 503 `overloaded`.
Concurrency slots stay acquired for the full lifetime of streamed responses and
live WebSocket connections. Background Responses jobs are bound to the
credential that created them; another credential receives 404 for the ticket.
Audit events record a keyed fingerprint of the credential name as
`gateway_credential`, never the plaintext name or token. The fingerprint uses
the configured or auto-generated pseudonym key, or an ephemeral per-process
key when `pseudonyms.enabled=false`.

A local installation points its own provider `api_key_env` at its installation
token and sends it to CamoAI; the corporate configuration validates that token
and forwards only its provider key. To rotate without a restart, start the
process with environment variables for both tokens, switch `api_key_env` to the
new variable and move the old one to `previous_api_key_env`, send SIGHUP, update
installations, then remove `previous_api_key_env` and reload again. Revoke by
removing the credential from the replacement configuration and sending SIGHUP;
new requests use the new snapshot while existing connections retain their
previous snapshot until disconnect. Reload with SIGHUP can swap which
environment variable names hold tokens; changing a variable's value in a
running process requires a restart.

CamoAI does not read client login stores or forward incoming client authorization headers to providers. Use a distinct management key.
Management, discovery and metrics routes accept only the management bearer.
`/healthz` and `/dashboard` keep their existing behavior. See
[operations](operations.md#active-rules-and-processing-errors) for the error
codes and [server reload](server.md#reload-without-a-restart) for reload rules.

## Provider contract fixtures

[The contract fixture](../tests/fixtures/provider_contracts.json) defines synthetic
request, JSON response and streaming SSE examples for Chat Completions, Responses,
Messages, Gemini, Codex, Claude Code and MCP. The `provider_contracts` CTest
starts the real proxy and verifies the upstream payload is masked, the upstream
target path is correct, and JSON or SSE restoration matches each protocol. MCP
results remain masked and are never restored into tool output. Extend the fixture
when adding a provider route or changing a wire event shape.


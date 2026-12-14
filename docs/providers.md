# Providers and clients

[Documentation](README.md) · [Server](server.md) · [Providers](providers.md) · [Privacy](privacy.md) · [Operations](operations.md)

## Multiple providers

Use [camoai.providers.example.json](../camoai.providers.example.json) to serve several
Chat Completions providers from one process. Set `OPENAI_API_KEY` and
`ANTHROPIC_API_KEY` in the proxy environment, then run

```sh
CAMOAI_CONFIG=./camoai.providers.example.json ./build/camoai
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

## One port for Codex and Claude Desktop

The [multi-provider example](../camoai.providers.example.json) routes by HTTP path.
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

For a shared corporate gateway, copy [the gateway example](../camoai.gateway.example.json),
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
HTTP on IPv4 loopback only. Deployments requiring HTTPS need a TLS terminator.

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

## Provider contract fixtures

[The contract fixture](../tests/fixtures/provider_contracts.json) defines synthetic
request, JSON response and streaming SSE examples for Chat Completions, Responses,
Messages, Gemini, Codex, Claude Code and MCP. The `provider_contracts` CTest
starts the real proxy and verifies the upstream payload is masked, the upstream
target path is correct, and JSON or SSE restoration matches each protocol. MCP
results remain masked and are never restored into tool output. Extend the fixture
when adding a provider route or changing a wire event shape.


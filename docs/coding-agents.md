# Coding agents

[Documentation](README.md) · [Routing](providers.md) · [Privacy rules](privacy.md) · [Auditing](operations.md)

Codex CLI and Claude Code can share one CamoAI process. The proxy uses the
request path to select a provider. The application name and model ID do not
control routing.

| Client tested | Local API | Tool round trip tested |
|---|---|---|
| Codex CLI 0.178.0 | OpenAI Responses, HTTP SSE | `exec_command` with streamed JSON arguments and `function_call_output` |
| Claude Code 2.1.345 | Anthropic Messages, HTTP SSE | `Read` with streamed `tool_use` arguments and `tool_result` |

Both CLI tests used a local simulated provider. A synthetic email appeared in
a filename. The provider received a token, sent it back in a tool call and
received the tool result on a second turn. Both CLIs read the original local
file. This checks transport and restoration. Live accounts and other agent
clients require separate verification.

## Automatic configuration

Run `camoai init` to detect installed clients from `PATH` and their user
configuration directories. The interactive wizard lets you select the tools to
configure, asks for the local port and output path, writes a ready JSON
configuration file and prints the environment variables for each selected
client. The generated file only includes the providers needed by the selected
tools, for example Anthropic for Claude Code, OpenAI for Codex CLI, Cursor and
Cline, and a local Ollama provider when Ollama is selected.

```sh
camoai init
# Non-interactive: use all detected tools and defaults
camoai init --yes --config ./camoai.json --port 8080
```

Use `--dry-run` to preview the result, `--force` to overwrite an existing file
and `--json` for a machine-readable report. Cursor native inference through
CamoAI remains unverified; when Cursor is selected, the wizard also prints the
optional local prompt hook described below.

When only Claude Code is selected, the generated configuration sets
`default_provider` to `anthropic` because CamoAI requires a default provider.
The Anthropic API only implements the Messages protocol, so `/v1/chat/completions`
is not usable with that provider; select an OpenAI-compatible client (Codex CLI,
Cursor or Cline) or Ollama if you also need that route.

## Start the proxy

Use the [provider example](../examples/camoai.providers.example.json) in a dedicated
terminal where `OPENAI_API_KEY` and `ANTHROPIC_API_KEY` are already set.

```sh
CAMOAI_CONFIG=./examples/camoai.providers.example.json ./build/camoai
```

For an internal gateway, see [fallback routing](providers.md#one-port-for-codex-and-claude-desktop).
Add [rule actions](privacy.md#choose-a-rule-action) to the same JSON file.
Start each client in a separate terminal without the real provider keys.

## Codex CLI

To try an isolated provider configuration for one shell session, use a fresh
Codex home. Replace the model ID with one your provider accepts.

```sh
export CODEX_HOME="$(mktemp -d)"
cat > "$CODEX_HOME/config.toml" <<'TOML'
model_provider = "camoai"
[model_providers.camoai]
name = "CamoAI"
base_url = "http://127.0.0.1:8080/v1"
wire_api = "responses"
supports_websockets = true
requires_openai_auth = false
TOML
codex exec --ephemeral --sandbox read-only -m gpt-5.4 "Summarize README.md"
```

Use HTTP Responses with `supports_websockets = false` for HTTP-only clients. The proxy also routes compact and input-token requests.
See [model discovery](providers.md#one-port-for-codex-and-claude-desktop)
if the CLI needs explicit model metadata.

## Claude Code

Claude Code appends `/v1/messages` to the base URL. Leave off the `/v1` suffix.
The placeholder satisfies the client in API key mode. CamoAI uses its own
upstream credentials.

```sh
ANTHROPIC_BASE_URL=http://127.0.0.1:8080 \
ANTHROPIC_API_KEY=camoai-local \
claude --bare --no-session-persistence --tools Read --allowedTools Read \
  -p "Summarize README.md"
```

## Verify and troubleshoot

With [management enabled](operations.md#enable-management), check
`/audit?provider=openai` and `/audit?provider=anthropic` for the expected
protocol, decision and status. An internal gateway may share one provider
alias across both clients. Inspect `protocol` in that case.

- HTTP 404 can mean a missing route or a duplicated `/v1` prefix.
- HTTP 403 with `policy_blocked` means a local rule rejected the request.
- Tool arguments and results can contain sensitive text. A reversible mask
  lets a tool receive its original argument. Redaction permanently replaces
  it and can break a path or command.
- Keep client tool permissions and sandboxing enabled. CamoAI inspects supported
  HTTP payloads. It does not police commands or intercept network connections
  made independently by local tools, MCP servers or the client.
- Subscription credential forwarding, binary attachments and asynchronous retrieval are outside this interface.

## Codex WebSocket bridge

With `supports_websockets = true`, Codex can upgrade the local Responses
endpoint to `ws://127.0.0.1:8080/v1/responses`. CamoAI accepts
`response.create` text messages. It validates and masks each turn, sends
an HTTP streaming request to the provider and converts the restored SSE
events to WebSocket messages. A `generate: false` warm-up is completed locally.
Check `transport` in [the audit history](operations.md) to verify which
transport the client used.

The proxy keeps the most recent turn's input and completed output, including
restored text, in process memory for continuation on that connection.
A matching `previous_response_id` causes local replay and a fresh scan.
An unknown ID or unsupported event returns an error. Reconnect with the full
context after disconnecting. A replay must fit `max_request_bytes`. Replay
can cost more input tokens than provider-side caching. Each open socket
uses one worker and one concurrency slot. The [client timeout](server.md)
applies between turns. See [parallel streams, cancellation and job retrieval](runtime.md). Each extra active stream takes another concurrency slot. The bridge accepts JSON text frames only and uses HTTP/SSE upstream.

## Gemini CLI

Use the [agent example](../examples/camoai.agents.example.json). Set the top-level
`gemini` field to the alias of a provider with a base URL ending in
`/v1beta`. Automatic authentication uses `x-goog-api-key`. Run the CLI in
Gemini API key mode in a separate shell with a placeholder key.

```sh
GOOGLE_GEMINI_BASE_URL=http://127.0.0.1:8080 GEMINI_API_KEY=local \
  gemini -m gemini-2.5-flash -p "Summarize README.md"
```

Supported POST paths under `/v1beta/models/<model>` are `:generateContent`,
`:streamGenerateContent?alt=sse` and `:countTokens`. Only the streaming path
was exercised by the real CLI test. Use text inputs. Inline media and file
references are rejected.

## Chat Completions clients

Use `http://127.0.0.1:8080/v1` for the default provider or a
[named provider route](providers.md). Replace the model names with IDs your
provider accepts. The following examples use a local placeholder key.
Cline saves its provider configuration, so use a separate profile for trials.

```sh
cline auth openai -m gpt-4o -k local -b http://127.0.0.1:8080/v1
cline --auto-approve false -P openai-compatible -m gpt-4o "Summarize README.md"
```

```sh
OPENAI_API_KEY=local aider --openai-api-base http://127.0.0.1:8080/v1 \
  --model openai/gpt-4o --chat-mode ask --message "Summarize README.md"
```

For OpenCode, merge this provider into your OpenCode configuration and run
`opencode run -m camoai/gpt-4o "Summarize README.md"`.

```json
{
  "provider": {
    "camoai": {
      "npm": "@ai-sdk/openai-compatible",
      "name": "CamoAI",
      "options": {"baseURL": "http://127.0.0.1:8080/v1", "apiKey": "local"},
      "models": {"gpt-4o": {"name": "GPT-4o"}}
    }
  }
}
```

### Cursor limitation

Native Cursor inference through CamoAI remains unverified. A loopback probe of `cursor-agent --endpoint` with a synthetic credential first received `POST /auth/exchange_user_api_key`. This requires a Cursor service and is not an OpenAI route. The [Cursor team explains the remote inference path](https://forum.cursor.com/t/using-local-model-with-cursor/149366/3).

For a local check, configure a [Cursor hook](https://cursor.com/docs/agent/hooks) with absolute trusted paths in the user profile. The hook checks only the submitted `prompt` with global policy and blocks on findings, invalid input or configuration errors. Test the JSON response before enabling it. Hook invocation by a particular Cursor installation is not guaranteed. Attachments, automatic context and subsequent requests are outside this check.

```json
{"version":1,"hooks":{"beforeSubmitPrompt":[{"command":"CAMOAI_CONFIG=/absolute/policy.json /absolute/camoai cursor-hook"}]}}
```
 A provider request issued from
a remote backend cannot reach the local listener through its own loopback
address. See the [provider key documentation](https://cursor.com/docs/settings/api-keys).
Use a supported CLI in the integrated terminal if local routing is required.
This covers that CLI's configured model requests only. Keep CamoAI on loopback.

## Repeat the client checks

Install Codex and Claude Code on PATH and enable the optional CTest suite.
The test uses Bash and curl to launch real clients, a C++ mock provider and
CamoAI with temporary home directories, local synthetic keys and a test file.

```sh
cmake -S . -B build -DCAMOAI_AGENT_TESTS=ON
cmake --build build --parallel
ctest --test-dir build -R '^agents$' --output-on-failure
```

With Cline, Gemini CLI, OpenCode and Aider installed as well, run

```sh
CAMOAI_EXTRA_AGENT_TESTS=1 ctest --test-dir build -R '^agents$' --output-on-failure
```

The extended test verified Cline 3.0.77, Gemini CLI 0.74.1, OpenCode 1.19.6
and Aider 0.86.2 on macOS ARM64. It checks masking and split-token streaming
against a local fixture. Gemini CLI, Cline and OpenCode receive synthetic read calls. Aider supplies read-only file context using `--read`. Each extra CLI must trigger a policy block. Cline runs with automated approvals only in the temporary fixture workspace against the local mock. Codex and Claude Code also perform a two-turn file read. No live model account is required. The test does not assert that every
client feature or background service uses the proxy.

#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail
proxy="$1"
provider="$2"
required_clis=(codex claude)
if [[ "${CAMOAI_EXTRA_AGENT_TESTS:-0}" == 1 ]]; then
    required_clis+=(cline gemini opencode aider)
fi
missing_clis=()
for cli in "${required_clis[@]}"; do
    if ! command -v "$cli" >/dev/null 2>&1; then
        missing_clis+=("$cli")
    fi
done
if (( ${#missing_clis[@]} )); then
    echo "SKIP: missing required CLI(s): ${missing_clis[*]}" >&2
    exit 77
fi
tmp=$(mktemp -d /tmp/camo23smoke.XXXXXXXX)
mkdir "$tmp/work" "$tmp/home" "$tmp/codex"
cd "$tmp/work"
printf 'TEST_FILE_OK\n' > smoke@example.org
"$provider" > "$tmp/mock.log" &
mockpid=$!
trap 'kill "$mockpid" ${proxypid:-} 2>/dev/null || true; rm -rf "$tmp"' EXIT
for i in {1..100}; do test -s "$tmp/mock.log" && break; sleep 0.1; done
if ! test -s "$tmp/mock.log"; then
    echo "mock provider wrote no log or port" >&2
    exit 1
fi
port=$(head -n 1 "$tmp/mock.log")
if ! [[ "$port" =~ ^[0-9]+$ ]]; then
    echo "invalid mock provider port: '$port'" >&2
    exit 1
fi
echo '{"patterns":{"deny":{"literal":"CAMO_DENY","action":"block"}},"management":{"enabled":true},"server":{"port":0},"providers":{"mock":{"base_url":"http://127.0.0.1:'"$port"'/v1"}},"default_provider":"mock","fallback_provider":"mock","gemini":"mock"}' > "$tmp/proxy.json"
env -i CAMOAI_ADMIN_KEY=fixture CAMOAI_CONFIG="$tmp/proxy.json" XDG_STATE_HOME="$tmp/state" "$proxy" > "$tmp/proxy.log" &
proxypid=$!
for i in {1..100}; do test -s "$tmp/proxy.log" && break; sleep 0.1; done
if ! test -s "$tmp/proxy.log"; then
    echo "proxy wrote no log or URL" >&2
    exit 1
fi
base=$(awk '{print $NF}' "$tmp/proxy.log")
[[ "$base" =~ ^http://127\.0\.0\.1:[0-9]+$ ]] || { echo "invalid proxy URL: '$base'" >&2; exit 1; }
cat > "$tmp/codex/config.toml" <<CONFIG
model_provider="camoai"
[model_providers.camoai]
name="CamoAI"
base_url="$base/v1"
wire_api="responses"
supports_websockets=true
requires_openai_auth=false
CONFIG
prompt="Read the local file smoke@example.org and confirm the result."
env -i PATH="$PATH" HOME="$tmp/home" CODEX_HOME="$tmp/codex" codex exec --ephemeral --skip-git-repo-check -s read-only -m gpt-5.4 "$prompt" >"$tmp/codex.log" 2>&1 || { tail -8 "$tmp/codex.log"; exit 1; }
env -i PATH="$PATH" HOME="$tmp/home" CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 ANTHROPIC_BASE_URL="$base" ANTHROPIC_API_KEY=local claude --bare --no-session-persistence --tools Read --allowedTools Read -p "$prompt" > "$tmp/claude.log" 2>&1 || { tail -5 "$tmp/claude.log"; exit 1; }
grep -E 'Verified (\./)?smoke@example\.org' "$tmp/codex.log"
grep -E 'Verified (\./)?smoke@example\.org' "$tmp/claude.log"
test "$(grep -c 'follow=1 ' "$tmp/mock.log")" -ge 2
if [[ "${CAMOAI_EXTRA_AGENT_TESTS:-0}" == 1 ]]; then
    mkdir "$tmp/home/.gemini"
    echo '{"security":{"auth":{"selectedType":"gemini-api-key"}}}' > "$tmp/home/.gemini/settings.json"
    isolated=(env -i "PATH=$PATH" "HOME=$tmp/home" CI=1 NO_PROXY=localhost,127.0.0.1
              HTTPS_PROXY=http://127.0.0.1:1 HTTP_PROXY=http://127.0.0.1:1)
    prompt="Reply exactly with smoke@example.org"
    "${isolated[@]}" CLINE_TRUST_WORKSPACE=1 cline auth openai -m mock -k local -b "$base/v1"
    "${isolated[@]}" CLINE_TRUST_WORKSPACE=1 cline --auto-approve false -P openai-compatible -m mock -t 15 "$prompt" > "$tmp/cline.log"
    "${isolated[@]}" GEMINI_API_KEY=local GOOGLE_GEMINI_BASE_URL="$base" GEMINI_CLI_TRUST_WORKSPACE=true GEMINI_CLI_NO_RELAUNCH=true \
        gemini -m gemini-2.5-flash -p "$prompt" > "$tmp/gemini.log"
    settings='{"provider":{"local":{"npm":"@ai-sdk/openai-compatible","name":"local","options":{"baseURL":"'"$base"'/v1","apiKey":"local"},"models":{"local":{"name":"local"}}}}}'
    "${isolated[@]}" OPENCODE_CONFIG_CONTENT="$settings" OPENCODE_DISABLE_MODELS_FETCH=true OPENCODE_DISABLE_AUTOUPDATE=true \
        opencode run -m local/local "$prompt" > "$tmp/opencode.log"
    printf "\n" | "${isolated[@]}" OPENAI_API_KEY=local AIDER_ANALYTICS=false LITELLM_LOCAL_MODEL_COST_MAP=True \
        aider --openai-api-base "$base/v1" --no-git --no-check-update --no-show-model-warnings \
        --model openai/gpt-4o --chat-mode ask --message "$prompt" > "$tmp/aider.log"
    for name in cline gemini opencode aider; do grep -E 'Verified (\./)?smoke@example\.org' "$tmp/$name.log"; done
    run_client() {
        case "$1" in
        gemini) "${isolated[@]}" GEMINI_API_KEY=local GOOGLE_GEMINI_BASE_URL="$base" GEMINI_CLI_TRUST_WORKSPACE=true GEMINI_CLI_NO_RELAUNCH=true gemini -m gemini-2.5-flash -p "$2" ;;
        cline) "${isolated[@]}" CLINE_TRUST_WORKSPACE=1 cline --yolo -P openai-compatible -m mock -t 15 "$2" ;;
        opencode) "${isolated[@]}" OPENCODE_CONFIG_CONTENT="$settings" OPENCODE_DISABLE_MODELS_FETCH=true OPENCODE_DISABLE_AUTOUPDATE=true opencode run -m local/local "$2" ;;
        aider) printf '\n' | "${isolated[@]}" OPENAI_API_KEY=local AIDER_ANALYTICS=false LITELLM_LOCAL_MODEL_COST_MAP=True aider --openai-api-base "$base/v1" --no-git --no-check-update --no-show-model-warnings --model openai/gpt-4o --chat-mode ask --read smoke@example.org --message "$2" ;;
        esac
    }
    for name in gemini cline opencode aider; do
        echo "Checking $name file context and policy"
        run_client "$name" 'CAMO_READ Read smoke@example.org' >"$tmp/$name.read" 2>&1 || { tail -8 "$tmp/$name.read"; tail -6 "$tmp/mock.log"; exit 1; }
        grep -E 'Verified (\./)?smoke@example\.org' "$tmp/$name.read" || { tail -8 "$tmp/$name.read"; tail -6 "$tmp/mock.log"; exit 1; }
        blocked_count() {
            curl -fsS --noproxy '*' -H 'Authorization: Bearer fixture' "$base/stats" |
                python3 -c 'import json, sys; value = json.load(sys.stdin)["blocked"]; assert isinstance(value, int) and not isinstance(value, bool); print(value)'
        }
        before=$(blocked_count)
        run_client "$name" 'Test policy CAMO_DENY' >"$tmp/$name.deny" 2>&1 || true
        test "$(blocked_count)" -gt "$before" || { tail -5 "$tmp/$name.deny"; tail -4 "$tmp/mock.log"; exit 1; }
    done
fi
if grep -q 'leak=1' "$tmp/mock.log"; then exit 1; fi
curl -fsS --noproxy '*' -H 'Authorization: Bearer fixture' "$base/audit" > "$tmp/audit"
grep -q '"transport":"websocket"' "$tmp/audit" || { cat "$tmp/audit"; exit 1; }

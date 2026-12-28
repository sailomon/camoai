# Separate work and personal use on one machine

[Configuration guides](README.md) · [Providers and clients](providers.md) · [Coding agents](coding-agents.md)

Check whether your organization permits personal use and a separate network route. If a managed client, VPN or device policy forces traffic through the corporate gateway, use an approved separate device for personal projects. Changing a client URL alone cannot establish that the network path is private.

## Choose where to separate traffic

| Setup | Security | Convenience | Compliance | Client support |
|---|---|---|---|---|
| Two launch profiles, work through CamoAI and personal directly to a provider | A stale environment or saved login can select the wrong account. Direct requests lose local masking. | Fast switch, one local service | Only where direct personal access is allowed. Keep work on the required route. | CLI or SDK with per-process settings. A GUI with one global endpoint is easy to misconfigure. |
| Two local CamoAI processes with different ports and upstreams | Both can mask data. Any process able to reach both listeners can still choose the wrong one. | Run and update two configurations, then switch client profiles | Separate credentials and audit destinations help attribution. Ports alone cannot enforce policy. | Clients with configurable base URLs and separate profiles, including IDE extensions that isolate their settings |
| Separate OS users with independent client stores | Separates files and logins under OS permissions. Users can still share host loopback. | Switch sessions and maintain two installations or settings stores | Add user-specific network rules if access must be enforced. Device-wide policies still apply. | Useful for apps with one configuration per OS user. Check account sync and system services. |
| Work VM with its own network rules and personal tools on the host | Can restrict work egress to the gateway and deny personal access to it. Shared mounts, forwarded ports and credentials weaken isolation. | More memory, updates and workspace setup | Can enforce distinct routes if administrators approve and verify both networks | Run the actual client in the VM. With a remote IDE, check where each extension runs. |

## Example with two local listeners

Configure two independent instances using the [server settings](server.md) and [provider setup](providers.md). These ports are illustrative. Select the destination **before** sending a prompt. A project label or a rejected gateway credential cannot undo a request that already reached the gateway.

- **Work** uses `127.0.0.1:18080` and the approved corporate HTTPS gateway with the installation credential. Keep the corporate provider key at the gateway. If the gateway fails, stop work requests without retrying directly.
- **Personal** uses `127.0.0.1:18081` and the personal provider upstream with personal authentication. Start it without inherited corporate upstreams, proxy settings or installation credentials. Check every enabled provider and fallback. Keep logs, audit exports and client histories separate.

Save each endpoint and its matching login together. Avoid a machine-wide client base URL. For an OpenAI-compatible client, the corresponding bases are `http://127.0.0.1:18080/v1` and `http://127.0.0.1:18081/v1`. For Codex and Claude Code, follow the client-specific URL and authentication instructions in [coding agents](coding-agents.md). Check tool servers, telemetry and browser sessions separately, as they can use independent connections.

## Check the routes before using real data

### Verify each provider route

Point each enabled [provider route](providers.md) at a local test upstream with dummy credentials. Use separate work and personal targets and record which target should receive each protocol. Run these probes in a POSIX shell, omitting disabled routes and replacing `test-model` as needed.

```sh
probe() {
  curl --fail --silent --show-error --noproxy 127.0.0.1 \
    -H 'Content-Type: application/json' "$@"
}
for pair in 18080:work 18081:personal; do
  base="http://127.0.0.1:${pair%:*}/v1"
  profile=${pair#*:}
  probe "$base/chat/completions" \
    -d "{\"model\":\"test-model\",\"messages\":[{\"role\":\"user\",\"content\":\"$profile-chat\"}]}"
  probe "$base/responses" \
    -d "{\"model\":\"test-model\",\"input\":\"$profile-responses\"}"
  probe "$base/messages" -H 'anthropic-version: 2023-06-01' \
    -d "{\"model\":\"test-model\",\"max_tokens\":16,\"messages\":[{\"role\":\"user\",\"content\":\"$profile-messages\"}]}"
done
```

For each marker, verify both the receiving upstream and the path appended to its configured base. Expect `*-chat` on `/chat/completions`, `*-responses` on `/responses` (Codex CLI) and `*-messages` on `/messages` (Claude Code). Each `work-` marker must appear only at its designated work target and each `personal-` marker only at its personal target.

### Test client fallback

A fixed curl URL cannot exercise a client's retry settings. Use an empty test project and synthetic prompts in each actual client. First confirm that both profiles work against the test services, including streaming where required.

1. Leave the work listener running and stop only the personal listener. Send a fresh marker from the personal profile. Wait for retries to finish. Expect an error and no attempt at the work listener, corporate gateway or direct provider, even if authentication would fail.
2. Restart the personal listener and confirm it works. Stop only the work listener and repeat from the work profile. Expect an error and no attempt through the personal listener or directly to the provider.
3. Restore both listeners. Simulate an unavailable corporate gateway by stopping the work test upstream while keeping the work listener running. Verify that the work client fails without switching routes. Check connection records for retries and rejected attempts in all three tests.

Then restore the intended settings and repeat with synthetic prompts **from each actual client**, including after switching projects and restarting. Confirm the destination and account using approved connection records and provider activity. With the gateway operator, check that the work request appears and no personal request does, including rejected attempts. A successful response or an empty audit log alone proves little. If you cannot verify the route, stop before sending private content.

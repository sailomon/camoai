#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Validate examples and keep generated configuration docs in sync."""
from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCHEMA_PATH = ROOT / "schema" / "config.schema.json"
DOCS_PATH = ROOT / "docs" / "configuration.md"

DEFAULT_CREDENTIAL_FIELDS = frozenset((
    "password", "passwd", "pwd", "passphrase", "secret", "client_secret",
    "smtp_secret", "smtp_password", "secret_key", "secret_access_key",
    "aws_secret_access_key", "token", "access_token", "refresh_token",
    "auth_token", "id_token", "session_token", "bearer_token", "api_token",
    "api_key", "apikey", "api key", "backup_api_key", "access_key", "private_key",
    "presented_key", "signing_key", "master_key", "credential", "credentials",
    "authorization", "auth_header", "cookie", "session_cookie", "http_cookie",
    "http cookie", "set_cookie", "set-cookie",
    "pin", "pin_code", "pin code", "account_pin", "account pin", "card_pin",
    "card pin", "atm_pin", "passcode", "cvv", "cvc", "cvv2", "cvc2", "card_cvv",
    "card_cvc", "cvv code", "cvc code", "security_code", "security code",
    "card_security_code", "card security code", "credit_card_security_code",
    "otp", "otp_secret", "otp_secret_key", "mot_de_passe", "passwort",
    "contrasena", "contraseña", "senha", "parola", "wachtwoord", "haslo", "hasło",
    "api_nyckel", "api-nyckel",
))


def schema_load():
    return json.loads(SCHEMA_PATH.read_text())


def constraints(node):
    parts = []
    if "type" in node:
        parts.append(str(node["type"]))
    for key, label in (
        ("enum", "enum"),
        ("const", "const"),
        ("minimum", "minimum"),
        ("maximum", "maximum"),
        ("exclusiveMinimum", "exclusive minimum"),
        ("minLength", "min length"),
        ("maxLength", "max length"),
        ("minItems", "minimum items"),
        ("maxItems", "maximum items"),
        ("uniqueItems", "unique items"),
        ("pattern", "pattern"),
    ):
        if key in node:
            value = node[key]
            if isinstance(value, list):
                value = ", ".join(str(x) for x in value)
            parts.append(f"{label}: {value}")
    if "additionalProperties" in node:
        extra = node["additionalProperties"]
        if extra is False:
            parts.append("no extra keys")
        elif isinstance(extra, dict):
            parts.append("extra keys: " + (extra.get("type") or extra.get("$ref") or "value"))
    if isinstance(node.get("oneOf"), list):
        kinds = [variant.get("type") for variant in node["oneOf"]
                 if isinstance(variant, dict) and variant.get("type")]
        if kinds:
            parts.append("one of: " + ", ".join(str(kind) for kind in kinds))
    return ", ".join(parts) or "—"


def docs(schema):
    lines = [
        "# Configuration reference",
        "",
        f"Generated from [{SCHEMA_PATH.relative_to(ROOT)}](../{SCHEMA_PATH.relative_to(ROOT)}) (`{schema.get('$id', '')}`).",
        "Edit the schema and regenerate this file instead of editing the table by hand.",
        "",
        "| Path | Constraints | Description |",
        "|---|---|---|",
    ]

    def flatten(node, prefix="", depth=0):
        if depth > 6:
            return
        if "$ref" in node:
            node = schema["$defs"][node["$ref"].rsplit("/", 1)[-1]]
        if isinstance(node.get("oneOf"), list):
            for variant in node["oneOf"]:
                if not isinstance(variant, dict):
                    continue
                if "$ref" in variant:
                    variant = schema["$defs"][variant["$ref"].rsplit("/", 1)[-1]]
                if variant.get("properties") or isinstance(variant.get("additionalProperties"), dict):
                    flatten(variant, prefix, depth + 1)
        props = node.get("properties")
        if props:
            for name, child in props.items():
                if "$ref" in child:
                    child = schema["$defs"][child["$ref"].rsplit("/", 1)[-1]]
                path = f"{prefix}.{name}" if prefix else name
                description = (child.get("description") or "").replace("|", "\\|")
                lines.append(f"| `{path}` | {constraints(child)} | {description} |")
                flatten(child, path, depth + 1)
            return
        extra = node.get("additionalProperties")
        if isinstance(extra, dict):
            path = f"{prefix}.<name>"
            if "$ref" in extra:
                ref_name = extra["$ref"].rsplit("/", 1)[-1]
                if ref_name == "ner_model":
                    resolved = schema["$defs"][ref_name]
                    description = (resolved.get("description") or "").replace("|", "\\|")
                    lines.append(f"| `{path}` | object | {description} |")
                    for name, child in resolved.get("properties", {}).items():
                        if "$ref" in child:
                            child = schema["$defs"][child["$ref"].rsplit("/", 1)[-1]]
                        child_path = f"{path}.{name}"
                        child_description = (child.get("description") or "").replace("|", "\\|")
                        lines.append(f"| `{child_path}` | {constraints(child)} | {child_description} |")
                        flatten(child, child_path, depth + 1)
                    return
                description = f"Rule entry ({ref_name})."
                lines.append(f"| `{path}` | object | {description} |")
                return
            description = (extra.get("description") or "").replace("|", "\\|")
            lines.append(f"| `{path}` | {constraints(extra)} | {description} |")
            # Expand one representative nested shape without inventing a property name.
            if extra.get("properties"):
                for name, child in extra["properties"].items():
                    if "$ref" in child:
                        child = schema["$defs"][child["$ref"].rsplit("/", 1)[-1]]
                    desc = (child.get("description") or "").replace("|", "\\|")
                    lines.append(f"| `{path}.{name}` | {constraints(child)} | {desc} |")
                    flatten(child, f"{path}.{name}", depth + 1)
            elif isinstance(extra.get("oneOf"), list):
                flatten(extra, path, depth + 1)
            return
        items = node.get("items")
        if isinstance(items, dict):
            if "$ref" in items:
                items = schema["$defs"][items["$ref"].rsplit("/", 1)[-1]]
            item_props = items.get("properties")
            if isinstance(item_props, dict):
                item_prefix = f"{prefix}[]" if prefix else "[]"
                for name, child in item_props.items():
                    if "$ref" in child:
                        child = schema["$defs"][child["$ref"].rsplit("/", 1)[-1]]
                    path = f"{item_prefix}.{name}"
                    description = (child.get("description") or "").replace("|", "\\|")
                    lines.append(f"| `{path}` | {constraints(child)} | {description} |")
                    flatten(child, path, depth + 1)

    flatten(schema)
    lines.extend([
        "",
        "## Rule objects",
        "",
        "Each entry in `patterns`, `project_rules.*`, `provider_rules.*` or",
        "`application_rules.*` is a regex string or an object with exactly one of",
        "`regex`, `literal` or `source`, optionally followed by `action` for regex",
        "and literal rules (`mask`, `redact`, `block` or `flag`; `flag` records",
        "detections without changing text). Source rules contain a `files` and/or",
        "`symbols` array and are always reversible masks.",
        "",
    ])
    return "\n".join(lines)


def validate_examples(schema):
    try:
        import jsonschema
    except ImportError as error:
        raise SystemExit("config_schema requires the Python jsonschema package") from error
    validator = jsonschema.Draft202012Validator(schema)
    errors = []
    for path in sorted((ROOT / "examples").glob("camoai*.example.json")):
        data = json.loads(path.read_text())
        for error in validator.iter_errors(data):
            errors.append(f"{path.name}: {'/'.join(map(str, error.path))}: {error.message}")
    return errors, validator


def semantic_errors(config):
    if not isinstance(config, dict):
        return []
    errors = []
    server = config.get("server") if isinstance(config.get("server"), dict) else {}
    workers = server.get("workers", 8)
    upstream = server.get("upstream_timeout_seconds", 180)
    if isinstance(workers, int):
        concurrent = server.get("max_concurrent_requests")
        if isinstance(concurrent, int) and concurrent > workers:
            errors.append("server.max_concurrent_requests exceeds server.workers")
    if isinstance(upstream, int):
        connect = server.get("connect_timeout_seconds")
        if isinstance(connect, int) and connect > upstream:
            errors.append("server.connect_timeout_seconds exceeds server.upstream_timeout_seconds")
    parallelism = config.get("parallelism") if isinstance(config.get("parallelism"), dict) else {}
    if isinstance(workers, int):
        limit = parallelism.get("max_workers_per_request")
        if isinstance(limit, int) and limit > workers:
            errors.append("parallelism.max_workers_per_request exceeds server.workers")
        reserved = parallelism.get("reserved_workers")
        if isinstance(reserved, int) and reserved >= workers:
            errors.append("parallelism.reserved_workers must be below server.workers")
    secrets = config.get("secrets") if isinstance(config.get("secrets"), dict) else {}
    sources = []
    for key in ("env", "files"):
        value = secrets.get(key)
        if isinstance(value, list):
            sources.extend(value)
    if len(sources) > 32:
        errors.append("secrets env and files allow at most 32 sources")
    pseudonyms = config.get("pseudonyms") if isinstance(config.get("pseudonyms"), dict) else {}
    has_key_env = "key_env" in pseudonyms
    has_key_file = "key_file" in pseudonyms
    if pseudonyms.get("enabled", True) is False and (has_key_env or has_key_file):
        errors.append("pseudonyms.enabled=false cannot be combined with key_env or key_file")
    if has_key_env and has_key_file:
        errors.append("Set only one of pseudonyms.key_env or pseudonyms.key_file")
    discovery = config.get("discovery") if isinstance(config.get("discovery"), dict) else {}
    candidates = discovery.get("candidate_patterns") if isinstance(discovery.get("candidate_patterns"), dict) else {}
    for name, pattern in candidates.items():
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", name):
            errors.append("discovery.candidate_patterns has an invalid name")
        if isinstance(pattern, str) and len(pattern.encode("utf-8")) > 2048:
            errors.append("discovery.candidate_patterns value exceeds 2048 UTF-8 bytes")
    credentials = config.get("credentials") if isinstance(config.get("credentials"), dict) else {}
    explicit_values = credentials.get("fields")
    additional_values = credentials.get("additional_fields")
    explicit_fields = (
        {value.lower() for value in explicit_values if isinstance(value, str)}
        if isinstance(explicit_values, list) else set()
    )
    additional_fields = (
        {value.lower() for value in additional_values if isinstance(value, str)}
        if isinstance(additional_values, list) else set()
    )
    duplicate_fields = bool(explicit_fields & additional_fields)
    for values in (explicit_values, additional_values):
        if isinstance(values, list):
            seen: set[str] = set()
            for value in values:
                if isinstance(value, str):
                    normalized = value.lower()
                    if normalized in seen:
                        duplicate_fields = True
                    seen.add(normalized)
    if duplicate_fields:
        errors.append("credentials contains duplicate field names ignoring case")
    effective_fields = set(explicit_fields) if "fields" in credentials else set(DEFAULT_CREDENTIAL_FIELDS)
    effective_fields |= additional_fields
    if len(effective_fields) > 256:
        errors.append("credentials has more than 256 effective field names")
    ner = config.get("ner") if isinstance(config.get("ner"), dict) else {}
    exceptions = ner.get("exceptions") if isinstance(ner.get("exceptions"), dict) else {}
    for words in exceptions.values():
        if isinstance(words, list):
            for word in words:
                if isinstance(word, str) and len(word.encode("utf-8")) > 256:
                    errors.append("ner.exceptions word exceeds 256 UTF-8 bytes")
    providers = config.get("providers")
    if isinstance(providers, dict):
        for key in ("default_provider", "sensitive_provider", "fallback_provider",
                    "responses", "messages", "gemini"):
            value = config.get(key)
            if isinstance(value, str) and value not in providers:
                errors.append(f"providers: Set {key} to a configured name")
    gateway = config.get("gateway")
    credentials = gateway.get("credentials") if isinstance(gateway, dict) else None
    if isinstance(credentials, dict):
        projects = config.get("project_rules") if isinstance(config.get("project_rules"), dict) else {}
        applications = config.get("application_rules") if isinstance(config.get("application_rules"), dict) else {}
        for credential in credentials.values():
            if not isinstance(credential, dict):
                continue
            scoped_projects = credential.get("projects")
            if isinstance(scoped_projects, list):
                for project in scoped_projects:
                    if isinstance(project, str) and project not in projects:
                        errors.append("Unknown gateway project scope: " + project)
            scoped_applications = credential.get("applications")
            if isinstance(scoped_applications, list):
                for application in scoped_applications:
                    if isinstance(application, str) and application not in applications:
                        errors.append("Unknown gateway application scope: " + application)
    allowlist = config.get("allowlist")
    custom_allow = allowlist.get("custom") if isinstance(allowlist, dict) else None
    if isinstance(custom_allow, dict):
        patterns = config.get("patterns") if isinstance(config.get("patterns"), dict) else {}
        for name in custom_allow:
            if name not in patterns:
                errors.append("Unknown allowlisted custom rule")
    return errors


def runtime_validate(proxy, config, env):
    with tempfile.TemporaryDirectory() as directory:
        path = pathlib.Path(directory) / "config.json"
        path.write_text(json.dumps(config))
        try:
            result = subprocess.run(
                [proxy, "config", "validate", "--config", str(path), "--json"],
                capture_output=True, text=True, env=env, timeout=120,
            )
        except OSError as error:
            raise RuntimeError(f"cannot execute camoai binary: {proxy} ({error})") from error
        try:
            payload = json.loads(result.stdout)
        except json.JSONDecodeError:
            payload = {"error": result.stdout + result.stderr}
        return result.returncode, payload


SCHEMA_GROUPS = (
    "docs",
    "examples_core",
    "examples_integrations",
    "invalid_server",
    "invalid_privacy",
    "invalid_detection",
    "invalid_encoding_runtime",
    "invalid_providers",
    "invalid_gateway",
    "valid_privacy",
    "valid_runtime_controls",
    "valid_routing",
    "valid_gateway",
)

EXAMPLE_GROUPS = {
    "camoai.agents.example.json": "examples_core",
    "camoai.example.json": "examples_core",
    "camoai.providers.example.json": "examples_core",
    "camoai.rules.example.json": "examples_core",
    "camoai.gateway.example.json": "examples_integrations",
    "camoai.management.example.json": "examples_integrations",
}

INVALID_KEY_GROUPS = {
    "unknown": "invalid_server",
    "server": "invalid_server",
    "management": "invalid_server",
    "parallelism": "invalid_server",
    "entropy": "invalid_server",
    "privacy": "invalid_privacy",
    "ner": "invalid_detection",
    "discovery": "invalid_detection",
    "credentials": "invalid_detection",
    "json_context": "invalid_detection",
    "encoded": "invalid_encoding_runtime",
    "cache": "invalid_encoding_runtime",
    "notifications": "invalid_encoding_runtime",
    "jobs": "invalid_encoding_runtime",
    "patterns": "invalid_encoding_runtime",
    "restore": "invalid_encoding_runtime",
    "providers": "invalid_providers",
    "default_provider": "invalid_providers",
    "fallback_provider": "invalid_providers",
    "responses": "invalid_providers",
    "messages": "invalid_providers",
    "gemini": "invalid_providers",
    "pseudonyms": "invalid_providers",
    "secrets": "invalid_providers",
    "mcp_servers": "invalid_providers",
    "sensitive_provider": "invalid_providers",
    "sensitive_mode": "invalid_providers",
    "allowlist": "invalid_encoding_runtime",
    "gateway": "invalid_gateway",
}

VALID_KEY_GROUPS = {
    "privacy": "valid_privacy",
    "encoded": "valid_runtime_controls",
    "restore": "valid_runtime_controls",
    "notifications": "valid_runtime_controls",
    "jobs": "valid_runtime_controls",
    "parallelism": "valid_runtime_controls",
    "enforcement": "valid_runtime_controls",
    "patterns": "valid_routing",
    "credentials": "valid_routing",
    "json_context": "valid_routing",
    "providers": "valid_routing",
    "gateway": "valid_gateway",
    "project_rules": "valid_gateway",
    "application_rules": "valid_gateway",
}


def check(proxy, groups=None):
    if shutil.which(proxy) is None:
        print(f"config_schema: cannot execute camoai binary: {proxy}", file=sys.stderr)
        return 2
    selected = set(groups) if groups else None

    def enabled(name):
        return selected is None or name in selected

    schema = schema_load()
    errors, validator = validate_examples(schema)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1

    env = os.environ.copy()
    env.update({
        "OPENAI_API_KEY": "synthetic-openai",
        "ANTHROPIC_API_KEY": "synthetic-anthropic",
        "GEMINI_API_KEY": "synthetic-gemini",
        "CAMOAI_ADMIN_KEY": "synthetic-admin",
        "COMPANY_GATEWAY_KEY": "synthetic-gateway",
        "CAMOAI_INSTALL_KEY": "synthetic-install-key",
        "CAMOAI_INSTALL_PREVIOUS_KEY": "synthetic-install-previous",
    })

    def runtime_result(config):
        try:
            return runtime_validate(proxy, config, env)
        except RuntimeError as error:
            print(f"config_schema: {error}", file=sys.stderr)
            return None

    if enabled("docs"):
        expected_docs = docs(schema)
        if not DOCS_PATH.exists() or DOCS_PATH.read_text() != expected_docs:
            print(f"{DOCS_PATH} is out of date; run scripts/config_schema.py docs", file=sys.stderr)
            return 1

    if enabled("examples_core") or enabled("examples_integrations"):
        for path in sorted((ROOT / "examples").glob("camoai*.example.json")):
            data = json.loads(path.read_text())
            if "ner" in data:
                continue  # Optional model and runtime build.
            group = EXAMPLE_GROUPS.get(path.name)
            if group is None:
                print(f"unclassified example {path.name}", file=sys.stderr)
                return 1
            if not enabled(group):
                continue
            result = runtime_result(data)
            if result is None:
                return 2
            code, payload = result
            if code != 0 or not payload.get("valid"):
                print(f"example {path.name} failed runtime validation: {code} {payload}", file=sys.stderr)
                return 1

    invalid = [
        {"unknown": 1},
        {"server": {"workers": 0}},
        {"server": {"max_connections": 0}},
        {"server": {"stream_workers": 0}},
        {"management": {"level": "debug"}},
        {"privacy": {"unknown_fields": "skip"}},
        {"privacy": {"media": "allow"}},
        {"privacy": {"ocr": {}}},
        {"privacy": {"ocr": {"command": []}}},
        {"privacy": {"ocr": {"command": ["tesseract"]}}},
        {"privacy": {"ocr": {"command": ["tesseract", "{input}", "stdout"], "timeout_ms": 50}}},
        {"privacy": {"ocr": {"command": ["tesseract", "{input}", "stdout"], "max_output_bytes": 0}}},
        {"privacy": {"ocr": {"command": ["tesseract", "{input}", "stdout"], "extra": 1}}},
        {"privacy": {"repeated_mentions": "yes"}},
        {"ner": {}},
        {"ner": {"models": {"a": {}}}},
        {"ner": {"models": {"a": {"model": "m", "vocab": "v", "config": "c"}},
                 "threshold": 0.5}},
        {"ner": {"model": "m", "tokenizer": {"vocab": "v"}, "config": "c"}},
        {"ner": {"model": "m", "tokenizer": {"type": "wordpiece"}, "config": "c"}},
        {"ner": {"model": "m", "tokenizer": {"type": "unigram"}, "config": "c"}},
        {"ner": {"model": "m.onnx", "tokenizer": {"vocab": "v"}, "labels": ["O", "B-PER"], "backend": "gpu"}},
        {"ner": {"model": "m.onnx", "tokenizer": {"vocab": "v"}, "labels": ["O", "B-PER"], "backend": "ane"}},
        {"ner": {"model": "m.onnx", "tokenizer": {"vocab": "v"}, "labels": ["O", "B-PER"], "fallback_model": "f.onnx"}},
        {"ner": {"model": "m.mlpackage", "tokenizer": {"vocab": "v"}, "labels": ["O", "B-PER"], "fallback_model": "f.bin"}},
        {"ner": {"model": "m.mlpackage", "tokenizer": {"vocab": "v"}, "labels": ["O", "B-PER"], "fallback_model": ""}},
        {"ner": {"model": "m.onnx", "tokenizer": {"vocab": "v"}, "labels": ["O", "B-PER"], "fallback_model": 7}},
        {"ner": {"model": "m.bin", "tokenizer": {"vocab": "v"}, "labels": ["O", "B-PER"]}},
        {"ner": {"models": {"a": {"model": "m.onnx", "vocab": "v", "labels": ["O", "B-PER"], "backend": "ane"}}}},
        {"encoded": {"max_depth": 9}},
        {"cache": {"strategy": "other"}},
        {"notifications": {"target": "bad"}},
        {"jobs": {"ttl_seconds": 0}},
        {"patterns": {"bad": {"regex": "x", "literal": "y"}}},
        {"restore": {"unknown": True}},
        {"providers": {"bad/name": {"base_url": "https://example.org"}}, "default_provider": "bad/name"},
        {"server": {"workers": 2, "max_concurrent_requests": 4}},
        {"server": {"connect_timeout_seconds": 200}},
        {"parallelism": {"max_workers_per_request": 10}},
        {"parallelism": {"reserved_workers": 8}},
        {"parallelism": {"parallel_strategy": "invalid"}},
        {"entropy": {"min_length": 300}},
        {"providers": {"p": {"base_url": "https://example.org", "api_key_env": "BAD-VAR"}}, "default_provider": "p"},
        {"pseudonyms": {"key_env": "BAD-VAR"}},
        {"pseudonyms": {"key_file": "relative.key"}},
        {"pseudonyms": {"key_env": "CAMOAI_INSTALL_KEY", "key_file": "/tmp/pseudonym.key"}},
        {"pseudonyms": {"enabled": False, "key_env": "CAMOAI_INSTALL_KEY"}},
        {"secrets": {"env": ["BAD-VAR"]}},
        {"management": {"enabled": True, "api_key_env": "BAD-VAR"}},
        {"mcp_servers": {"p": {"base_url": "http://127.0.0.1:9000/mcp", "api_key_env": "BAD-VAR"}}},
        {"providers": {"a": {"base_url": "https://example.org", "api_key_env": 123}}, "default_provider": "a"},
        {"sensitive_provider": "local"},
        {"providers": {"a": {"base_url": "https://example.org"}}, "default_provider": "a", "sensitive_provider": 123},
        {"providers": {"a": {"base_url": "https://example.org"}}, "default_provider": "a", "sensitive_mode": "route"},
        {"providers": {"a": {"base_url": "https://example.org"}}, "default_provider": "a", "sensitive_provider": "a", "sensitive_mode": "raw"},
        {"default_provider": "cloud"},
        {"providers": {"cloud": {"base_url": "https://example.org/v1"}}},
        {"messages": "cloud"},
        {"providers": {"cloud": {"base_url": "https://example.org/v1"}}, "default_provider": "cloud", "messages": "https://example.org"},
        {"providers": {"cloud": {"base_url": "https://example.org/v1"}}, "default_provider": "cloud", "fallback_provider": "missing"},
        {"providers": {"cloud": {"base_url": "https://example.org/v1"}}, "default_provider": "cloud", "responses": 123},
        {"sensitive_mode": "route"},
        {"providers": {"p": {"base_url": "http://example.org"}}, "default_provider": "p"},
        {"mcp_servers": {"p": {"base_url": "http://example.org"}}},
        {"providers": {"p": {"base_url": "https://example.org"}}, "default_provider": 123},
        {"secrets": {"files": [f"f{i}" for i in range(33)]}},
        {"discovery": {"detectors": ["internal_ips"], "candidate_patterns": {"x" * 40: "abc"}}},
        {"discovery": {"detectors": ["internal_ips"], "candidate_patterns": {"p": "\u00e9" * 1500}}},
        {"credentials": {"fields": ["abc", "ABC"]}},
        {"credentials": {"fields": ["password"], "additional_fields": ["PASSWORD"]}},
        {"credentials": {"additional_fields": [f"extra{i}" for i in range(183)]}},
        {"credentials": {"fields": [f"field{i}" for i in range(200)],
                         "additional_fields": [f"extra{i}" for i in range(57)]}},
        {"json_context": {"enabled": False, "fields": {"bad name": ["x"]}}},
        {"json_context": {"fields": {"record_id": {"paths": ["a..b"]}}}},
        {"gateway": []},
        {"gateway": {"extra": 1}},
        {"gateway": {"credentials": []}},
        {"gateway": {"credentials": {"bad name": {"api_key_env": "CAMOAI_INSTALL_KEY"}}}},
        {"gateway": {"credentials": {"laptop": {}}}},
        {"gateway": {"credentials": {"laptop": {"api_key_env": "CAMOAI_INSTALL_KEY", "extra": 1}}}},
        {"gateway": {"credentials": {"laptop": {"api_key_env": ""}}}},
        {"gateway": {"credentials": {"laptop": {"api_key_env": "BAD-VAR"}}}},
        {"gateway": {"credentials": {"laptop": {"api_key_env": 123}}}},
        {"gateway": {"credentials": {"laptop": {"api_key_env": "CAMOAI_INSTALL_KEY", "previous_api_key_env": "BAD-VAR"}}}},
        {"gateway": {"credentials": {"laptop": {"api_key_env": "CAMOAI_INSTALL_KEY", "projects": []}}}},
        {"gateway": {"credentials": {"laptop": {"api_key_env": "CAMOAI_INSTALL_KEY", "projects": ["demo", "demo"]}}}},
        {"gateway": {"credentials": {"laptop": {"api_key_env": "CAMOAI_INSTALL_KEY", "projects": ["bad name"]}}}},
        {"gateway": {"credentials": {"laptop": {"api_key_env": "CAMOAI_INSTALL_KEY", "applications": [1]}}}},
        {"gateway": {"credentials": {"laptop": {"api_key_env": "CAMOAI_INSTALL_KEY", "requests_per_minute": 0}}}},
        {"gateway": {"credentials": {"laptop": {"api_key_env": "CAMOAI_INSTALL_KEY", "requests_per_minute": 100001}}}},
        {"gateway": {"credentials": {"laptop": {"api_key_env": "CAMOAI_INSTALL_KEY", "max_concurrent_requests": 0}}}},
        {"gateway": {"credentials": {"laptop": {"api_key_env": "CAMOAI_INSTALL_KEY", "max_concurrent_requests": 1025}}}},
        {"gateway": {"credentials": {"laptop": {"api_key_env": "CAMOAI_INSTALL_KEY", "projects": ["demo"]}}}, "project_rules": {}},
        {"gateway": {"credentials": {"laptop": {"api_key_env": "CAMOAI_INSTALL_KEY", "applications": ["desktop-app"]}}}, "application_rules": {}},
        {"allowlist": {"custom": {"missing": ["value"]}}},
    ]
    invalid_by_group = {name: [] for name in SCHEMA_GROUPS if name.startswith("invalid_")}
    for case in invalid:
        key = next(iter(case))
        group = INVALID_KEY_GROUPS.get(key)
        if group is None:
            print(f"unclassified invalid config case {case}", file=sys.stderr)
            return 1
        invalid_by_group[group].append(case)
    for group, cases in invalid_by_group.items():
        if not enabled(group):
            continue
        for case in cases:
            schema_ok = validator.is_valid(case) and not semantic_errors(case)
            result = runtime_result(case)
            if result is None:
                return 2
            code, payload = result
            if schema_ok or code == 0:
                print(f"schema/runtime accepted invalid case {case}: schema={schema_ok} runtime={code} {payload}", file=sys.stderr)
                return 1
            if payload.get("valid") is not False or not payload.get("errors"):
                print(f"invalid case lacks validation errors array {case}: {payload}", file=sys.stderr)
                return 1
            if "json.exception" in json.dumps(payload):
                print(f"invalid case leaked JSON exception details {case}: {payload}", file=sys.stderr)
                return 1
    valid = [
        {"privacy": {"unknown_fields": "reject"}},
        {"privacy": {"media": "inspect"}},
        {"privacy": {"media": "strip", "repeated_mentions": False}},
        {"privacy": {"ocr": {"command": ["tesseract", "{input}", "stdout"], "timeout_ms": 5000, "max_output_bytes": 1048576}}},
        {"encoded": {"enabled": True, "max_depth": 2, "max_decoded_bytes": 1024}},
        {"restore": {"text": False, "arguments": True, "tools": {"Bash": False}, "fields": {"Write": {"content": False}}}},
        {"notifications": {"enabled": True, "target": "stderr", "interval_seconds": 5}},
        {"jobs": {"enabled": False, "ttl_seconds": 5, "capacity": 2}},
        {"parallelism": {"mode": "fixed", "work_stealing": True, "max_workers_per_request": 2, "reserved_workers": 1, "parallel_strategy": "lpt"}},
        {"parallelism": {"parallel_strategy": "adaptive"}},
        {"enforcement": "passthrough"},
        {"patterns": {"customer": "CUST-[0-9]{6}"},
         "allowlist": {"builtin": {"email": ["public@example.org"]}, "custom": {"customer": ["CUST-000000"]}}},
        {"credentials": {"additional_fields": [f"extra{i}" for i in range(182)]}},
        {"credentials": {"fields": [f"field{i}" for i in range(200)],
                         "additional_fields": [f"extra{i}" for i in range(56)]}},
        {"json_context": {"fields": {"record_id": {
            "aliases": ["rec"], "paths": ["records[*].id", "**.invoice.id"]}}}},
        {"providers": {"cloud": {"base_url": "https://example.org/v1"},
                       "local": {"base_url": "http://127.0.0.1:11434/v1"}},
         "default_provider": "cloud", "sensitive_provider": "local"},
        {"providers": {"cloud": {"base_url": "https://example.org/v1"},
                       "local": {"base_url": "http://127.0.0.1:11434/v1"}},
         "default_provider": "cloud", "sensitive_provider": "local", "sensitive_mode": "route"},
        {"providers": {"cloud": {"base_url": "https://example.org/v1"}},
         "default_provider": "cloud", "fallback_provider": "cloud",
         "responses": "cloud", "messages": "cloud", "gemini": "cloud"},
        {"gateway": {}},
        {"gateway": {"credentials": {}}},
        {"gateway": {"credentials": {"laptop": {"api_key_env": "CAMOAI_INSTALL_KEY"}}}},
        {"project_rules": {"demo": {"demo_id": "DEMO-[0-9]+"}},
         "application_rules": {"desktop-app": {"app_id": "APP-[0-9]+"}},
         "gateway": {"credentials": {"laptop": {
             "api_key_env": "CAMOAI_INSTALL_KEY",
             "previous_api_key_env": "CAMOAI_INSTALL_PREVIOUS_KEY",
             "projects": ["demo"], "applications": ["desktop-app"],
             "requests_per_minute": 60, "max_concurrent_requests": 4}}}},
    ]
    valid_by_group = {name: [] for name in SCHEMA_GROUPS if name.startswith("valid_")}
    for case in valid:
        key = next(iter(case))
        group = VALID_KEY_GROUPS.get(key)
        if group is None:
            print(f"unclassified valid config case {case}", file=sys.stderr)
            return 1
        valid_by_group[group].append(case)
    for group, cases in valid_by_group.items():
        if not enabled(group):
            continue
        for case in cases:
            if not validator.is_valid(case) or semantic_errors(case):
                print(f"schema rejected valid case {case}", file=sys.stderr)
                return 1
            result = runtime_result(case)
            if result is None:
                return 2
            code, payload = result
            if code != 0 or not payload.get("valid"):
                print(f"runtime rejected valid case {case}: {code} {payload}", file=sys.stderr)
                return 1
    return 0


def main():
    if len(sys.argv) < 2:
        print(f"usage: config_schema.py docs | check <camoai> [{ '|'.join(SCHEMA_GROUPS) }]",
              file=sys.stderr)
        return 2
    if sys.argv[1] == "docs":
        print(docs(schema_load()), end="")
        return 0
    if sys.argv[1] == "check" and len(sys.argv) >= 3:
        groups = sys.argv[3:]
        unknown = set(groups) - set(SCHEMA_GROUPS)
        if unknown:
            print(f"unknown config_schema group(s): {', '.join(sorted(unknown))}", file=sys.stderr)
            return 2
        return check(sys.argv[2], groups or None)
    print(f"usage: config_schema.py docs | check <camoai> [{ '|'.join(SCHEMA_GROUPS) }]",
          file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

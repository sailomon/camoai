// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <string_view>

namespace camo {

inline constexpr unsigned kibibyte = 1024;
inline constexpr unsigned mebibyte = 1024 * kibibyte;

namespace defaults {
inline constexpr unsigned decompression_buffer = 16 * kibibyte;
inline constexpr unsigned event_capacity = 10000;
inline constexpr unsigned retention_minutes = 60;
inline constexpr unsigned stream_workers = 4;
inline constexpr unsigned event_page = 100;
inline constexpr unsigned heartbeat_seconds = 10;
inline constexpr unsigned cache_memory_mb = 128;
inline constexpr unsigned cache_entries = 50000;
inline constexpr unsigned cache_shards = 16;
inline constexpr unsigned cache_ttl_seconds = 1800;
inline constexpr unsigned min_fragment_bytes = 64;
inline constexpr unsigned workers_per_request = 6;
inline constexpr unsigned reserved_workers = 2;
inline constexpr unsigned min_parallel_bytes = 1 * kibibyte;
inline constexpr unsigned port = 8080;
inline constexpr unsigned workers = 8;
inline constexpr unsigned max_concurrent_requests = 6;
inline constexpr unsigned connect_timeout_seconds = 10;
inline constexpr unsigned upstream_timeout_seconds = 180;
inline constexpr unsigned client_timeout_seconds = 15;
inline constexpr unsigned keep_alive_timeout_seconds = client_timeout_seconds;
inline constexpr unsigned keep_alive_max_requests = 0;
inline constexpr unsigned upstream_max_attempts = 4;
inline constexpr unsigned upstream_retry_backoff_ms = 200;
inline constexpr unsigned shutdown_grace_seconds = 0;
inline constexpr unsigned overload_retry_after_seconds = 0;
inline constexpr unsigned header_bytes = 16 * kibibyte;
inline constexpr unsigned request_bytes = 8 * mebibyte;
inline constexpr unsigned response_bytes = 8 * mebibyte;
inline constexpr unsigned sse_event_bytes = mebibyte;
inline constexpr char loopback_address[] = "127.0.0.1";
inline constexpr char openai_base_url[] = "https://api.openai.com/v1";
} // namespace defaults

namespace limits {
inline constexpr int zstd_window_log = 23;
inline constexpr unsigned event_capacity = 100000;
inline constexpr unsigned event_page = 1000;
inline constexpr unsigned retention_minutes = 7 * 24 * 60;
inline constexpr unsigned stream_workers = 32;
inline constexpr unsigned max_cache_memory_mb = 65536;
inline constexpr unsigned max_cache_entries = 10000000;
inline constexpr unsigned max_cache_shards = 1024;
inline constexpr unsigned max_cache_ttl_seconds = 365 * 24 * 60 * 60;
inline constexpr unsigned max_port = 65535;
inline constexpr unsigned max_workers = 256;
inline constexpr unsigned max_connections = 1024;
inline constexpr unsigned max_stream_workers = 64;
inline constexpr unsigned max_timeout_seconds = 24 * 60 * 60;
inline constexpr unsigned max_keep_alive_timeout_seconds = 3600;
inline constexpr unsigned max_keep_alive_max_requests = 10000;
inline constexpr unsigned max_upstream_attempts = 8;
inline constexpr unsigned max_upstream_retry_backoff_ms = 10000;
inline constexpr unsigned max_shutdown_grace_seconds = 600;
inline constexpr unsigned max_overload_retry_after_seconds = 3600;
inline constexpr unsigned max_header_bytes = mebibyte;
inline constexpr unsigned max_payload_bytes = 256 * mebibyte;
inline constexpr std::size_t max_restored_bytes = 32 * mebibyte;
inline constexpr std::size_t max_distinct_secrets = 4096;
inline constexpr std::size_t max_pending_deltas = 128;
inline constexpr std::size_t max_model_name_bytes = 256;
inline constexpr std::size_t max_effort_bytes = 64;
inline constexpr std::size_t max_stop_sequences = 4;
inline constexpr int max_json_depth = 32;
} // namespace limits

inline constexpr std::size_t choice_limit = 32;

namespace characters {
inline constexpr std::string_view bearer_token =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~+/=";
inline constexpr std::string_view environment_variable =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_";
inline constexpr std::string_view provider_name =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-";
inline constexpr std::string_view gemini_model =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-.";
inline constexpr std::string_view model_name =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.:/";
inline constexpr std::string_view model_query_value =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-.";
inline constexpr std::string_view lowercase_hex = "0123456789abcdef";
} // namespace characters

namespace token {
inline constexpr std::size_t index_hex_digits = 3;   // 4096 distinct values
inline constexpr std::size_t prefix_hex_digits = 12; // 48-bit per-request prefix
inline constexpr std::size_t stable_hex_digits = 24; // 96-bit HMAC pseudonym
inline constexpr char prefix[] = "CAMO_";
static_assert(index_hex_digits > 0, "token index must have at least one hex digit");
static_assert(prefix_hex_digits > 0 && prefix_hex_digits % 2 == 0,
              "token prefix must be a non-empty whole number of bytes");
static_assert(stable_hex_digits > 0 && stable_hex_digits % 2 == 0,
              "stable token must be a non-empty whole number of bytes");
static_assert((std::size_t{1} << (4 * index_hex_digits)) >= limits::max_distinct_secrets,
              "token index must cover every distinct secret");
} // namespace token

} // namespace camo

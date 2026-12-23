// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once
#include <boost/beast/http/status.hpp>
#include <string_view>
#include "ner/ner.hpp"

namespace camo {
// Stable, safe error contract shared by HTTP responses, WebSocket frames,
// audit/log records and Prometheus counters.
struct RequestError {
    boost::beast::http::status status;
    std::string_view message;
    std::string_view code;
    bool blocked = false;
};

namespace errors {
using Status = boost::beast::http::status;

// Event-only codes for failures that do not produce an HTTP response.
inline constexpr std::string_view client_read_failed = "client_read_failed";
inline constexpr std::string_view client_write_failed = "client_write_failed";
inline constexpr std::string_view stream_interrupted = "stream_interrupted";
inline constexpr std::string_view stream_interrupted_message = "Upstream stream interrupted";
inline constexpr std::string_view cancelled = "cancelled";
inline constexpr std::string_view internal_error = "internal_error";

inline constexpr RequestError invalid{Status::bad_request,"Unsupported text request","invalid_request"};
inline constexpr RequestError invalid_query{Status::bad_request,"Invalid query parameters","invalid_request"};
inline constexpr RequestError invalid_body{Status::bad_request,"Invalid request body","invalid_body"};
inline constexpr RequestError invalid_compression{Status::bad_request,"Invalid compressed request","invalid_compression"};
inline constexpr RequestError unsupported_http{Status::bad_request,"Use HTTP/1.1 without Expect","unsupported_http"};
inline constexpr RequestError invalid_event{Status::bad_request,"Invalid Responses event","invalid_request"};

inline constexpr RequestError detector{Status::service_unavailable,"Local entity detection failed","ner_failed"};
inline constexpr RequestError source_failed{Status::service_unavailable,"Local policy source failed","policy_source_failed"};
inline constexpr RequestError injection{Status::forbidden,"Tool result blocked by local policy","tool_injection",true};
inline constexpr RequestError policy{Status::forbidden,"Request blocked by local privacy policy","policy_blocked",true};
inline constexpr RequestError mcp_policy{Status::forbidden,"MCP result blocked by policy","policy_blocked",true};

inline constexpr RequestError blocked(std::string_view code) {
    return {policy.status,policy.message,code,true};
}
inline constexpr RequestError field(ProtectedField::Kind kind) {
    using enum ProtectedField::Kind;
    switch (kind) {
        case key: return blocked("sensitive_object_key");
        case signed_history: return blocked("sensitive_signed_content");
        case opaque: return blocked("sensitive_opaque_content");
        case encoded: return blocked("encoded_policy_blocked");
        case identifier: return blocked("sensitive_identifier");
    }
    return policy;
}

inline constexpr RequestError unauthorized{Status::unauthorized,"Authentication required","authentication_failed"};
inline constexpr RequestError gateway_scope_denied{Status::forbidden,"Gateway credential scope denied","gateway_scope_denied"};
inline constexpr RequestError rate_limited{Status::too_many_requests,"Gateway request rate limit reached","rate_limited"};
inline constexpr RequestError access_denied{Status::forbidden,"Only direct local clients are allowed","access_denied"};
inline constexpr RequestError not_found{Status::not_found,"Not found","not_found"};
inline constexpr RequestError unknown_route{Status::not_found,"Unknown route","unknown_route"};
inline constexpr RequestError method_not_allowed{Status::method_not_allowed,"Unsupported HTTP method","method_not_allowed"};
inline constexpr RequestError conflict{Status::conflict,"Job already being polled","conflict"};
inline constexpr RequestError stream_busy{Status::conflict,"Stream already active","stream_busy"};

inline constexpr RequestError body_too_large{Status::payload_too_large,"Request body exceeds configured limit","body_too_large"};
inline constexpr RequestError headers_too_large{Status::request_header_fields_too_large,"Request headers exceed configured limit","headers_too_large"};
inline constexpr RequestError unsupported_media_type{Status::unsupported_media_type,"Expected JSON with a supported content encoding","unsupported_media_type"};

inline constexpr RequestError overloaded{Status::service_unavailable,"Concurrent request limit reached","overloaded"};
inline constexpr RequestError stream_limit{Status::service_unavailable,"Stream limit reached","stream_limit"};
inline constexpr RequestError job_capacity{Status::service_unavailable,"Job capacity reached","job_capacity"};

inline constexpr RequestError cancelled_request{Status::service_unavailable,"Request cancelled","cancelled"};
inline constexpr RequestError upstream_timeout{Status::gateway_timeout,"Upstream timed out","upstream_timeout"};
inline constexpr RequestError upstream_transport{Status::bad_gateway,"Upstream connection or transfer failed","upstream_transport"};
inline constexpr RequestError invalid_upstream_response{Status::bad_gateway,"Invalid upstream response","invalid_upstream_response"};
inline constexpr RequestError upstream_http(Status status) {
    const auto code = static_cast<unsigned>(status);
    if (code < 400 || code > 599) status = Status::bad_gateway;
    return {status,"Upstream rejected the request","upstream_http"};
}
}
}

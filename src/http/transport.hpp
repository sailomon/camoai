// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "http/client.hpp"
#include "app/config.hpp"

#include <boost/beast/http.hpp>
#include <curl/curl.h>

#include <expected>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

namespace camo {

template<class Value>
void set_upstream_option(CURL* curl, CURLoption option, Value value) {
    if (curl_easy_setopt(curl, option, value) != CURLE_OK)
        throw std::runtime_error("Cannot configure upstream connection");
}

struct ForwardHeaders {
    std::string anthropic_version;
    std::optional<std::string> anthropic_beta;
    std::optional<std::string> mcp_protocol_version;
};

std::expected<ForwardHeaders, RequestError> forward_headers(const boost::beast::http::fields& fields, const Provider& provider);
std::string interrupted_stream_frame(Api api, std::string_view message = errors::stream_interrupted_message);
curl_slist* build_forward_headers(const Provider& config, const ForwardHeaders& headers, bool streaming);
void configure_upstream(CURL* curl, const Provider& config, const ServerSettings& settings, curl_slist* headers);
void observe_upstream_upload(Client& client, CURL* curl, const Provider& config, std::string_view payload);

void forward(CURL* curl, Client& client, const Provider& config, std::string_view payload,
             Masking& masking, bool streaming, const ForwardHeaders& headers);
void forward_passthrough(CURL* curl, Client& client, const Provider& config, std::string_view payload,
                         bool streaming, const ForwardHeaders& headers);

} // namespace camo

#pragma once

#include "client.hpp"
#include "config.hpp"

#include <boost/beast/http.hpp>
#include <curl/curl.h>

#include <optional>
#include <string>
#include <string_view>

namespace camo {

struct ForwardHeaders {
    std::string anthropic_version;
    std::optional<std::string> anthropic_beta;
    std::optional<std::string> mcp_protocol_version;
};

ForwardHeaders forward_headers(const boost::beast::http::fields& fields, const Provider& provider);

void forward(CURL* curl, Client& client, const Provider& config, std::string_view payload,
             Masking& masking, bool streaming, const ForwardHeaders& headers);

} // namespace camo

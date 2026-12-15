#pragma once

#include "client.hpp"
#include "config.hpp"

#include <boost/beast/http.hpp>
#include <curl/curl.h>

#include <string_view>

namespace camo {

void forward(CURL* curl, Client& client, const Provider& config, std::string_view payload,
             Masking& masking, bool streaming, const boost::beast::http::fields& fields);

} // namespace camo

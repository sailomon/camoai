#pragma once
#include "masking.hpp"
#include "notifications.hpp"
#include <nlohmann/json.hpp>

namespace camo {
class Observation {
    struct State;
    std::unique_ptr<State> state;
public:
    using Json = nlohmann::json;
    explicit Observation(Json settings);
    ~Observation();
    void configure_notifications(Notifications settings);
    void submit(std::string_view payload, const std::string& provider, std::string_view application,
                const std::string& project, std::string_view outcome) noexcept;
    Json summary();
    std::string metrics();
    Json page(std::string_view query, bool stream = false);
    Json detail(std::string_view id, bool dismiss);
    void clear();
    Json recommendations();
};
}

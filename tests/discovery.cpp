#include "discovery.hpp"
#include <boost/test/unit_test.hpp>
#include <fstream>
#include <nlohmann/json.hpp>
#include <unistd.h>

BOOST_AUTO_TEST_CASE(project_secret_rotation) {
    namespace fs = std::filesystem;
    auto dir = fs::temp_directory_path() / ("camo-discovery-" + std::to_string(getpid()));
    BOOST_REQUIRE(fs::create_directory(dir));
    struct Cleanup { fs::path dir; ~Cleanup() { std::error_code ec; fs::remove_all(dir, ec); } } cleanup{dir};
    std::ofstream(dir / ".env") << "SHORT=short\nTOKEN='first_value'\n";
    std::ofstream(dir / "settings.json") << R"({"nested":[{"password":"json_value"}]})";
    std::ofstream(dir / "app.yaml") << "service:\n  password: yaml_value\n";
    setenv("CAMO_DISCOVERY_TEST", "variable_value", 1);
    auto options = nlohmann::json::parse(R"({"secrets":{"files":[".env","settings.json","app.yaml"],"env":["CAMO_DISCOVERY_TEST"]}})");
    camo::DetectionPolicy policy{camo::default_patterns()};
    policy.cache = std::make_shared<camo::DetectionCache>(nlohmann::json::object());
    camo::configure_discovery(options, dir, policy);
    camo::Masking before(policy);
    std::string input = "short first_value json_value yaml_value variable_value other_value";
    auto first = before.mask(input);
    BOOST_TEST(before.counts.masked == 4u);
    BOOST_TEST(first.starts_with("short "));
    BOOST_TEST(before.restore(first) == input);
    std::ofstream(dir / ".env") << "TOKEN=other_value";
    fs::remove(dir / "app.yaml");
    unsetenv("CAMO_DISCOVERY_TEST");
    camo::Masking after(policy);
    auto second = after.mask(input);
    BOOST_TEST(after.counts.masked == 2u);
    BOOST_TEST(second.contains("first_value"));
    BOOST_TEST(!second.contains("other_value"));
    BOOST_TEST(!after.contains_secret("yaml_value"));
    std::ofstream(dir / "settings.json") << "{";
    BOOST_CHECK_THROW((void)camo::Masking(policy), std::invalid_argument);
}

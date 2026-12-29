// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "api/protocol.hpp"
#include "core/constants.hpp"
#include "core/json.hpp"
#include "masking/masking.hpp"

#include <boost/test/unit_test.hpp>

#include <stdexcept>
#include <string>

namespace {

using Json = camo::Json;

void check_corrupted_tokens_restore_unchanged(camo::Masking& masking,
                                              const std::string& token,
                                              const std::string& prefix) {
    BOOST_REQUIRE(masking.is_mapped_token(token));
    const auto unchanged = [&](const std::string& corrupted) {
        BOOST_CHECK(!masking.is_mapped_token(corrupted));
        BOOST_CHECK_EQUAL(masking.restore(corrupted), corrupted);
        const std::string embedded = "before " + corrupted + " after";
        BOOST_CHECK_EQUAL(masking.restore(embedded), embedded);
    };

    std::string middle = token;
    const auto index = prefix.size() + 1;
    middle[index] = middle[index] == '0' ? '1' : '0';
    unchanged(middle);

    std::string prefix_body = token;
    prefix_body[6] = prefix_body[6] == '0' ? '1' : '0';
    unchanged(prefix_body);

    std::string bad_prefix = token;
    bad_prefix[0] = bad_prefix[0] == 'C' ? 'X' : 'C';
    unchanged(bad_prefix);

    std::string bad_suffix = token;
    bad_suffix.back() = bad_suffix.back() == '_' ? 'x' : '_';
    unchanged(bad_suffix);

    const auto truncated = token.substr(0, token.size() - 1);
    BOOST_CHECK(!masking.is_mapped_token(truncated));
    BOOST_CHECK_EQUAL(masking.restore(truncated), truncated);
}

void check_distinct_secret_limit(camo::Masking& masking) {
    std::string first;
    std::string near_last;
    for (std::size_t i = 0; i + 1 < camo::limits::max_distinct_secrets; ++i) {
        const auto token = masking.mask_context("secret-" + std::to_string(i),
                                                camo::PatternAction::mask, "x");
        if (i == 0) first = token;
        if (i + 2 == camo::limits::max_distinct_secrets) near_last = token;
    }
    BOOST_CHECK_EQUAL(masking.restore(first), "secret-0");
    BOOST_CHECK_EQUAL(masking.restore(near_last),
                      "secret-" + std::to_string(camo::limits::max_distinct_secrets - 2));

    const std::string last_secret =
        "secret-" + std::to_string(camo::limits::max_distinct_secrets - 1);
    const auto last = masking.mask_context(last_secret, camo::PatternAction::mask, "x");
    BOOST_CHECK(masking.is_mapped_token(last));
    BOOST_CHECK_EQUAL(masking.restore(last), last_secret);

    BOOST_CHECK_EQUAL(masking.mask_context("secret-0", camo::PatternAction::mask, "x"), first);
    BOOST_CHECK_EQUAL(masking.mask_context(last_secret, camo::PatternAction::mask, "x"), last);

    BOOST_CHECK_THROW(masking.mask_context("overflow", camo::PatternAction::mask, "x"),
                      std::length_error);
    BOOST_CHECK_EQUAL(masking.restore(first), "secret-0");
    BOOST_CHECK_EQUAL(masking.restore(last), last_secret);
    BOOST_CHECK_EQUAL(masking.mask_context("secret-0", camo::PatternAction::mask, "x"), first);
    BOOST_CHECK_EQUAL(masking.mask_context(last_secret, camo::PatternAction::mask, "x"), last);
    BOOST_CHECK_THROW(masking.mask_context("overflow-2", camo::PatternAction::mask, "x"),
                      std::length_error);
}

} // namespace

BOOST_AUTO_TEST_CASE(masking_tokens_lookup_rescope_and_limits) {
    camo::Masking plain(camo::default_patterns());
    BOOST_CHECK(!plain.is_mapped_token(""));
    BOOST_CHECK(plain.is_mapped_token("[REDACTED]"));
    BOOST_CHECK(!plain.is_mapped_token("CAMO_000_"));
    BOOST_CHECK(plain.mask_context("", camo::PatternAction::mask, "empty").empty());

    std::string token = plain.mask_context("alice@example.org", camo::PatternAction::mask, "email");
    BOOST_CHECK(plain.is_mapped_token(token));
    BOOST_CHECK_EQUAL(plain.restore(token), "alice@example.org");
    BOOST_CHECK_EQUAL(plain.mask_context("alice@example.org", camo::PatternAction::mask, "email"), token);
    BOOST_CHECK_EQUAL(plain.mask_context("x", camo::PatternAction::redact, "x"), "[REDACTED]");
    BOOST_CHECK_THROW(plain.mask_context("x", camo::PatternAction::block, "x"), camo::PolicyBlocked);

    const std::string prefix = token.substr(0, token.size() - 4);
    BOOST_CHECK_EQUAL(plain.restore(prefix + "zzz_"), prefix + "zzz_");
    BOOST_CHECK_EQUAL(plain.restore(prefix + "fff_"), prefix + "fff_");
    BOOST_CHECK_EQUAL(plain.restore(prefix + "001_"), prefix + "001_");
    BOOST_CHECK_EQUAL(plain.restore(prefix), prefix);
    check_corrupted_tokens_restore_unchanged(plain, token, prefix);

    camo::Masking shadow(camo::default_patterns());
    shadow.set_shadow(true);
    BOOST_CHECK_EQUAL(shadow.mask_context("secret", camo::PatternAction::mask, "x"), "secret");
    BOOST_CHECK_EQUAL(shadow.mask_context("secret", camo::PatternAction::redact, "x"), "secret");
    BOOST_CHECK_EQUAL(shadow.mask_context("secret", camo::PatternAction::block, "x"), "secret");

    const auto key = camo::parse_pseudonym_key(std::string(64, 'a'));
    camo::Masking keyed(camo::default_patterns(), {}, key, "scope-one");
    std::string first = keyed.mask_context("alice@example.org", camo::PatternAction::mask, "email");
    std::string second = keyed.mask_context("bob@example.org", camo::PatternAction::mask, "email");
    BOOST_CHECK(keyed.is_mapped_token(first));
    BOOST_CHECK(!keyed.is_mapped_token(first + "x"));
    BOOST_CHECK_EQUAL(keyed.restore(first), "alice@example.org");
    check_corrupted_tokens_restore_unchanged(keyed, first, camo::token::prefix);

    std::string payload = "a " + first + " b " + second + " c " + first;
    keyed.rescope(payload, "scope-two");
    BOOST_CHECK(payload.find(first) == std::string::npos);
    BOOST_CHECK(payload.find(second) == std::string::npos);
    BOOST_CHECK_EQUAL(keyed.restore(payload), "a alice@example.org b bob@example.org c alice@example.org");
    BOOST_CHECK(!keyed.is_mapped_token(first));

    camo::Masking keyed_prefix(camo::default_patterns(), {}, key, "scope-one");
    std::string prefix_token = keyed_prefix.mask_context("alice@example.org", camo::PatternAction::mask, "email");
    std::string edge = "CAMO_short " + prefix_token + " CAMO_000000000000000000000000x " + prefix_token;
    keyed_prefix.rescope(edge, "scope-three");
    BOOST_CHECK(edge.starts_with("CAMO_short "));
    BOOST_CHECK(edge.find("CAMO_000000000000000000000000x") != std::string::npos);
    BOOST_CHECK(edge.find(prefix_token) == std::string::npos);

    camo::Masking empty_keyed(camo::default_patterns(), {}, key, "s");
    std::string untouched = "nothing";
    empty_keyed.rescope(untouched, "other");
    BOOST_CHECK_EQUAL(untouched, "nothing");

    camo::Masking plain_rescope(camo::default_patterns());
    plain_rescope.mask_context("alice@example.org", camo::PatternAction::mask, "email");
    std::string plain_payload = "abc";
    plain_rescope.rescope(plain_payload, "other");
    BOOST_CHECK_EQUAL(plain_payload, "abc");

    camo::Masking unkeyed_limit(camo::default_patterns());
    check_distinct_secret_limit(unkeyed_limit);

    camo::Masking keyed_limit(camo::default_patterns(), {}, key, "limit");
    check_distinct_secret_limit(keyed_limit);

}

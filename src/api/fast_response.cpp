// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "api/fast_response.hpp"

#include "api/protocol.hpp"
#include "core/constants.hpp"

#include <yyjson.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace camo {
namespace {

struct Span {
    std::size_t begin = 0;
    std::size_t end = 0;
    bool present = false;
};

struct ArgumentSpan {
    const yyjson_val* function = nullptr;
    Span span;
};

struct ChoiceSpan {
    Span content;
    Span refusal;
    std::vector<ArgumentSpan> arguments;
};

struct Replacement {
    std::size_t begin = 0;
    std::size_t end = 0;
    std::string value;
};

bool key_is(const yyjson_val* key, std::string_view name) {
    return yyjson_get_len(key) == name.size() &&
           std::memcmp(yyjson_get_str(key), name.data(), name.size()) == 0;
}

bool is_duplicate_key(const yyjson_val* obj) {
    const auto count = yyjson_obj_size(obj);
    if (count <= 1) return false;
    if (count <= 32) {
        std::vector<std::string_view> keys;
        keys.reserve(count);
        yyjson_obj_iter iter;
        yyjson_obj_iter_init(obj, &iter);
        while (auto* key = yyjson_obj_iter_next(&iter)) {
            const std::string_view name{yyjson_get_str(key), yyjson_get_len(key)};
            for (const auto existing : keys)
                if (existing == name) return true;
            keys.push_back(name);
        }
        return false;
    }
    std::unordered_set<std::string_view, std::hash<std::string_view>, std::equal_to<>>
        keys;
    keys.reserve(count);
    yyjson_obj_iter iter;
    yyjson_obj_iter_init(obj, &iter);
    while (auto* key = yyjson_obj_iter_next(&iter)) {
        const std::string_view name{yyjson_get_str(key), yyjson_get_len(key)};
        if (!keys.emplace(name).second) return true;
    }
    return false;
}

// yyjson's reader is recursive and its depth limit is a compile-time option.
// Reject deeply nested documents before parsing so malformed input cannot
// exhaust the stack; nlohmann applies the same limit while parsing.
bool nesting_within_limit(std::string_view body) {
    std::size_t depth = 0;
    bool in_string = false;
    bool escaped = false;
    for (const char c : body) {
        if (in_string) {
            if (escaped)
                escaped = false;
            else if (c == '\\')
                escaped = true;
            else if (c == '"')
                in_string = false;
            continue;
        }
        if (c == '"') {
            in_string = true;
        } else if (c == '{' || c == '[') {
            if (++depth > static_cast<std::size_t>(limits::max_json_depth) + 1) return false;
        } else if ((c == '}' || c == ']') && depth > 0) {
            --depth;
        }
    }
    return true;
}

// Validates the same depth limit as parse_json's nlohmann callback and rejects
// duplicate object keys (nlohmann keeps the last key, yyjson lookup the first).
bool validate_tree(const yyjson_val* value, int depth) {
    if (depth > limits::max_json_depth) return false;
    if (yyjson_is_obj(value)) {
        if (is_duplicate_key(value)) return false;
        yyjson_obj_iter iter;
        yyjson_obj_iter_init(value, &iter);
        while (auto* key = yyjson_obj_iter_next(&iter)) {
            if (!validate_tree(yyjson_obj_iter_get_val(key), depth + 1)) return false;
        }
        return true;
    }
    if (yyjson_is_arr(value)) {
        yyjson_arr_iter iter;
        yyjson_arr_iter_init(value, &iter);
        while (auto* child = yyjson_arr_iter_next(&iter)) {
            if (!validate_tree(child, depth + 1)) return false;
        }
    }
    return true;
}

class RawScanner {
public:
    explicit RawScanner(std::string_view input) : input_(input) {}

    bool scan_root(const yyjson_val* root, bool want_text, bool want_arguments,
                   std::vector<ChoiceSpan>& choices) {
        return for_each_object(root, [&](const yyjson_val* key, const yyjson_val* value) {
            if (key_is(key, "choices") && yyjson_is_arr(value))
                return scan_choices(value, want_text, want_arguments, choices);
            return skip_value();
        });
    }

    std::size_t position() const { return pos_; }

private:
    bool for_each_object(const yyjson_val* object,
                         const auto& visit) {
        if (!yyjson_is_obj(object)) return false;
        skip_ws();
        if (!consume('{')) return false;
        yyjson_obj_iter iter;
        yyjson_obj_iter_init(object, &iter);
        skip_ws();
        if (pos_ < input_.size() && input_[pos_] == '}') {
            ++pos_;
            return yyjson_obj_iter_next(&iter) == nullptr;
        }
        for (;;) {
            skip_ws();
            if (!skip_string()) return false;
            auto* key = yyjson_obj_iter_next(&iter);
            if (!key) return false;
            auto* value = yyjson_obj_iter_get_val(key);
            skip_ws();
            if (!consume(':')) return false;
            if (!visit(key, value)) return false;
            skip_ws();
            if (pos_ >= input_.size()) return false;
            if (input_[pos_] == ',') {
                ++pos_;
                continue;
            }
            if (input_[pos_] == '}') {
                ++pos_;
                break;
            }
            return false;
        }
        return yyjson_obj_iter_next(&iter) == nullptr;
    }

    bool for_each_array(const yyjson_val* array, const auto& visit) {
        if (!yyjson_is_arr(array)) return false;
        skip_ws();
        if (!consume('[')) return false;
        yyjson_arr_iter iter;
        yyjson_arr_iter_init(array, &iter);
        skip_ws();
        if (pos_ < input_.size() && input_[pos_] == ']') {
            ++pos_;
            return yyjson_arr_iter_next(&iter) == nullptr;
        }
        for (;;) {
            skip_ws();
            auto* element = yyjson_arr_iter_next(&iter);
            if (!element) return false;
            if (!visit(element)) return false;
            skip_ws();
            if (pos_ >= input_.size()) return false;
            if (input_[pos_] == ',') {
                ++pos_;
                continue;
            }
            if (input_[pos_] == ']') {
                ++pos_;
                break;
            }
            return false;
        }
        return yyjson_arr_iter_next(&iter) == nullptr;
    }

    bool scan_choices(const yyjson_val* array, bool want_text, bool want_arguments,
                      std::vector<ChoiceSpan>& out) {
        return for_each_array(array, [&](const yyjson_val* choice) {
            if (!yyjson_is_obj(choice)) return skip_value();
            ChoiceSpan spans;
            if (!scan_choice(choice, want_text, want_arguments, spans)) return false;
            out.push_back(std::move(spans));
            return true;
        });
    }

    bool scan_choice(const yyjson_val* choice, bool want_text, bool want_arguments,
                     ChoiceSpan& spans) {
        return for_each_object(choice, [&](const yyjson_val* key, const yyjson_val* value) {
            if (key_is(key, "message") && yyjson_is_obj(value))
                return scan_message(value, want_text, want_arguments, spans);
            return skip_value();
        });
    }

    bool scan_message(const yyjson_val* message, bool want_text, bool want_arguments,
                      ChoiceSpan& spans) {
        return for_each_object(message, [&](const yyjson_val* key, const yyjson_val* value) {
            if (want_text && key_is(key, "content")) {
                if (yyjson_is_str(value)) return capture(spans.content);
                return skip_value();
            }
            if (want_text && key_is(key, "refusal")) {
                if (yyjson_is_str(value)) return capture(spans.refusal);
                return skip_value();
            }
            if (want_arguments && key_is(key, "tool_calls") && yyjson_is_arr(value))
                return scan_tool_calls(value, spans);
            return skip_value();
        });
    }

    bool scan_tool_calls(const yyjson_val* array, ChoiceSpan& spans) {
        return for_each_array(array, [&](const yyjson_val* call) {
            if (!yyjson_is_obj(call)) return skip_value();
            return scan_call(call, spans);
        });
    }

    bool scan_call(const yyjson_val* call, ChoiceSpan& spans) {
        return for_each_object(call, [&](const yyjson_val* key, const yyjson_val* value) {
            if (key_is(key, "function") && yyjson_is_obj(value))
                return scan_function(value, spans);
            return skip_value();
        });
    }

    bool scan_function(const yyjson_val* function, ChoiceSpan& spans) {
        return for_each_object(function, [&](const yyjson_val* key, const yyjson_val* value) {
            if (key_is(key, "arguments") && yyjson_is_str(value)) {
                ArgumentSpan argument;
                argument.function = function;
                if (!capture(argument.span)) return false;
                spans.arguments.push_back(std::move(argument));
                return true;
            }
            return skip_value();
        });
    }

    bool capture(Span& span) {
        skip_ws();
        if (pos_ >= input_.size() || input_[pos_] != '"') return false;
        const auto begin = pos_;
        if (!skip_string()) return false;
        span.begin = begin;
        span.end = pos_;
        span.present = true;
        return true;
    }

    bool skip_value() {
        skip_ws();
        if (pos_ >= input_.size()) return false;
        const char c = input_[pos_];
        if (c == '"') return skip_string();
        if (c == '{') {
            ++pos_;
            skip_ws();
            if (pos_ < input_.size() && input_[pos_] == '}') {
                ++pos_;
                return true;
            }
            for (;;) {
                skip_ws();
                if (!skip_string()) return false;
                skip_ws();
                if (!consume(':')) return false;
                if (!skip_value()) return false;
                skip_ws();
                if (pos_ >= input_.size()) return false;
                if (input_[pos_] == ',') {
                    ++pos_;
                    continue;
                }
                if (input_[pos_] == '}') {
                    ++pos_;
                    return true;
                }
                return false;
            }
        }
        if (c == '[') {
            ++pos_;
            skip_ws();
            if (pos_ < input_.size() && input_[pos_] == ']') {
                ++pos_;
                return true;
            }
            for (;;) {
                if (!skip_value()) return false;
                skip_ws();
                if (pos_ >= input_.size()) return false;
                if (input_[pos_] == ',') {
                    ++pos_;
                    continue;
                }
                if (input_[pos_] == ']') {
                    ++pos_;
                    return true;
                }
                return false;
            }
        }
        const auto start = pos_;
        while (pos_ < input_.size()) {
            const char value = input_[pos_];
            if (value == ' ' || value == '\t' || value == '\n' || value == '\r' ||
                value == ',' || value == ']' || value == '}')
                break;
            ++pos_;
        }
        return pos_ > start;
    }

    bool skip_string() {
        if (pos_ >= input_.size() || input_[pos_] != '"') return false;
        ++pos_;
        const char* data = input_.data();
        const auto size = input_.size();
        while (pos_ < size) {
            const auto* found = static_cast<const char*>(std::memchr(data + pos_, '"', size - pos_));
            if (!found) return false;
            const auto quote = static_cast<std::size_t>(found - data);
            std::size_t slashes = 0;
            for (auto i = quote; i > pos_ && data[i - 1] == '\\'; --i) ++slashes;
            pos_ = quote + 1;
            if ((slashes & 1u) == 0u) return true;
        }
        return false;
    }

    void skip_ws() {
        while (pos_ < input_.size()) {
            const char c = input_[pos_];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r')
                ++pos_;
            else
                break;
        }
    }

    bool consume(char expected) {
        skip_ws();
        if (pos_ >= input_.size() || input_[pos_] != expected) return false;
        ++pos_;
        return true;
    }

    std::string_view input_;
    std::size_t pos_ = 0;
};

void append_hex_byte(std::string& out, unsigned char value) {
    static constexpr char digits[] = "0123456789abcdef";
    out.push_back('\\');
    out.push_back('u');
    out.push_back('0');
    out.push_back('0');
    out.push_back(digits[value >> 4]);
    out.push_back(digits[value & 0x0f]);
}

bool valid_continuation(unsigned char byte) {
    return (byte & 0xc0) == 0x80;
}

// Escapes a validated UTF-8 string exactly like nlohmann::json::dump() with
// ensure_ascii=false and the default strict error handler.
void append_json_string(std::string& out, std::string_view value) {
    out.push_back('"');
    for (std::size_t i = 0; i < value.size();) {
        const auto byte = static_cast<unsigned char>(value[i]);
        if (byte < 0x80) {
            switch (byte) {
                case 0x08: out += "\\b"; break;
                case 0x09: out += "\\t"; break;
                case 0x0a: out += "\\n"; break;
                case 0x0c: out += "\\f"; break;
                case 0x0d: out += "\\r"; break;
                case 0x22: out += "\\\""; break;
                case 0x5c: out += "\\\\"; break;
                default:
                    if (byte <= 0x1f)
                        append_hex_byte(out, byte);
                    else
                        out.push_back(static_cast<char>(byte));
                    break;
            }
            ++i;
            continue;
        }

        std::size_t length = 0;
        if (byte >= 0xc2 && byte <= 0xdf) {
            length = 2;
            if (i + 1 >= value.size() ||
                !valid_continuation(static_cast<unsigned char>(value[i + 1])))
                throw std::invalid_argument("Invalid UTF-8 in restored response");
        } else if (byte >= 0xe0 && byte <= 0xef) {
            length = 3;
            if (i + 2 >= value.size()) throw std::invalid_argument("Invalid UTF-8 in restored response");
            const auto second = static_cast<unsigned char>(value[i + 1]);
            const auto third = static_cast<unsigned char>(value[i + 2]);
            const bool second_ok =
                byte == 0xe0 ? second >= 0xa0 && second <= 0xbf :
                byte == 0xed ? second >= 0x80 && second <= 0x9f :
                               valid_continuation(second);
            if (!second_ok || !valid_continuation(third))
                throw std::invalid_argument("Invalid UTF-8 in restored response");
        } else if (byte >= 0xf0 && byte <= 0xf4) {
            length = 4;
            if (i + 3 >= value.size()) throw std::invalid_argument("Invalid UTF-8 in restored response");
            const auto second = static_cast<unsigned char>(value[i + 1]);
            const auto third = static_cast<unsigned char>(value[i + 2]);
            const auto fourth = static_cast<unsigned char>(value[i + 3]);
            const bool second_ok =
                byte == 0xf0 ? second >= 0x90 && second <= 0xbf :
                byte == 0xf4 ? second >= 0x80 && second <= 0x8f :
                               valid_continuation(second);
            if (!second_ok || !valid_continuation(third) || !valid_continuation(fourth))
                throw std::invalid_argument("Invalid UTF-8 in restored response");
        } else {
            throw std::invalid_argument("Invalid UTF-8 in restored response");
        }
        out.append(value.data() + i, length);
        i += length;
    }
    out.push_back('"');
}

std::uint64_t usage_number(const yyjson_val* object, const char* key) {
    if (!yyjson_is_obj(object)) return 0;
    const auto* value = yyjson_obj_get(object, key);
    if (!value) return 0;
    if (yyjson_is_uint(value)) return yyjson_get_uint(value);
    if (yyjson_is_sint(value)) {
        const auto number = yyjson_get_sint(value);
        return number > 0 ? static_cast<std::uint64_t>(number) : 0;
    }
    return 0;
}

void capture_usage_object(const yyjson_val* usage, std::uint64_t& input,
                          std::uint64_t& output) {
    if (!yyjson_is_obj(usage)) return;
    input = std::max({input, usage_number(usage, "prompt_tokens"),
                      usage_number(usage, "input_tokens"),
                      usage_number(usage, "promptTokenCount")});
    output = std::max({output, usage_number(usage, "completion_tokens"),
                       usage_number(usage, "output_tokens"),
                       usage_number(usage, "candidatesTokenCount")});
}

void capture_usage_fast(const yyjson_val* root, std::uint64_t& input,
                        std::uint64_t& output) {
    if (!yyjson_is_obj(root)) return;
    if (const auto* usage = yyjson_obj_get(root, "usage"))
        capture_usage_object(usage, input, output);
    if (const auto* metadata = yyjson_obj_get(root, "usageMetadata"))
        capture_usage_object(metadata, input, output);
    for (const auto* wrapper_name : {"message", "response"}) {
        const auto* wrapper = yyjson_obj_get(root, wrapper_name);
        if (!wrapper || !yyjson_is_obj(wrapper)) continue;
        if (const auto* usage = yyjson_obj_get(wrapper, "usage"))
            capture_usage_object(usage, input, output);
    }
}

std::string tool_name(const yyjson_val* function) {
    const auto* name = yyjson_obj_get(function, "name");
    if (!name || !yyjson_is_str(name)) return {};
    return std::string{yyjson_get_str(name), yyjson_get_len(name)};
}

bool valid_shape(const yyjson_val* root, const Masking& masking,
                 const yyjson_val*& choices) {
    if (!yyjson_is_obj(root)) return false;
    if (yyjson_obj_get(root, "error") != nullptr) return false;
    choices = yyjson_obj_get(root, "choices");
    if (!yyjson_is_arr(choices) || yyjson_arr_size(choices) > choice_limit)
        return false;

    const auto& rules = masking.restore_rules;
    yyjson_arr_iter iter;
    yyjson_arr_iter_init(choices, &iter);
    while (auto* choice = yyjson_arr_iter_next(&iter)) {
        if (!yyjson_is_obj(choice)) return false;
        const auto* message = yyjson_obj_get(choice, "message");
        if (!yyjson_is_obj(message)) return false;
        if (rules.text) {
            for (const auto* field : {"content", "refusal"}) {
                const auto* value = yyjson_obj_get(message, field);
                if (value && !yyjson_is_null(value) && !yyjson_is_str(value)) return false;
            }
        }
        if (rules.arguments) {
            const auto* calls = yyjson_obj_get(message, "tool_calls");
            if (!calls) continue;
            if (!yyjson_is_arr(calls)) return false;
            yyjson_arr_iter calls_iter;
            yyjson_arr_iter_init(calls, &calls_iter);
            while (auto* call = yyjson_arr_iter_next(&calls_iter)) {
                if (!yyjson_is_obj(call)) return false;
                const auto* function = yyjson_obj_get(call, "function");
                if (!yyjson_is_obj(function)) return false;
                if (const auto* name = yyjson_obj_get(function, "name");
                    name && !yyjson_is_str(name))
                    return false;
                const auto* arguments = yyjson_obj_get(function, "arguments");
                if (!arguments) continue;
                if (!yyjson_is_str(arguments)) return false;
            }
        }
    }
    return true;
}

bool validate_spans(const std::vector<ChoiceSpan>& choices, std::string_view body) {
    struct Range {
        std::size_t begin;
        std::size_t end;
    };
    std::vector<Range> ranges;
    auto add = [&](const Span& span) {
        if (!span.present) return true;
        if (span.begin >= span.end || span.end > body.size() ||
            body[span.begin] != '"' || body[span.end - 1] != '"')
            return false;
        ranges.push_back({span.begin, span.end});
        return true;
    };
    for (const auto& choice : choices) {
        if (!add(choice.content) || !add(choice.refusal)) return false;
        for (const auto& argument : choice.arguments)
            if (!add(argument.span)) return false;
    }
    std::sort(ranges.begin(), ranges.end(),
              [](const Range& lhs, const Range& rhs) { return lhs.begin < rhs.begin; });
    for (std::size_t i = 1; i < ranges.size(); ++i) {
        if (ranges[i].begin < ranges[i - 1].end) return false;
    }
    return true;
}

void add_replacement(std::vector<Replacement>& replacements, const Span& span,
                     std::string_view original, std::string_view restored) {
    if (original == restored) return;
    Replacement replacement;
    replacement.begin = span.begin;
    replacement.end = span.end;
    replacement.value.reserve(restored.size() + 2);
    append_json_string(replacement.value, restored);
    replacements.push_back(std::move(replacement));
}

} // namespace

FastResponseResult restore_chat_response_fast(std::string_view body, Masking& masking,
                                              std::uint64_t& input_tokens,
                                              std::uint64_t& output_tokens,
                                              std::string& output) {
#if YYJSON_DISABLE_UTF8_VALIDATION
    // A system yyjson built without UTF-8 validation would accept inputs that
    // the regular nlohmann parser rejects.
    (void)body;
    (void)masking;
    (void)input_tokens;
    (void)output_tokens;
    (void)output;
    return FastResponseResult::fallback;
#else
    // Scoped/tool-specific restore policies and shadow mode keep the regular
    // path: scoped restoration has additional fragment semantics and shadow
    // mode operates on raw forwarded bytes.
    if (!masking.restore_rules.tools.empty() || !masking.restore_rules.fields.empty() ||
        masking.shadow())
        return FastResponseResult::fallback;
    if (!nesting_within_limit(body)) return FastResponseResult::fallback;
    yyjson_doc* doc = yyjson_read_opts(const_cast<char*>(body.data()), body.size(),
                                       YYJSON_READ_NOFLAG, nullptr, nullptr);
    if (!doc) return FastResponseResult::fallback;
    struct Guard {
        yyjson_doc* doc;
        ~Guard() { yyjson_doc_free(doc); }
    } guard{doc};

    const auto* root = yyjson_doc_get_root(doc);
    const yyjson_val* choices = nullptr;
    if (!validate_tree(root, 0) || !valid_shape(root, masking, choices))
        return FastResponseResult::fallback;

    const bool want_text = masking.restore_enabled() && masking.restore_rules.text;
    const bool want_arguments = masking.restore_enabled() && masking.restore_rules.arguments;
    std::vector<ChoiceSpan> spans;
    RawScanner scanner(body);
    if (!scanner.scan_root(root, want_text, want_arguments, spans) ||
        spans.size() != yyjson_arr_size(choices) || !validate_spans(spans, body))
        return FastResponseResult::fallback;

    // From here on the fast path commits to either returning a response or
    // propagating an error; it must never fall back after mutating usage/budget.
    capture_usage_fast(root, input_tokens, output_tokens);

    std::vector<Replacement> replacements;

    // Restore target fields in the same order as restore_response.
    yyjson_arr_iter choice_iter;
    yyjson_arr_iter_init(choices, &choice_iter);
    for (auto& choice_spans : spans) {
        const auto* choice = yyjson_arr_iter_next(&choice_iter);
        const auto* message = yyjson_obj_get(choice, "message");
        if (want_text) {
            for (int field_index = 0; field_index < 2; ++field_index) {
                const auto* field = field_index == 0 ? "content" : "refusal";
                auto& span = field_index == 0 ? choice_spans.content : choice_spans.refusal;
                if (!span.present) continue;
                const auto* value = yyjson_obj_get(message, field);
                const std::string_view decoded{yyjson_get_str(value), yyjson_get_len(value)};
                const auto restored = masking.restore(decoded);
                add_replacement(replacements, span, decoded, restored);
            }
        }
        if (want_arguments) {
            for (auto& argument : choice_spans.arguments) {
                const auto* value = yyjson_obj_get(argument.function, "arguments");
                const std::string_view decoded{yyjson_get_str(value), yyjson_get_len(value)};
                Json restored = std::string(decoded);
                restore_arguments(restored, masking, tool_name(argument.function), true);
                if (!restored.is_string())
                    throw std::invalid_argument("Unsupported restored arguments");
                const auto& result = restored.get_ref<const std::string&>();
                add_replacement(replacements, argument.span, decoded, result);
            }
        }
    }

    if (replacements.empty()) {
        output.assign(body.data(), body.size());
        return FastResponseResult::handled;
    }

    std::sort(replacements.begin(), replacements.end(),
              [](const Replacement& lhs, const Replacement& rhs) {
                  return lhs.begin < rhs.begin;
              });
    std::size_t size = body.size();
    for (const auto& replacement : replacements) {
        size -= replacement.end - replacement.begin;
        size += replacement.value.size();
    }
    output.clear();
    output.reserve(size);
    std::size_t cursor = 0;
    for (const auto& replacement : replacements) {
        if (replacement.begin < cursor || replacement.end > body.size())
            throw std::invalid_argument("Invalid replacement span");
        output.append(body.data() + cursor, replacement.begin - cursor);
        output.append(replacement.value);
        cursor = replacement.end;
    }
    output.append(body.data() + cursor, body.size() - cursor);
    return FastResponseResult::handled;
#endif
}

} // namespace camo

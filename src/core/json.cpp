// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "core/json.hpp"

#include <yyjson.h>

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <istream>
#include <limits>
#include <memory>
#include <iterator>

namespace camo {

namespace {

void append_escaped(std::string& out, const std::string& text, bool ensure_ascii) {
    static constexpr char hex[] = "0123456789abcdef";
    auto append_u16 = [&](std::uint32_t value) {
        out += "\\u";
        out += hex[(value >> 12) & 0xf];
        out += hex[(value >> 8) & 0xf];
        out += hex[(value >> 4) & 0xf];
        out += hex[value & 0xf];
    };
    out += '"';
    const auto* bytes = reinterpret_cast<const unsigned char*>(text.data());
    const std::size_t size = text.size();
    for (std::size_t i = 0; i < size;) {
        const unsigned char c = bytes[i];
        if (c < 0x80) {
            switch (c) {
                case '"': out += "\\\""; break;
                case '\\': out += "\\\\"; break;
                case '\b': out += "\\b"; break;
                case '\f': out += "\\f"; break;
                case '\n': out += "\\n"; break;
                case '\r': out += "\\r"; break;
                case '\t': out += "\\t"; break;
                default:
                    if (c < 0x20) append_u16(c);
                    else out += static_cast<char>(c);
                    break;
            }
            ++i;
            continue;
        }
        std::size_t length = 0;
        std::uint32_t codepoint = 0;
        if ((c & 0xe0) == 0xc0) {
            length = 2;
            codepoint = c & 0x1f;
        } else if ((c & 0xf0) == 0xe0) {
            length = 3;
            codepoint = c & 0x0f;
        } else if ((c & 0xf8) == 0xf0) {
            length = 4;
            codepoint = c & 0x07;
        } else {
            throw Json::type_error("invalid UTF-8 byte");
        }
        if (i + length > size) throw Json::type_error("incomplete UTF-8 string");
        for (std::size_t j = 1; j < length; ++j) {
            const unsigned char next = bytes[i + j];
            if ((next & 0xc0) != 0x80) throw Json::type_error("invalid UTF-8 byte");
            codepoint = (codepoint << 6) | (next & 0x3f);
        }
        if ((length == 2 && codepoint < 0x80) ||
            (length == 3 && codepoint < 0x800) ||
            (length == 4 && codepoint < 0x10000)) {
            throw Json::type_error("invalid UTF-8 byte");
        }
        if ((length == 3 && codepoint >= 0xd800 && codepoint <= 0xdfff) ||
            codepoint > 0x10ffff) {
            throw Json::type_error("invalid UTF-8 string");
        }
        if (!ensure_ascii) {
            out.append(text.data() + i, length);
        } else if (codepoint <= 0xffff) {
            append_u16(codepoint);
        } else {
            const std::uint32_t value = codepoint - 0x10000;
            append_u16(0xd800 + (value >> 10));
            append_u16(0xdc00 + (value & 0x3ff));
        }
        i += length;
    }
    out += '"';
}

std::string format_float(double value) {
    if (!std::isfinite(value)) return "null";
    const bool negative = std::signbit(value);
    const double magnitude = negative ? -value : value;
    char buffer[128];
    const auto result = std::to_chars(buffer, buffer + sizeof(buffer), magnitude,
                                      std::chars_format::scientific);
    if (result.ec != std::errc{}) {
        // Fallback for toolchains without floating-point to_chars support.
        char fallback[64];
        const int written = std::snprintf(fallback, sizeof(fallback), "%.17g", magnitude);
        return std::string(negative ? "-" : "") + std::string(fallback, static_cast<std::size_t>(written));
    }
    std::string scientific(buffer, result.ptr);
    const auto epos = scientific.find_first_of("eE");
    if (epos == std::string::npos) return (negative ? "-" : "") + scientific;
    std::string mantissa = scientific.substr(0, epos);
    const int exponent = std::stoi(scientific.substr(epos + 1));
    const auto dot = mantissa.find('.');
    int fraction_digits = 0;
    if (dot != std::string::npos) {
        fraction_digits = static_cast<int>(mantissa.size() - dot - 1);
        mantissa.erase(dot, 1);
    }
    while (mantissa.size() > 1 && mantissa.back() == '0') {
        mantissa.pop_back();
        if (fraction_digits > 0) --fraction_digits;
    }
    int decimal_exponent = exponent - fraction_digits;
    const int k = static_cast<int>(mantissa.size());
    const int n = k + decimal_exponent;
    constexpr int kMinExp = -4;
    constexpr int kMaxExp = 15;
    std::string out;
    if (negative) out += '-';
    if (k <= n && n <= kMaxExp) {
        out += mantissa;
        out.append(static_cast<std::size_t>(n - k), '0');
        out += ".0";
    } else if (0 < n && n <= kMaxExp) {
        out.append(mantissa, 0, static_cast<std::size_t>(n));
        out += '.';
        out.append(mantissa, static_cast<std::size_t>(n), std::string::npos);
    } else if (kMinExp < n && n <= 0) {
        out += "0.";
        out.append(static_cast<std::size_t>(-n), '0');
        out += mantissa;
    } else {
        if (k == 1) {
            out += mantissa;
        } else {
            out += mantissa[0];
            out += '.';
            out.append(mantissa, 1, std::string::npos);
        }
        out += 'e';
        int e = n - 1;
        if (e < 0) {
            out += '-';
            e = -e;
        } else {
            out += '+';
        }
        if (e < 10) {
            out += '0';
            out += static_cast<char>('0' + e);
        } else if (e < 100) {
            out += static_cast<char>('0' + e / 10);
            out += static_cast<char>('0' + e % 10);
        } else {
            out += std::to_string(e);
        }
    }
    return out;
}

void dump_value(const Json& value, int indent, int depth, char indent_char, bool ensure_ascii,
                std::string& out);

void append_indent(std::string& out, int indent, int depth, char indent_char) {
    out += '\n';
    out.append(static_cast<std::size_t>(indent) * static_cast<std::size_t>(depth), indent_char);
}

void dump_array(const Json::array_t& array, int indent, int depth, char indent_char,
                bool ensure_ascii, std::string& out) {
    if (array.empty()) {
        out += "[]";
        return;
    }
    out += '[';
    bool first = true;
    for (const auto& item : array) {
        if (!first) out += ',';
        first = false;
        if (indent >= 0) append_indent(out, indent, depth + 1, indent_char);
        dump_value(item, indent, depth + 1, indent_char, ensure_ascii, out);
    }
    if (indent >= 0) append_indent(out, indent, depth, indent_char);
    out += ']';
}

void dump_object(const Json::object_t& object, int indent, int depth, char indent_char,
                 bool ensure_ascii, std::string& out) {
    if (object.empty()) {
        out += "{}";
        return;
    }
    out += '{';
    bool first = true;
    for (const auto& [key, item] : object) {
        if (!first) out += ',';
        first = false;
        if (indent >= 0) append_indent(out, indent, depth + 1, indent_char);
        append_escaped(out, key, ensure_ascii);
        out += indent >= 0 ? ": " : ":";
        dump_value(item, indent, depth + 1, indent_char, ensure_ascii, out);
    }
    if (indent >= 0) append_indent(out, indent, depth, indent_char);
    out += '}';
}

void dump_value(const Json& value, int indent, int depth, char indent_char, bool ensure_ascii,
                std::string& out) {
    if (value.is_object()) {
        dump_object(std::get<Json::object_t>(value.data_), indent, depth, indent_char,
                    ensure_ascii, out);
    } else if (value.is_array()) {
        dump_array(std::get<Json::array_t>(value.data_), indent, depth, indent_char,
                   ensure_ascii, out);
    } else if (value.is_string()) {
        append_escaped(out, std::get<std::string>(value.data_), ensure_ascii);
    } else if (value.is_boolean()) {
        out += std::get<bool>(value.data_) ? "true" : "false";
    } else if (value.is_number_unsigned()) {
        out += std::to_string(std::get<Json::number_unsigned_t>(value.data_));
    } else if (value.is_number_integer()) {
        out += std::to_string(std::get<Json::number_integer_t>(value.data_));
    } else if (value.is_number_float()) {
        out += format_float(std::get<Json::number_float_t>(value.data_));
    } else {
        out += "null";
    }
}

Json from_yyjson_scalar(const yyjson_val* value) {
    if (yyjson_is_null(value)) return Json();
    if (yyjson_is_bool(value)) return Json(yyjson_get_bool(value));
    if (yyjson_is_uint(value)) return Json(yyjson_get_uint(value));
    if (yyjson_is_sint(value)) return Json(yyjson_get_sint(value));
    if (yyjson_is_real(value)) return Json(yyjson_get_real(value));
    if (yyjson_is_str(value)) {
        return Json(std::string(yyjson_get_str(value), yyjson_get_len(value)));
    }
    return Json();
}

struct ParseContext {
    const Json::parser_callback_t& callback;

    bool parse_object(const yyjson_val* node, int depth, bool can_store, Json& out) {
        bool keep = true;
        if (callback) {
            Json discarded = Json::discarded_value();
            keep = callback(depth, Json::parse_event_t::object_start, discarded);
        }
        const bool stored = keep && can_store;
        Json::object_t object;
        yyjson_obj_iter iter;
        yyjson_obj_iter_init(node, &iter);
        while (yyjson_val* key = yyjson_obj_iter_next(&iter)) {
            const std::string name(yyjson_get_str(key), yyjson_get_len(key));
            bool keep_key = true;
            if (callback) {
                Json key_value(name);
                keep_key = callback(depth + 1, Json::parse_event_t::key, key_value);
            }
            Json child;
            const bool kept = parse_child(yyjson_obj_iter_get_val(key), depth + 1, keep, stored,
                                          keep_key, child);
            if (stored && keep_key) {
                if (kept) object[name] = std::move(child);
                else object.erase(name);
            }
        }
        if (!stored) return false;
        Json container(std::move(object));
        if (callback && !callback(depth, Json::parse_event_t::object_end, container))
            return false;
        out = std::move(container);
        return true;
    }

    bool parse_array(const yyjson_val* node, int depth, bool can_store, Json& out) {
        bool keep = true;
        if (callback) {
            Json discarded = Json::discarded_value();
            keep = callback(depth, Json::parse_event_t::array_start, discarded);
        }
        const bool stored = keep && can_store;
        Json::array_t array;
        if (stored) array.reserve(yyjson_arr_size(node));
        yyjson_arr_iter iter;
        yyjson_arr_iter_init(node, &iter);
        while (yyjson_val* element = yyjson_arr_iter_next(&iter)) {
            Json child;
            if (parse_child(element, depth + 1, keep, stored, true, child))
                array.push_back(std::move(child));
        }
        if (!stored) return false;
        Json container(std::move(array));
        if (callback && !callback(depth, Json::parse_event_t::array_end, container))
            return false;
        out = std::move(container);
        return true;
    }

    bool parse_child(const yyjson_val* node, int depth, bool parent_keep, bool parent_stored,
                     bool key_keep, Json& out) {
        if (!node) return false;
        if (yyjson_is_obj(node))
            return parse_object(node, depth, parent_stored && key_keep, out);
        if (yyjson_is_arr(node))
            return parse_array(node, depth, parent_stored && key_keep, out);
        if (callback && !parent_keep) return false;
        Json value = from_yyjson_scalar(node);
        if (callback && !callback(depth, Json::parse_event_t::value, value)) return false;
        if (!parent_stored || !key_keep) return false;
        out = std::move(value);
        return true;
    }

    bool parse_root(const yyjson_val* node, Json& out) {
        if (!node) return false;
        if (yyjson_is_obj(node)) return parse_object(node, 0, true, out);
        if (yyjson_is_arr(node)) return parse_array(node, 0, true, out);
        return parse_child(node, 0, true, true, true, out);
    }
};

// yyjson parses recursively, so reject pathologically nested documents before
// handing them to the reader. Production JSON parsing additionally enforces
// limits::max_json_depth through the parser callback.
constexpr std::size_t kMaxParseNesting = 1024;

bool nesting_within_limit(std::string_view body) {
    std::size_t depth = 0;
    const char* data = body.data();
    const auto size = body.size();
    for (std::size_t pos = 0; pos < size;) {
        const char c = data[pos];
        if (c == '"') {
            ++pos;
            while (pos < size) {
                const auto* found =
                    static_cast<const char*>(std::memchr(data + pos, '"', size - pos));
                if (!found) return true;
                const auto quote = static_cast<std::size_t>(found - data);
                std::size_t slashes = 0;
                for (auto i = quote; i > pos && data[i - 1] == '\\'; --i) ++slashes;
                pos = quote + 1;
                if ((slashes & 1u) == 0u) break;
            }
            continue;
        }
        if (c == '{' || c == '[') {
            if (++depth > kMaxParseNesting) return false;
        } else if ((c == '}' || c == ']') && depth > 0) {
            --depth;
        }
        ++pos;
    }
    return true;
}

Json parse_impl(std::string_view input, const Json::parser_callback_t& callback,
                bool allow_exceptions) {
    if (!nesting_within_limit(input)) {
        if (allow_exceptions) throw Json::parse_error("depth limit exceeded");
        return Json::discarded_value();
    }
    yyjson_read_err error{};
    char* data = const_cast<char*>(input.data());
    char empty = '\0';
    if (!data) data = &empty;
    std::unique_ptr<yyjson_doc, decltype(&yyjson_doc_free)> document(
        yyjson_read_opts(data, input.size(), YYJSON_READ_ALLOW_BOM, nullptr, &error),
        &yyjson_doc_free);
    if (!document) {
        if (allow_exceptions) {
            std::string message = error.msg ? error.msg : "JSON parse error";
            if (error.pos != static_cast<std::size_t>(-1)) {
                message += " at byte " + std::to_string(error.pos);
            }
            throw Json::parse_error(message);
        }
        return Json::discarded_value();
    }
    ParseContext context{callback};
    Json output;
    const bool kept = context.parse_root(yyjson_doc_get_root(document.get()), output);
    if (!kept) return Json::discarded_value();
    return output;
}

int type_rank(const Json& value) {
    if (value.is_object()) return 1;
    if (value.is_array()) return 2;
    if (value.is_string()) return 3;
    if (value.is_boolean()) return 4;
    if (value.is_number()) return 5;
    if (value.is_discarded()) return 9;
    return 0;
}

} // namespace

Json Json::discarded_value() {
    Json value;
    value.discarded_ = true;
    return value;
}

Json::Json() = default;
Json::Json(std::nullptr_t) {}
Json::Json(bool value) : data_(value) {}
Json::Json(const char* value) : data_(value ? string_t(value) : string_t()) {
    if (!value) data_ = std::monostate{};
}
Json::Json(const std::string& value) : data_(value) {}
Json::Json(std::string&& value) : data_(std::move(value)) {}
Json::Json(std::string_view value) : data_(string_t(value)) {}
Json::Json(const array_t& value) : data_(value) {}
Json::Json(array_t&& value) : data_(std::move(value)) {}
Json::Json(const object_t& value) : data_(value) {}
Json::Json(object_t&& value) : data_(std::move(value)) {}

Json::Json(std::initializer_list<Json> init) {
    if (init.size() == 0) {
        data_ = std::monostate{};
        return;
    }
    bool is_object = true;
    for (const auto& element : init) {
        if (!element.is_array() || element.size() != 2 || !element[0].is_string()) {
            is_object = false;
            break;
        }
    }
    if (is_object) {
        object_t object;
        for (const auto& element : init) {
            object[element.at(0).get<std::string>()] = element.at(1);
        }
        data_ = std::move(object);
    } else {
        array_t array;
        array.reserve(init.size());
        for (const auto& element : init) array.push_back(element);
        data_ = std::move(array);
    }
}

Json::Json(const Json& other) = default;
Json::Json(Json&& other) noexcept = default;
Json& Json::operator=(const Json& other) = default;
Json& Json::operator=(Json&& other) noexcept = default;
Json::~Json() = default;

Json Json::array(std::initializer_list<Json> init) {
    array_t array;
    array.reserve(init.size());
    for (const auto& element : init) array.push_back(element);
    return Json(std::move(array));
}

Json Json::object(std::initializer_list<Json> init) {
    object_t object;
    for (const auto& element : init) {
        if (!element.is_array() || element.size() != 2 || !element[0].is_string()) {
            throw type_error("cannot create object from initializer list");
        }
        object[element.at(0).get<std::string>()] = element.at(1);
    }
    return Json(std::move(object));
}

Json Json::parse(std::string_view input, const parser_callback_t& callback, bool allow_exceptions) {
    return parse_impl(input, callback, allow_exceptions);
}

Json Json::parse(std::istream& input, const parser_callback_t& callback, bool allow_exceptions) {
    std::string data((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
    return parse_impl(data, callback, allow_exceptions);
}

bool Json::accept(std::string_view input) {
    if (!nesting_within_limit(input)) return false;
    char* data = const_cast<char*>(input.data());
    char empty = '\0';
    if (!data) data = &empty;
    yyjson_read_err error{};
    std::unique_ptr<yyjson_doc, decltype(&yyjson_doc_free)> document(
        yyjson_read_opts(data, input.size(), YYJSON_READ_ALLOW_BOM, nullptr, &error),
        &yyjson_doc_free);
    return document != nullptr;
}

bool Json::is_null() const { return !discarded_ && std::holds_alternative<std::monostate>(data_); }
bool Json::is_boolean() const { return !discarded_ && std::holds_alternative<bool>(data_); }
bool Json::is_number() const {
    return !discarded_ && (std::holds_alternative<number_integer_t>(data_) ||
                           std::holds_alternative<number_unsigned_t>(data_) ||
                           std::holds_alternative<number_float_t>(data_));
}
bool Json::is_number_integer() const {
    return !discarded_ && (std::holds_alternative<number_integer_t>(data_) ||
                           std::holds_alternative<number_unsigned_t>(data_));
}
bool Json::is_number_unsigned() const {
    return !discarded_ && std::holds_alternative<number_unsigned_t>(data_);
}
bool Json::is_number_float() const {
    return !discarded_ && std::holds_alternative<number_float_t>(data_);
}
bool Json::is_string() const { return !discarded_ && std::holds_alternative<string_t>(data_); }
bool Json::is_array() const { return !discarded_ && std::holds_alternative<array_t>(data_); }
bool Json::is_object() const { return !discarded_ && std::holds_alternative<object_t>(data_); }
bool Json::is_structured() const { return is_array() || is_object(); }
bool Json::is_primitive() const {
    return is_null() || is_boolean() || is_number() || is_string();
}
bool Json::is_discarded() const { return discarded_; }
Json::operator bool() const { return get<bool>(); }
std::ostream& operator<<(std::ostream& out, const Json& value) { return out << value.dump(); }

const char* Json::type_name() const {
    if (discarded_) return "discarded";
    if (std::holds_alternative<std::monostate>(data_)) return "null";
    if (std::holds_alternative<bool>(data_)) return "boolean";
    if (std::holds_alternative<number_integer_t>(data_) ||
        std::holds_alternative<number_unsigned_t>(data_) ||
        std::holds_alternative<number_float_t>(data_))
        return "number";
    if (std::holds_alternative<string_t>(data_)) return "string";
    if (std::holds_alternative<array_t>(data_)) return "array";
    return "object";
}

Json::size_type Json::size() const {
    if (is_array()) return std::get<array_t>(data_).size();
    if (is_object()) return std::get<object_t>(data_).size();
    if (is_null()) return 0;
    return 1;
}

bool Json::empty() const {
    if (is_array()) return std::get<array_t>(data_).empty();
    if (is_object()) return std::get<object_t>(data_).empty();
    return is_null();
}

Json& Json::front() {
    if (!is_structured() || empty()) throw type_error("cannot use front() with " + std::string(type_name()));
    return *begin();
}
const Json& Json::front() const {
    if (!is_structured() || empty()) throw type_error("cannot use front() with " + std::string(type_name()));
    return *begin();
}
Json& Json::back() {
    if (!is_structured() || empty()) throw type_error("cannot use back() with " + std::string(type_name()));
    return *--end();
}
const Json& Json::back() const {
    if (!is_structured() || empty()) throw type_error("cannot use back() with " + std::string(type_name()));
    return *--end();
}
void Json::clear() {
    if (is_array()) std::get<array_t>(data_).clear();
    else if (is_object()) std::get<object_t>(data_).clear();
    else if (is_string()) std::get<string_t>(data_).clear();
    else if (is_boolean()) std::get<bool>(data_) = false;
    else if (is_number_unsigned()) std::get<number_unsigned_t>(data_) = 0;
    else if (is_number_integer()) std::get<number_integer_t>(data_) = 0;
    else if (is_number_float()) std::get<number_float_t>(data_) = 0.0;
}

void Json::push_back(const Json& value) {
    if (is_null() && !discarded_) data_ = array_t{};
    if (!is_array()) throw type_error("cannot use push_back() with " + std::string(type_name()));
    std::get<array_t>(data_).push_back(value);
}

void Json::push_back(Json&& value) {
    if (is_null() && !discarded_) data_ = array_t{};
    if (!is_array()) throw type_error("cannot use push_back() with " + std::string(type_name()));
    std::get<array_t>(data_).push_back(std::move(value));
}

void Json::update(const Json& base, bool merge_objects) {
    if (is_null() && !discarded_) data_ = object_t{};
    if (!is_object()) throw type_error("cannot use update() with " + std::string(type_name()));
    if (!base.is_object()) throw type_error("cannot use update() with " + std::string(base.type_name()));
    auto& target = std::get<object_t>(data_);
    for (const auto& [key, value] : std::get<object_t>(base.data_)) {
        if (merge_objects && value.is_object()) {
            auto found = target.find(key);
            if (found != target.end()) {
                found->second.update(value, true);
                continue;
            }
        }
        target[key] = value;
    }
}

Json& Json::operator[](std::string_view key) {
    if (is_null() && !discarded_) data_ = object_t{};
    if (!is_object()) throw type_error("cannot use operator[] with " + std::string(type_name()));
    return std::get<object_t>(data_)[std::string(key)];
}

const Json& Json::operator[](std::string_view key) const {
    if (!is_object()) throw type_error("cannot use operator[] with " + std::string(type_name()));
    const auto& object = std::get<object_t>(data_);
    const auto it = object.find(std::string(key));
    if (it == object.end()) throw out_of_range("key not found: " + std::string(key));
    return it->second;
}

Json& Json::operator[](size_type index) {
    if (is_null() && !discarded_) data_ = array_t{};
    if (!is_array()) throw type_error("cannot use operator[] with " + std::string(type_name()));
    auto& array = std::get<array_t>(data_);
    if (index >= array.size()) array.resize(index + 1);
    return array[index];
}

const Json& Json::operator[](size_type index) const {
    if (!is_array()) throw type_error("cannot use operator[] with " + std::string(type_name()));
    const auto& array = std::get<array_t>(data_);
    if (index >= array.size()) throw out_of_range("array index out of range");
    return array[index];
}

Json& Json::at(std::string_view key) {
    if (!is_object()) throw type_error("cannot use at() with " + std::string(type_name()));
    auto& object = std::get<object_t>(data_);
    const auto it = object.find(std::string(key));
    if (it == object.end()) throw out_of_range("key not found: " + std::string(key));
    return it->second;
}

const Json& Json::at(std::string_view key) const {
    if (!is_object()) throw type_error("cannot use at() with " + std::string(type_name()));
    const auto& object = std::get<object_t>(data_);
    const auto it = object.find(std::string(key));
    if (it == object.end()) throw out_of_range("key not found: " + std::string(key));
    return it->second;
}

Json& Json::at(size_type index) {
    if (!is_array()) throw type_error("cannot use at() with " + std::string(type_name()));
    auto& array = std::get<array_t>(data_);
    if (index >= array.size()) throw out_of_range("array index out of range");
    return array[index];
}

const Json& Json::at(size_type index) const {
    if (!is_array()) throw type_error("cannot use at() with " + std::string(type_name()));
    const auto& array = std::get<array_t>(data_);
    if (index >= array.size()) throw out_of_range("array index out of range");
    return array[index];
}

Json::iterator Json::find(std::string_view key) {
    if (!is_object()) return end();
    auto& object = std::get<object_t>(data_);
    return iterator(this, true, object.find(std::string(key)), {}, 0);
}

Json::const_iterator Json::find(std::string_view key) const {
    if (!is_object()) return end();
    const auto& object = std::get<object_t>(data_);
    return const_iterator(this, true, object.find(std::string(key)), {}, 0);
}

bool Json::contains(std::string_view key) const {
    if (!is_object()) return false;
    return std::get<object_t>(data_).find(std::string(key)) != std::get<object_t>(data_).end();
}

Json::size_type Json::count(std::string_view key) const {
    if (!is_object()) return 0;
    return std::get<object_t>(data_).count(std::string(key));
}

Json::size_type Json::erase(std::string_view key) {
    if (!is_object()) throw type_error("cannot use erase() with " + std::string(type_name()));
    return std::get<object_t>(data_).erase(std::string(key));
}

Json::iterator Json::begin() {
    if (is_object()) {
        auto& object = std::get<object_t>(data_);
        return iterator(this, true, object.begin(), {}, 0);
    }
    if (is_array()) {
        auto& array = std::get<array_t>(data_);
        return iterator(this, false, {}, array.begin(), 0);
    }
    return iterator(this, false, {}, {}, 0);
}

Json::iterator Json::end() {
    if (is_object()) {
        auto& object = std::get<object_t>(data_);
        return iterator(this, true, object.end(), {}, 0);
    }
    if (is_array()) {
        auto& array = std::get<array_t>(data_);
        return iterator(this, false, {}, array.end(), 0);
    }
    return iterator(this, false, {}, {}, 0);
}

Json::const_iterator Json::begin() const {
    if (is_object()) {
        const auto& object = std::get<object_t>(data_);
        return const_iterator(this, true, object.begin(), {}, 0);
    }
    if (is_array()) {
        const auto& array = std::get<array_t>(data_);
        return const_iterator(this, false, {}, array.begin(), 0);
    }
    return const_iterator(this, false, {}, {}, 0);
}

Json::const_iterator Json::end() const {
    if (is_object()) {
        const auto& object = std::get<object_t>(data_);
        return const_iterator(this, true, object.end(), {}, 0);
    }
    if (is_array()) {
        const auto& array = std::get<array_t>(data_);
        return const_iterator(this, false, {}, array.end(), 0);
    }
    return const_iterator(this, false, {}, {}, 0);
}

std::string Json::dump(int indent, char indent_char, bool ensure_ascii) const {
    std::string out;
    dump_value(*this, indent, 0, indent_char, ensure_ascii, out);
    return out;
}

int Json::compare_numbers(const Json& lhs, const Json& rhs) {
    const bool lhs_float = lhs.is_number_float();
    const bool rhs_float = rhs.is_number_float();
    if (!lhs_float && !rhs_float) {
        const bool lhs_unsigned = lhs.is_number_unsigned();
        const bool rhs_unsigned = rhs.is_number_unsigned();
        if (lhs_unsigned && rhs_unsigned) {
            const auto a = std::get<number_unsigned_t>(lhs.data_);
            const auto b = std::get<number_unsigned_t>(rhs.data_);
            return a < b ? -1 : (a > b ? 1 : 0);
        }
        if (!lhs_unsigned && !rhs_unsigned) {
            const auto a = std::get<number_integer_t>(lhs.data_);
            const auto b = std::get<number_integer_t>(rhs.data_);
            return a < b ? -1 : (a > b ? 1 : 0);
        }
        if (lhs_unsigned) {
            const auto a = std::get<number_unsigned_t>(lhs.data_);
            const auto b = std::get<number_integer_t>(rhs.data_);
            if (b < 0) return 1;
            const auto ub = static_cast<number_unsigned_t>(b);
            return a < ub ? -1 : (a > ub ? 1 : 0);
        }
        const auto a = std::get<number_integer_t>(lhs.data_);
        const auto b = std::get<number_unsigned_t>(rhs.data_);
        if (a < 0) return -1;
        const auto ua = static_cast<number_unsigned_t>(a);
        return ua < b ? -1 : (ua > b ? 1 : 0);
    }
    auto to_long_double = [](const Json& value) -> long double {
        if (std::holds_alternative<number_float_t>(value.data_))
            return std::get<number_float_t>(value.data_);
        if (std::holds_alternative<number_integer_t>(value.data_))
            return std::get<number_integer_t>(value.data_);
        return std::get<number_unsigned_t>(value.data_);
    };
    const auto a = to_long_double(lhs);
    const auto b = to_long_double(rhs);
    return a < b ? -1 : (a > b ? 1 : 0);
}

bool operator==(const Json& lhs, const Json& rhs) {
    if (lhs.is_discarded() || rhs.is_discarded())
        return lhs.is_discarded() && rhs.is_discarded();
    if (lhs.is_number() && rhs.is_number()) {
        if ((lhs.is_number_float() && !std::isfinite(std::get<Json::number_float_t>(lhs.data_))) ||
            (rhs.is_number_float() && !std::isfinite(std::get<Json::number_float_t>(rhs.data_))))
            return false;
        return Json::compare_numbers(lhs, rhs) == 0;
    }
    if (lhs.is_number() || rhs.is_number()) return false;
    if (lhs.is_null() || rhs.is_null()) return lhs.is_null() && rhs.is_null();
    if (lhs.is_boolean() || rhs.is_boolean()) {
        return lhs.is_boolean() && rhs.is_boolean() &&
               std::get<bool>(lhs.data_) == std::get<bool>(rhs.data_);
    }
    if (lhs.is_string() || rhs.is_string()) {
        return lhs.is_string() && rhs.is_string() &&
               std::get<std::string>(lhs.data_) == std::get<std::string>(rhs.data_);
    }
    if (lhs.is_array() || rhs.is_array()) {
        if (!lhs.is_array() || !rhs.is_array()) return false;
        const auto& a = std::get<Json::array_t>(lhs.data_);
        const auto& b = std::get<Json::array_t>(rhs.data_);
        if (a.size() != b.size()) return false;
        for (std::size_t i = 0; i < a.size(); ++i) {
            if (!(a[i] == b[i])) return false;
        }
        return true;
    }
    const auto& a = std::get<Json::object_t>(lhs.data_);
    const auto& b = std::get<Json::object_t>(rhs.data_);
    return a == b;
}

bool operator<(const Json& lhs, const Json& rhs) {
    if (lhs.is_number() && rhs.is_number()) {
        if ((lhs.is_number_float() && !std::isfinite(std::get<Json::number_float_t>(lhs.data_))) ||
            (rhs.is_number_float() && !std::isfinite(std::get<Json::number_float_t>(rhs.data_))))
            return false;
        return Json::compare_numbers(lhs, rhs) < 0;
    }
    const int lhs_rank = type_rank(lhs);
    const int rhs_rank = type_rank(rhs);
    if (lhs_rank != rhs_rank) return lhs_rank < rhs_rank;
    switch (lhs_rank) {
        case 0:
        case 9:
            return false;
        case 1: {
            const auto& a = std::get<Json::object_t>(lhs.data_);
            const auto& b = std::get<Json::object_t>(rhs.data_);
            return a < b;
        }
        case 2: {
            const auto& a = std::get<Json::array_t>(lhs.data_);
            const auto& b = std::get<Json::array_t>(rhs.data_);
            return std::lexicographical_compare(a.begin(), a.end(), b.begin(), b.end());
        }
        case 3:
            return std::get<std::string>(lhs.data_) < std::get<std::string>(rhs.data_);
        case 4:
            return !std::get<bool>(lhs.data_) && std::get<bool>(rhs.data_);
        default:
            return false;
    }
}

} // namespace camo

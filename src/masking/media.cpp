// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "masking/media.hpp"

#include "masking/media_internal.hpp"

#include <nlohmann/json.hpp>

#include <string>
#include <string_view>
#include <utility>

namespace camo::media {
namespace {

using Json = nlohmann::json;

constexpr unsigned max_media_depth = 16;

bool inspect_bytes(std::string& bytes, std::string_view mime, bool& rewritten, Masking& masking) {
    rewritten = false;
    if (bytes.size() > detail::max_media_bytes) return false;
    const auto base = detail::lower(detail::base_mime(mime));
    const bool pdf = base == "application/pdf" || bytes.starts_with("%PDF-");
    const bool zip = detail::is_zip_mime(base) || bytes.starts_with("PK\x03\x04") ||
        bytes.starts_with("PK\x05\x06");
    const bool raster = detail::has_raster_magic(bytes);
    const bool textual = detail::is_text_mime(mime) ||
        (mime.empty() && !pdf && !zip && !raster && detail::looks_utf8_text(bytes));
    if (textual) {
        const std::string_view view(bytes);
        auto redacted_text = masking.redact_in_place(view);
        if (redacted_text != view) {
            bytes = std::move(redacted_text);
            rewritten = true;
        }
        return true;
    }
    if (pdf) {
        if (!bytes.starts_with("%PDF-")) return false;
        return !detail::has_sensitive_binary(bytes, mime, masking);
    }
    if (zip) {
        return !detail::has_sensitive_binary(bytes, mime, masking);
    }
    if (raster) {
        if (detail::has_sensitive_binary(bytes, mime, masking)) return false;
        if (!masking.privacy.ocr_command.empty()) {
            const auto text = detail::run_ocr(masking.privacy.ocr_command,
                                              masking.privacy.ocr_timeout_ms,
                                              masking.privacy.ocr_max_output_bytes, bytes, mime);
            if (!text) return false;
            if (masking.has_detection(*text)) return false;
        }
        return true;
    }
    // Unsupported or unreadable binary attachments fail closed rather than
    // forwarding bytes whose textual content cannot be inspected.
    return false;
}

bool inspect_data_url(std::string& value, Masking& masking) {
    const auto comma = value.find(',');
    if (comma == std::string::npos || comma < 5) return false;
    std::string header = value.substr(5, comma - 5);
    auto redacted_header = masking.redact_in_place(header);
    const bool header_changed = redacted_header != header;
    header = std::move(redacted_header);
    const auto lowered = detail::lower(header);
    const bool is_base64 = lowered.find(";base64") != std::string::npos;
    std::string mime = header.substr(0, header.find(';'));
    const std::string_view payload_view(value.data() + comma + 1, value.size() - comma - 1);
    if (is_base64) {
        bool ok = false;
        auto bytes = detail::decode_base64(payload_view, ok);
        if (!ok) return false;
        bool rewritten = false;
        if (!inspect_bytes(bytes, mime, rewritten, masking)) return false;
        if (rewritten || header_changed) {
            std::string rebuilt = "data:" + header;
            if (detail::lower(header).find(";base64") == std::string::npos) rebuilt += ";base64";
            value = rebuilt + "," + detail::encode_base64(bytes);
        }
        return true;
    }
    auto bytes = detail::percent_decode(payload_view);
    if (bytes.size() > detail::max_media_bytes) return false;
    bool rewritten = false;
    if (!inspect_bytes(bytes, mime, rewritten, masking)) return false;
    if (rewritten || header_changed) {
        auto clean_header = header;
        if (detail::lower(clean_header).find(";base64") == std::string::npos) clean_header += ";base64";
        value = "data:" + clean_header + "," + detail::encode_base64(bytes);
    }
    return true;
}

bool inspect_base64_field(std::string& value, std::string_view mime, Masking& masking,
                          bool& handled) {
    handled = false;
    bool ok = false;
    auto bytes = detail::decode_base64(value, ok);
    const bool requires_base64 = !mime.empty() && !detail::is_text_mime(mime);
    if (!ok) return !requires_base64;
    const bool known_media = bytes.starts_with("%PDF-") || bytes.starts_with("PK\x03\x04") ||
        bytes.starts_with("PK\x05\x06") || detail::has_raster_magic(bytes);
    if (!requires_base64 && !detail::looks_utf8_text(bytes) && !known_media)
        return true;
    handled = true;
    bool rewritten = false;
    if (!inspect_bytes(bytes, mime, rewritten, masking)) return false;
    if (rewritten) value = detail::encode_base64(bytes);
    return true;
}

bool is_url_field(std::string_view key) {
    return key == "url" || key == "image_url" || key == "uri" || key == "file_url" ||
        key == "file_uri" || key == "imageUri" || key == "fileUri";
}

bool is_base64_field(std::string_view key) {
    return key == "data" || key == "file_data" || key == "blob" || key == "base64" ||
        key == "bytes" || key == "inline_data";
}

bool inspect_string(std::string_view key, std::string& value, std::string_view mime,
                    Masking& masking) {
    if (value.starts_with("data:")) return inspect_data_url(value, masking);
    if (is_base64_field(key)) {
        bool handled = false;
        if (!inspect_base64_field(value, mime, masking, handled)) return false;
        if (handled) return true;
    }
    auto redacted_value = masking.redact_in_place(value);
    if (redacted_value != value) {
        if (is_url_field(key) && value.find('%') != std::string::npos) {
            const auto decoded = detail::percent_decode(value);
            if (masking.has_detection(decoded)) return false;
        }
        value = std::move(redacted_value);
    } else if (is_url_field(key) && value.find('%') != std::string::npos) {
        const auto decoded = detail::percent_decode(value);
        if (masking.has_detection(decoded)) return false;
    }
    return true;
}

std::string mime_of(const Json& node) {
    if (!node.is_object()) return {};
    for (const auto* key : {"mimeType", "mime_type", "media_type", "content_type"}) {
        auto it = node.find(key);
        if (it != node.end() && it->is_string()) return it->get<std::string>();
    }
    auto source = node.find("source");
    if (source != node.end() && source->is_object())
        return mime_of(*source);
    auto image = node.find("image_url");
    if (image != node.end() && image->is_object())
        return mime_of(*image);
    return {};
}

bool is_media_metadata_key(std::string_view key) {
    return key == "type" || key == "mimeType" || key == "mime_type" ||
        key == "media_type" || key == "content_type" || key == "filename" ||
        key == "detail";
}

bool has_media_payload(const Json& node) {
    if (node.is_string()) return !node.get_ref<const std::string&>().empty();
    if (node.is_array()) {
        for (const auto& item : node)
            if (has_media_payload(item)) return true;
        return false;
    }
    if (!node.is_object()) return false;
    for (const auto& [key, value] : node.items()) {
        if (is_media_metadata_key(key)) continue;
        if (has_media_payload(value)) return true;
    }
    return false;
}

bool inspect_node(Json& node, Masking& masking, std::string_view mime_hint, unsigned depth) {
    if (depth > max_media_depth) return false;
    if (node.is_string()) {
        std::string value = node.get<std::string>();
        const bool keep = inspect_string({}, value, mime_hint, masking);
        if (value != node.get_ref<const std::string&>()) node = std::move(value);
        return keep;
    }
    if (node.is_array()) {
        for (auto& item : node)
            if (!inspect_node(item, masking, mime_hint, depth + 1)) return false;
        return true;
    }
    if (!node.is_object()) return true;
    std::string mime = mime_of(node);
    if (mime.empty()) mime.assign(mime_hint);
    bool keep = true;
    for (auto& [key, item] : node.items()) {
        if (!keep) break;
        if (item.is_string()) {
            std::string value = item.get<std::string>();
            keep = inspect_string(key, value, mime, masking);
            if (value != item.get_ref<const std::string&>()) item = std::move(value);
        } else if (item.is_structured()) {
            keep = inspect_node(item, masking, mime, depth + 1);
        }
    }
    return keep;
}

} // namespace

bool inspect(Json& node, Masking& masking, bool /*mcp*/) {
    if (!node.is_object() && !node.is_array()) return false;
    if (!has_media_payload(node)) return false;
    return inspect_node(node, masking, {}, 0);
}

} // namespace camo::media

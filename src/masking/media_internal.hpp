// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace camo {
class Masking;
}

namespace camo::media::detail {

inline constexpr std::size_t max_media_bytes = 16 * 1024 * 1024;

std::string lower(std::string_view input);
std::string_view base_mime(std::string_view mime);
bool is_space(unsigned char c);
bool is_plain(unsigned char c);
std::string decode_base64(std::string_view input, bool& ok);
std::string encode_base64(std::string_view input);
std::string percent_decode(std::string_view input);
bool is_text_mime(std::string_view mime);
bool is_zip_mime(std::string_view mime);
bool has_raster_magic(std::string_view bytes);
bool looks_utf8_text(std::string_view bytes);

bool has_sensitive_binary(std::string_view bytes, std::string_view mime, Masking& masking);

struct OcrWord {
    std::string text;
    int page, left, top, width, height;
    double confidence; // Tesseract scale, 0..100
};

struct OcrResult {
    std::string text;
    std::vector<OcrWord> words;
    int width = 0, height = 0;
    bool no_text() const { return text.find_first_not_of(" \t\r\n\f\v") == text.npos; }
};

bool inspect_scan(std::string& bytes, std::string_view mime, bool& rewritten, Masking& masking);
bool inspect_embedded_image(std::string_view bytes, unsigned timeout, Masking& masking);
bool redact_pdf(std::string& bytes, bool& rewritten, Masking& masking);
bool inspect_pdf_pages(std::string_view bytes, Masking& masking);

std::optional<OcrResult> run_ocr(const std::vector<std::string>& command, unsigned timeout_ms,
                                   unsigned max_output_bytes, std::string_view bytes,
                                   std::string_view mime);

} // namespace camo::media::detail

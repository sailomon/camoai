// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "ner/ner.hpp"

#include <filesystem>
#include <nlohmann/json.hpp>
#include <onnxruntime_c_api.h>
#include <iostream>
#include <iterator>
#include <string>

int main(int argc, char** argv) {
    if (argc < 2) return 2;
    const std::filesystem::path tokenizer(argv[1]);
    std::string all((std::istreambuf_iterator<char>(std::cin)), std::istreambuf_iterator<char>());
    if (tokenizer == "--trace") {
        try {
            const auto request = nlohmann::json::parse(all);
            auto detector = camo::load_ner(request.at("spec"), {});
            std::cout << OrtGetApiBase()->GetVersionString() << '\n';
            for (const auto& text : request.at("texts")) {
                std::cout << "document\n";
                std::vector<camo::Detection> spans;
                detector->detect(text.get_ref<const std::string&>(), spans);
                for (const auto& span : spans)
                    std::cout << "span " << span.start << ' ' << span.end << '\n';
            }
            return 0;
        } catch (const std::exception&) {
            return 2;
        }
    }
    std::size_t start = 0;
    std::size_t document = 0;
    while (start <= all.size()) {
        auto end = all.find('\0', start);
        if (end == std::string::npos) end = all.size();
        const std::string_view text(all.data() + start, end - start);
        for (const auto& token : camo::tokenize_ner_file(tokenizer, text))
            std::cout << document << ' ' << token.id << ' ' << token.start << ' ' << token.end << '\n';
        ++document;
        if (end == all.size()) break;
        start = end + 1;
    }
    return 0;
}

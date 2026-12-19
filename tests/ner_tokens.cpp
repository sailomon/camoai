#include "ner.hpp"

#include <filesystem>
#include <iostream>
#include <iterator>
#include <string>

int main(int argc, char** argv) {
    if (argc < 2) return 2;
    const std::filesystem::path tokenizer(argv[1]);
    std::string all((std::istreambuf_iterator<char>(std::cin)), std::istreambuf_iterator<char>());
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

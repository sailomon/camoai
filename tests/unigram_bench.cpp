// SPDX-License-Identifier: Apache-2.0
// Compare stdout across builds for exact token IDs and UTF-8 byte ranges.
#include "ner/detail.hpp"
#include <chrono>
#include <fstream>
#include <iostream>

int main(int argc, char** argv) {
    if (argc != 3) {
        std::cerr << "Usage: unigram_bench tokenizer.json input.txt\n";
        return 2;
    }
    camo::detail::UnigramTokenizer tokenizer(argv[1]);
    std::ifstream input(argv[2], std::ios::binary);
    std::string text(std::istreambuf_iterator<char>{input}, {});
    if (text.empty()) return 2;
    const auto dump = [&](std::string_view s) {
        for (const auto& p : tokenizer.tokenize(s))
            std::cout << p.id << ' ' << p.start << ' ' << p.end << '\n';
        std::cout << '\n';
    };
    dump(text);
    dump("  Zażółć\u00a0gęślą\tA\u0301 Á 👩‍💻🙂🙂 東京 ﬁ ＡＢＣ\nالعربية");
    dump(std::string(4096, 'a'));
    for (int round = 0; round < 7; ++round) {
        const auto start = std::chrono::steady_clock::now();
        std::size_t count = 0;
        for (int i = 0; i < 1000; ++i) count += tokenizer.tokenize(text).size();
        const auto elapsed = std::chrono::steady_clock::now() - start;
        std::cerr << count / 1000 << " tokens, "
                  << std::chrono::duration<double, std::micro>(elapsed).count() / 1000 << " us/call\n";
    }
}

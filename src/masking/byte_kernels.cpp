// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#include "masking/byte_kernels.hpp"

#include <bit>
#include <cstdint>

#undef HWY_TARGET_INCLUDE
#define HWY_TARGET_INCLUDE "masking/byte_kernels.cpp"
#include "hwy/foreach_target.h" // IWYU pragma: keep
// Must come after foreach_target.h to avoid redefinition errors.
#include "hwy/highway.h"

HWY_BEFORE_NAMESPACE();
namespace camo {
namespace detail {
namespace HWY_NAMESPACE {

using namespace hwy;
using namespace hwy::HWY_NAMESPACE;

using ByteTag = CappedTag<uint8_t, 64>;
using ByteVec = decltype(Zero(ByteTag{}));

template <class Mask>
HWY_INLINE bool AnyMask(ByteTag d, Mask mask) {
    return CountTrue(d, mask) != 0;
}

HWY_INLINE ByteVec LoadBytes(ByteTag d, const char* data, std::size_t offset) {
    return LoadU(d, reinterpret_cast<const uint8_t*>(data) + offset);
}

HWY_INLINE auto DigitMask(ByteTag d, ByteVec v) {
    return And(Ge(v, Set(d, uint8_t{'0'})), Le(v, Set(d, uint8_t{'9'})));
}

HWY_INLINE auto AlphaMask(ByteTag d, ByteVec v) {
    const auto lower = And(Ge(v, Set(d, uint8_t{'a'})), Le(v, Set(d, uint8_t{'z'})));
    const auto upper = And(Ge(v, Set(d, uint8_t{'A'})), Le(v, Set(d, uint8_t{'Z'})));
    return Or(lower, upper);
}

HWY_INLINE auto HexMask(ByteTag d, ByteVec v) {
    const auto lower = And(Ge(v, Set(d, uint8_t{'a'})), Le(v, Set(d, uint8_t{'f'})));
    const auto upper = And(Ge(v, Set(d, uint8_t{'A'})), Le(v, Set(d, uint8_t{'F'})));
    return Or(Or(DigitMask(d, v), lower), upper);
}

HWY_INLINE auto AlnumMask(ByteTag d, ByteVec v) {
    return Or(AlphaMask(d, v), DigitMask(d, v));
}

HWY_INLINE auto NonAsciiMask(ByteTag d, ByteVec v) {
    return Ge(v, Set(d, uint8_t{0x80}));
}

HWY_INLINE uint64_t MaskBits(ByteTag d, decltype(DigitMask(ByteTag{}, Zero(ByteTag{}))) mask) {
    alignas(8) uint8_t bytes[8] = {};
    StoreMaskBits(d, mask, bytes);
    uint64_t bits = 0;
    const auto count = (Lanes(d) + 7) / 8;
    for (std::size_t i = 0; i < count; ++i)
        bits |= static_cast<uint64_t>(bytes[i]) << (8 * i);
    return bits;
}

bool HasAsciiDigitKernel(const char* data, std::size_t size) {
    const ByteTag d;
    const auto n = Lanes(d);
    std::size_t i = 0;
    for (; i + n <= size; i += n) {
        if (AnyMask(d, DigitMask(d, LoadBytes(d, data, i)))) return true;
    }
    for (; i < size; ++i) {
        const auto c = static_cast<unsigned char>(data[i]);
        if (c >= '0' && c <= '9') return true;
    }
    return false;
}

bool HasAsciiAlphaKernel(const char* data, std::size_t size) {
    const ByteTag d;
    const auto n = Lanes(d);
    std::size_t i = 0;
    for (; i + n <= size; i += n) {
        if (AnyMask(d, AlphaMask(d, LoadBytes(d, data, i)))) return true;
    }
    for (; i < size; ++i) {
        const auto c = static_cast<unsigned char>(data[i]);
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) return true;
    }
    return false;
}

bool HasAsciiHexKernel(const char* data, std::size_t size) {
    const ByteTag d;
    const auto n = Lanes(d);
    std::size_t i = 0;
    for (; i + n <= size; i += n) {
        if (AnyMask(d, HexMask(d, LoadBytes(d, data, i)))) return true;
    }
    for (; i < size; ++i) {
        const auto c = static_cast<unsigned char>(data[i]);
        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))
            return true;
    }
    return false;
}

bool HasAlphaOrNonAsciiKernel(const char* data, std::size_t size) {
    const ByteTag d;
    const auto n = Lanes(d);
    std::size_t i = 0;
    for (; i + n <= size; i += n) {
        const auto v = LoadBytes(d, data, i);
        if (AnyMask(d, Or(AlphaMask(d, v), NonAsciiMask(d, v)))) return true;
    }
    for (; i < size; ++i) {
        const auto c = static_cast<unsigned char>(data[i]);
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= 0x80) return true;
    }
    return false;
}

std::size_t CountAsciiDigitsKernel(const char* data, std::size_t size) {
    const ByteTag d;
    const auto n = Lanes(d);
    std::size_t count = 0;
    std::size_t i = 0;
    for (; i + n <= size; i += n) {
        count += CountTrue(d, DigitMask(d, LoadBytes(d, data, i)));
    }
    for (; i < size; ++i) {
        const auto c = static_cast<unsigned char>(data[i]);
        count += c >= '0' && c <= '9';
    }
    return count;
}

bool HasDigitRunKernel(const char* data, std::size_t size, std::size_t minimum) {
    if (minimum == 0) return HasAsciiDigitKernel(data, size);
    const ByteTag d;
    const auto n = Lanes(d);
    const uint64_t full = n == 64 ? ~uint64_t{0} : ((uint64_t{1} << n) - 1);
    std::size_t run = 0;
    std::size_t i = 0;
    for (; i + n <= size; i += n) {
        const auto mask = DigitMask(d, LoadBytes(d, data, i));
        uint64_t bits = MaskBits(d, mask) & full;
        if (bits == full) {
            run += n;
            if (run >= minimum) return true;
            continue;
        }
        const auto prefix = static_cast<unsigned>(std::countr_zero(~bits));
        run += prefix;
        if (run >= minimum) return true;
        // A run inside this vector only ends before the vector boundary.
        uint64_t t = bits;
        for (std::size_t k = 1; k < minimum && t; ++k) t &= t << 1;
        if (t) return true;
        if (bits == 0) {
            run = 0;
            continue;
        }
        const auto inverted = (~bits) & full;
        const auto highest_zero =
            63 - static_cast<unsigned>(std::countl_zero(inverted));
        run = (n - 1) - highest_zero;
    }
    for (; i < size; ++i) {
        const auto c = static_cast<unsigned char>(data[i]);
        if (c >= '0' && c <= '9') {
            if (++run >= minimum) return true;
        } else {
            run = 0;
        }
    }
    return false;
}

bool HasAsciiAlphaRunKernel(const char* data, std::size_t size, std::size_t minimum) {
    if (minimum == 0) return HasAsciiAlphaKernel(data, size);
    const ByteTag d;
    const auto n = Lanes(d);
    const uint64_t full = n == 64 ? ~uint64_t{0} : ((uint64_t{1} << n) - 1);
    std::size_t run = 0;
    std::size_t i = 0;
    for (; i + n <= size; i += n) {
        const auto mask = AlphaMask(d, LoadBytes(d, data, i));
        uint64_t bits = MaskBits(d, mask) & full;
        if (bits == full) {
            run += n;
            if (run >= minimum) return true;
            continue;
        }
        const auto prefix = static_cast<unsigned>(std::countr_zero(~bits));
        run += prefix;
        if (run >= minimum) return true;
        uint64_t t = bits;
        for (std::size_t k = 1; k < minimum && t; ++k) t &= t << 1;
        if (t) return true;
        if (bits == 0) {
            run = 0;
            continue;
        }
        const auto inverted = (~bits) & full;
        const auto highest_zero =
            63 - static_cast<unsigned>(std::countl_zero(inverted));
        run = (n - 1) - highest_zero;
    }
    for (; i < size; ++i) {
        const auto c = static_cast<unsigned char>(data[i]);
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
            if (++run >= minimum) return true;
        } else {
            run = 0;
        }
    }
    return false;
}

bool HasAsciiAlnumRunKernel(const char* data, std::size_t size, std::size_t minimum) {
    if (minimum == 0) return HasAsciiAlphaKernel(data, size) || HasAsciiDigitKernel(data, size);
    const ByteTag d;
    const auto n = Lanes(d);
    const uint64_t full = n == 64 ? ~uint64_t{0} : ((uint64_t{1} << n) - 1);
    std::size_t run = 0;
    std::size_t i = 0;
    for (; i + n <= size; i += n) {
        const auto mask = AlnumMask(d, LoadBytes(d, data, i));
        uint64_t bits = MaskBits(d, mask) & full;
        if (bits == full) {
            run += n;
            if (run >= minimum) return true;
            continue;
        }
        const auto prefix = static_cast<unsigned>(std::countr_zero(~bits));
        run += prefix;
        if (run >= minimum) return true;
        uint64_t t = bits;
        for (std::size_t k = 1; k < minimum && t; ++k) t &= t << 1;
        if (t) return true;
        if (bits == 0) {
            run = 0;
            continue;
        }
        const auto inverted = (~bits) & full;
        const auto highest_zero =
            63 - static_cast<unsigned>(std::countl_zero(inverted));
        run = (n - 1) - highest_zero;
    }
    for (; i < size; ++i) {
        const auto c = static_cast<unsigned char>(data[i]);
        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
            if (++run >= minimum) return true;
        } else {
            run = 0;
        }
    }
    return false;
}

template <class MaskFn, class ScalarFn>
std::size_t FindMaskKernel(const char* data, std::size_t size, std::size_t from,
                           MaskFn mask_fn, ScalarFn scalar_fn) {
    if (from >= size) return std::string_view::npos;
    const ByteTag d;
    const auto n = Lanes(d);
    std::size_t i = from;
    for (; i + n <= size; i += n) {
        const auto mask = mask_fn(d, LoadBytes(d, data, i));
        if (AnyMask(d, mask)) {
            const auto bits = MaskBits(d, mask);
            return i + static_cast<std::size_t>(std::countr_zero(bits));
        }
    }
    for (; i < size; ++i) {
        if (scalar_fn(static_cast<unsigned char>(data[i]))) return i;
    }
    return std::string_view::npos;
}

std::size_t FindAsciiDigitKernel(const char* data, std::size_t size, std::size_t from) {
    return FindMaskKernel(
        data, size, from,
        [](ByteTag d, ByteVec v) { return DigitMask(d, v); },
        [](unsigned char c) { return c >= '0' && c <= '9'; });
}

std::size_t FindAsciiHexKernel(const char* data, std::size_t size, std::size_t from) {
    return FindMaskKernel(
        data, size, from,
        [](ByteTag d, ByteVec v) { return HexMask(d, v); },
        [](unsigned char c) {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                   (c >= 'A' && c <= 'F');
        });
}

std::size_t FindAsciiAnyKernel(const char* data, std::size_t size, std::size_t from,
                               const char* bytes, std::size_t count) {
    if (count == 0) return std::string_view::npos;
    if (from >= size) return std::string_view::npos;
    const ByteTag d;
    const auto n = Lanes(d);
    std::size_t i = from;
    for (; i + n <= size; i += n) {
        const auto v = LoadBytes(d, data, i);
        auto mask = Eq(v, Set(d, static_cast<uint8_t>(bytes[0])));
        for (std::size_t k = 1; k < count; ++k)
            mask = Or(mask, Eq(v, Set(d, static_cast<uint8_t>(bytes[k]))));
        if (AnyMask(d, mask)) {
            const auto bits = MaskBits(d, mask);
            return i + static_cast<std::size_t>(std::countr_zero(bits));
        }
    }
    for (; i < size; ++i) {
        for (std::size_t k = 0; k < count; ++k)
            if (data[i] == bytes[k]) return i;
    }
    return std::string_view::npos;
}

bool ValidPersonValueCharsKernel(const char* data, std::size_t size) {
    const ByteTag d;
    const auto n = Lanes(d);
    const auto space = Set(d, uint8_t{' '});
    const auto apostrophe = Set(d, uint8_t{'\''});
    const auto hyphen = Set(d, uint8_t{'-'});
    const auto period = Set(d, uint8_t{'.'});
    const auto backtick = Set(d, uint8_t{'`'});
    std::size_t i = 0;
    for (; i + n <= size; i += n) {
        const auto v = LoadBytes(d, data, i);
        auto ok = Or(AlphaMask(d, v), NonAsciiMask(d, v));
        ok = Or(ok, Eq(v, space));
        ok = Or(ok, Eq(v, apostrophe));
        ok = Or(ok, Eq(v, hyphen));
        ok = Or(ok, Eq(v, period));
        ok = Or(ok, Eq(v, backtick));
        if (!AllTrue(d, ok)) return false;
    }
    for (; i < size; ++i) {
        const auto c = static_cast<unsigned char>(data[i]);
        if (c >= 0x80) continue;
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            c == ' ' || c == '\'' || c == '-' || c == '.' || c == '`') continue;
        return false;
    }
    return true;
}

bool AsciiLowerInplaceKernel(char* data, std::size_t size) {
    const ByteTag d;
    const auto n = Lanes(d);
    bool non_ascii = false;
    const auto high = Set(d, uint8_t{0x80});
    const auto upper_bound = Set(d, uint8_t{32});
    std::size_t i = 0;
    for (; i + n <= size; i += n) {
        const auto v = LoadBytes(d, data, i);
        non_ascii = non_ascii || AnyMask(d, Ne(And(v, high), Zero(d)));
        const auto upper = And(Ge(v, Set(d, uint8_t{'A'})), Le(v, Set(d, uint8_t{'Z'})));
        const auto lowered = IfThenElse(upper, Add(v, upper_bound), v);
        StoreU(lowered, d, reinterpret_cast<uint8_t*>(data) + i);
    }
    for (; i < size; ++i) {
        const auto c = static_cast<unsigned char>(data[i]);
        if (c >= 0x80) non_ascii = true;
        else if (c >= 'A' && c <= 'Z') data[i] = static_cast<char>(c - 'A' + 'a');
    }
    return non_ascii;
}

simd::UnicodeViewFlags UnicodeViewFlagsKernel(const char* data, std::size_t size) {
    simd::UnicodeViewFlags flags;
    if (size == 0) return flags;
    if (static_cast<unsigned char>(data[0]) >= 0x80) {
        flags.has_non_ascii = true;
        return flags;
    }
    const ByteTag d;
    const auto n = Lanes(d);
    const auto space = Set(d, uint8_t{' '});
    std::size_t i = 1;
    for (; i + n < size; i += n) {
        const auto prev = LoadBytes(d, data, i - 1);
        const auto cur = LoadBytes(d, data, i);
        const auto next = LoadBytes(d, data, i + 1);
        if (AnyMask(d, Ge(cur, Set(d, uint8_t{0x80})))) {
            flags.has_non_ascii = true;
            return flags;
        }
        const auto split = And(Eq(cur, space), And(DigitMask(d, prev), DigitMask(d, next)));
        if (AnyMask(d, split)) flags.split_digit_run = true;
    }
    for (; i < size; ++i) {
        const auto c = static_cast<unsigned char>(data[i]);
        if (c >= 0x80) {
            flags.has_non_ascii = true;
            return flags;
        }
        if (c == ' ' && i + 1 < size) {
            const auto prev = static_cast<unsigned char>(data[i - 1]);
            const auto next = static_cast<unsigned char>(data[i + 1]);
            if (prev >= '0' && prev <= '9' && next >= '0' && next <= '9')
                flags.split_digit_run = true;
        }
    }
    return flags;
}

} // namespace HWY_NAMESPACE
} // namespace detail
} // namespace camo
HWY_AFTER_NAMESPACE();

#if HWY_ONCE
namespace camo {
namespace detail {
namespace simd {

HWY_EXPORT(HasAsciiDigitKernel);
HWY_EXPORT(HasAsciiAlphaKernel);
HWY_EXPORT(HasAsciiHexKernel);
HWY_EXPORT(HasAlphaOrNonAsciiKernel);
HWY_EXPORT(CountAsciiDigitsKernel);
HWY_EXPORT(HasDigitRunKernel);
HWY_EXPORT(HasAsciiAlphaRunKernel);
HWY_EXPORT(HasAsciiAlnumRunKernel);
HWY_EXPORT(FindAsciiDigitKernel);
HWY_EXPORT(FindAsciiHexKernel);
HWY_EXPORT(FindAsciiAnyKernel);
HWY_EXPORT(ValidPersonValueCharsKernel);
HWY_EXPORT(AsciiLowerInplaceKernel);
HWY_EXPORT(UnicodeViewFlagsKernel);

bool has_ascii_digit(std::string_view text) {
    return HWY_DYNAMIC_DISPATCH(HasAsciiDigitKernel)(text.data(), text.size());
}

bool has_ascii_alpha(std::string_view text) {
    return HWY_DYNAMIC_DISPATCH(HasAsciiAlphaKernel)(text.data(), text.size());
}

bool has_ascii_hex(std::string_view text) {
    return HWY_DYNAMIC_DISPATCH(HasAsciiHexKernel)(text.data(), text.size());
}

bool has_alpha_or_non_ascii(std::string_view text) {
    return HWY_DYNAMIC_DISPATCH(HasAlphaOrNonAsciiKernel)(text.data(), text.size());
}

std::size_t count_ascii_digits(std::string_view text) {
    return HWY_DYNAMIC_DISPATCH(CountAsciiDigitsKernel)(text.data(), text.size());
}

bool has_digit_run(std::string_view text, std::size_t minimum) {
    return HWY_DYNAMIC_DISPATCH(HasDigitRunKernel)(text.data(), text.size(), minimum);
}

bool has_ascii_alpha_run(std::string_view text, std::size_t minimum) {
    return HWY_DYNAMIC_DISPATCH(HasAsciiAlphaRunKernel)(text.data(), text.size(), minimum);
}

bool has_ascii_alnum_run(std::string_view text, std::size_t minimum) {
    return HWY_DYNAMIC_DISPATCH(HasAsciiAlnumRunKernel)(text.data(), text.size(), minimum);
}

std::size_t find_ascii_digit(std::string_view text, std::size_t from) {
    return HWY_DYNAMIC_DISPATCH(FindAsciiDigitKernel)(text.data(), text.size(), from);
}

std::size_t find_ascii_hex(std::string_view text, std::size_t from) {
    return HWY_DYNAMIC_DISPATCH(FindAsciiHexKernel)(text.data(), text.size(), from);
}

std::size_t find_ascii_any(std::string_view text, std::size_t from,
                           std::string_view bytes) {
    return HWY_DYNAMIC_DISPATCH(FindAsciiAnyKernel)(
        text.data(), text.size(), from, bytes.data(), bytes.size());
}

bool valid_person_value_chars(std::string_view text) {
    return HWY_DYNAMIC_DISPATCH(ValidPersonValueCharsKernel)(text.data(), text.size());
}

bool ascii_lower_inplace(char* data, std::size_t size) {
    return HWY_DYNAMIC_DISPATCH(AsciiLowerInplaceKernel)(data, size);
}

UnicodeViewFlags unicode_view_flags(std::string_view text) {
    return HWY_DYNAMIC_DISPATCH(UnicodeViewFlagsKernel)(text.data(), text.size());
}

} // namespace simd
} // namespace detail
} // namespace camo
#endif // HWY_ONCE

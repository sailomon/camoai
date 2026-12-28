// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <initializer_list>
#include <iosfwd>
#include <iterator>
#include <map>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace camo {

namespace detail {
template<class Key>
constexpr bool is_json_key_v =
    !std::is_integral_v<std::decay_t<Key>> && !std::is_same_v<std::decay_t<Key>, std::nullptr_t> &&
    std::is_convertible_v<Key, std::string_view>;
} // namespace detail

class Json {
  public:
    enum class parse_event_t { object_start, object_end, array_start, array_end, key, value };
    using parser_callback_t = std::function<bool(int, parse_event_t, Json&)>;

    using object_t = std::map<std::string, Json>;
    using array_t = std::vector<Json>;
    using string_t = std::string;
    using number_integer_t = std::int64_t;
    using number_unsigned_t = std::uint64_t;
    using number_float_t = double;
    using size_type = std::size_t;

    enum class value_t {
        null,
        object,
        array,
        string,
        boolean,
        number_integer,
        number_unsigned,
        number_float,
        discarded
    };

    struct exception : std::runtime_error {
        using std::runtime_error::runtime_error;
    };
    struct parse_error : exception {
        using exception::exception;
    };
    struct type_error : exception {
        using exception::exception;
    };
    struct out_of_range : exception {
        using exception::exception;
    };

    template<bool Const>
    class basic_iterator;
    template<bool Const>
    class items_iterator;
    using iterator = basic_iterator<false>;
    using const_iterator = basic_iterator<true>;

    Json();
    Json(std::nullptr_t);
    Json(bool value);
    template<class T,
             std::enable_if_t<std::is_arithmetic_v<T> && !std::is_same_v<std::remove_cv_t<T>, bool>, int> = 0>
    Json(T value);
    Json(const char* value);
    Json(const std::string& value);
    Json(std::string&& value);
    Json(std::string_view value);
    Json(const array_t& value);
    Json(array_t&& value);
    Json(const object_t& value);
    Json(object_t&& value);
    Json(std::initializer_list<Json> init);

    template<class T, std::enable_if_t<!std::is_same_v<std::remove_cv_t<T>, Json>, int> = 0>
    Json(const std::vector<T>& values);

    template<class T, class Compare, class Alloc,
             std::enable_if_t<!std::is_same_v<std::remove_cv_t<T>, Json>, int> = 0>
    Json(const std::map<std::string, T, Compare, Alloc>& values);

    Json(const Json& other);
    Json(Json&& other) noexcept;
    Json& operator=(const Json& other);
    Json& operator=(Json&& other) noexcept;
    ~Json();

    static Json array(std::initializer_list<Json> init = {});
    static Json object(std::initializer_list<Json> init = {});

    static Json parse(std::string_view input, const parser_callback_t& callback = nullptr, bool allow_exceptions = true);
    static Json parse(std::istream& input, const parser_callback_t& callback = nullptr, bool allow_exceptions = true);
    static bool accept(std::string_view input);

    bool is_null() const;
    bool is_boolean() const;
    bool is_number() const;
    bool is_number_integer() const;
    bool is_number_unsigned() const;
    bool is_number_float() const;
    bool is_string() const;
    bool is_array() const;
    bool is_object() const;
    bool is_structured() const;
    bool is_primitive() const;
    bool is_discarded() const;
    const char* type_name() const;

    size_type size() const;
    bool empty() const;
    Json& front();
    const Json& front() const;
    Json& back();
    const Json& back() const;
    void clear();
    void push_back(const Json& value);
    void push_back(Json&& value);
    template<class InputIt>
    void insert(iterator pos, InputIt first, InputIt last);
    void update(const Json& base, bool merge_objects = false);

    explicit operator bool() const;
    friend std::ostream& operator<<(std::ostream& out, const Json& value);

    template<class Key, std::enable_if_t<detail::is_json_key_v<Key>, int> = 0>
    Json& operator[](Key&& key) {
        return operator[](std::string_view(key));
    }
    template<class Key, std::enable_if_t<detail::is_json_key_v<Key>, int> = 0>
    const Json& operator[](Key&& key) const {
        return operator[](std::string_view(key));
    }
    Json& operator[](std::string_view key);
    const Json& operator[](std::string_view key) const;
    Json& operator[](size_type index);
    const Json& operator[](size_type index) const;

    Json& at(std::string_view key);
    const Json& at(std::string_view key) const;
    Json& at(size_type index);
    const Json& at(size_type index) const;

    iterator find(std::string_view key);
    const_iterator find(std::string_view key) const;
    bool contains(std::string_view key) const;
    size_type count(std::string_view key) const;
    size_type erase(std::string_view key);

    template<class ValueType>
    auto value(std::string_view key, ValueType&& default_value) const;

    template<class T>
    T get() const;

    template<class T>
    T& get_ref();
    template<class T>
    const T& get_ref() const;

    iterator begin();
    iterator end();
    const_iterator begin() const;
    const_iterator end() const;

    class items_proxy {
      public:
        explicit items_proxy(Json* owner) : owner_(owner) {}
        items_iterator<false> begin();
        items_iterator<false> end();
        items_iterator<true> begin() const;
        items_iterator<true> end() const;

      private:
        Json* owner_;
    };
    class const_items_proxy {
      public:
        explicit const_items_proxy(const Json* owner) : owner_(owner) {}
        items_iterator<true> begin() const;
        items_iterator<true> end() const;

      private:
        const Json* owner_;
    };
    items_proxy items() { return items_proxy(this); }
    const_items_proxy items() const { return const_items_proxy(this); }

    std::string dump(int indent = -1, char indent_char = ' ', bool ensure_ascii = false) const;

    friend bool operator==(const Json& lhs, const Json& rhs);
    friend bool operator!=(const Json& lhs, const Json& rhs) { return !(lhs == rhs); }
    friend bool operator<(const Json& lhs, const Json& rhs);
    friend bool operator<=(const Json& lhs, const Json& rhs) { return !(rhs < lhs); }
    friend bool operator>(const Json& lhs, const Json& rhs) { return rhs < lhs; }
    friend bool operator>=(const Json& lhs, const Json& rhs) { return !(lhs < rhs); }

    using storage_t = std::variant<std::monostate, bool, number_integer_t, number_unsigned_t,
                                   number_float_t, string_t, array_t, object_t>;
    storage_t data_;
    bool discarded_ = false;

    static Json discarded_value();
    static int compare_numbers(const Json& lhs, const Json& rhs);

    template<bool Const>
    friend class basic_iterator;
    template<bool Const>
    friend class items_iterator;
    template<bool Const>
    friend class detail_items_value;
};

namespace detail {
template<bool Const>
class items_value {
  public:
    using JsonType = std::conditional_t<Const, const Json, Json>;
    using JsonRef = std::conditional_t<Const, const Json&, Json&>;
    using object_iterator = std::conditional_t<Const, Json::object_t::const_iterator, Json::object_t::iterator>;
    using array_iterator = std::conditional_t<Const, Json::array_t::const_iterator, Json::array_t::iterator>;

    items_value() = default;
    items_value(JsonType* owner, bool is_object, std::size_t index,
                object_iterator obj_it, array_iterator arr_it)
        : owner_(owner), is_object_(is_object), index_(index), obj_it_(obj_it), arr_it_(arr_it),
          key_cache_(is_object ? std::string() : std::to_string(index)) {}

    const std::string& key() const {
        if (is_object_) return obj_it_->first;
        return key_cache_;
    }
    JsonRef value() const {
        if (is_object_) return obj_it_->second;
        return *arr_it_;
    }
    template<std::size_t I>
    decltype(auto) get() const {
        if constexpr (I == 0) return key();
        else return value();
    }

    JsonType* owner_;
    bool is_object_;
    std::size_t index_;
    object_iterator obj_it_;
    array_iterator arr_it_;
    std::string key_cache_;
};
} // namespace detail

template<bool Const>
class Json::basic_iterator {
  public:
    using JsonType = std::conditional_t<Const, const Json, Json>;
    using JsonRef = std::conditional_t<Const, const Json&, Json&>;
    using object_iterator = std::conditional_t<Const, object_t::const_iterator, object_t::iterator>;
    using array_iterator = std::conditional_t<Const, array_t::const_iterator, array_t::iterator>;
    using value_type = Json;
    using reference = JsonRef;
    using pointer = JsonType*;
    using difference_type = std::ptrdiff_t;
    using iterator_category = std::bidirectional_iterator_tag;

    basic_iterator() = default;
    basic_iterator(JsonType* owner, bool is_object, object_iterator obj_it, array_iterator arr_it,
                   std::size_t index = 0)
        : owner_(owner), is_object_(is_object), obj_it_(obj_it), arr_it_(arr_it), index_(index),
          key_cache_(is_object ? std::string() : std::to_string(index)) {}

    JsonRef operator*() const {
        if (is_object_) return obj_it_->second;
        return *arr_it_;
    }
    pointer operator->() const { return &operator*(); }
    JsonRef value() const { return operator*(); }
    const std::string& key() const {
        if (is_object_) return obj_it_->first;
        return key_cache_;
    }
    basic_iterator& operator++() {
        if (is_object_) ++obj_it_;
        else {
            ++arr_it_;
            ++index_;
            key_cache_ = std::to_string(index_);
        }
        return *this;
    }
    basic_iterator operator++(int) {
        auto copy = *this;
        ++(*this);
        return copy;
    }
    basic_iterator& operator--() {
        if (is_object_) --obj_it_;
        else {
            --arr_it_;
            --index_;
            key_cache_ = std::to_string(index_);
        }
        return *this;
    }
    basic_iterator operator--(int) {
        auto copy = *this;
        --(*this);
        return copy;
    }
    bool operator==(const basic_iterator& other) const {
        if (owner_ != other.owner_) return false;
        if (!owner_) return true;
        if (is_object_ != other.is_object_) return false;
        if (is_object_) return obj_it_ == other.obj_it_;
        return arr_it_ == other.arr_it_;
    }
    bool operator!=(const basic_iterator& other) const { return !(*this == other); }

    JsonType* owner_ = nullptr;
    bool is_object_ = false;
    object_iterator obj_it_{};
    array_iterator arr_it_{};
    std::size_t index_ = 0;
    std::string key_cache_;
    friend class Json;
};

template<class InputIt>
void Json::insert(iterator pos, InputIt first, InputIt last) {
    if (!is_array()) throw type_error("cannot use insert() with " + std::string(type_name()));
    auto& arr = std::get<array_t>(data_);
    if (pos.owner_ != this || pos.is_object_) throw type_error("invalid iterator");
    arr.insert(arr.begin() + static_cast<std::ptrdiff_t>(pos.index_), first, last);
}

template<bool Const>
class Json::items_iterator {
  public:
    using JsonType = std::conditional_t<Const, const Json, Json>;
    using value_type = detail::items_value<Const>;
    using reference = const value_type&;
    using pointer = const value_type*;
    using difference_type = std::ptrdiff_t;
    using iterator_category = std::input_iterator_tag;
    using object_iterator = std::conditional_t<Const, object_t::const_iterator, object_t::iterator>;
    using array_iterator = std::conditional_t<Const, array_t::const_iterator, array_t::iterator>;

    items_iterator() = default;
    items_iterator(JsonType* owner, bool is_object, object_iterator obj_it, array_iterator arr_it,
                   std::size_t index = 0)
        : owner_(owner), is_object_(is_object), obj_it_(obj_it), arr_it_(arr_it), index_(index) {
        update_value();
    }

    const value_type& operator*() const { return current_; }
    const value_type* operator->() const { return &current_; }
    items_iterator& operator++() {
        if (is_object_) ++obj_it_;
        else {
            ++arr_it_;
            ++index_;
        }
        update_value();
        return *this;
    }
    items_iterator operator++(int) {
        auto copy = *this;
        ++(*this);
        return copy;
    }
    bool operator==(const items_iterator& other) const {
        if (owner_ != other.owner_) return false;
        if (!owner_) return true;
        if (is_object_ != other.is_object_) return false;
        if (is_object_) return obj_it_ == other.obj_it_;
        return arr_it_ == other.arr_it_;
    }
    bool operator!=(const items_iterator& other) const { return !(*this == other); }

    void update_value() {
        current_ = value_type(owner_, is_object_, index_, obj_it_, arr_it_);
    }

    JsonType* owner_ = nullptr;
    bool is_object_ = false;
    object_iterator obj_it_{};
    array_iterator arr_it_{};
    std::size_t index_ = 0;
    value_type current_{nullptr, false, 0, object_iterator{}, array_iterator{}};
};

namespace detail {
template<std::size_t I, bool Const>
decltype(auto) get(const items_value<Const>& value) {
    return value.template get<I>();
}
} // namespace detail

inline Json::items_iterator<false> Json::items_proxy::begin() {
    if (!owner_) return {};
    if (owner_->is_object())
        return items_iterator<false>(owner_, true, std::get<object_t>(owner_->data_).begin(), {}, 0);
    if (owner_->is_array())
        return items_iterator<false>(owner_, false, {}, std::get<array_t>(owner_->data_).begin(), 0);
    return items_iterator<false>(owner_, false, {}, {}, 0);
}
inline Json::items_iterator<false> Json::items_proxy::end() {
    if (!owner_) return {};
    if (owner_->is_object())
        return items_iterator<false>(owner_, true, std::get<object_t>(owner_->data_).end(), {}, 0);
    if (owner_->is_array())
        return items_iterator<false>(owner_, false, {}, std::get<array_t>(owner_->data_).end(), 0);
    return items_iterator<false>(owner_, false, {}, {}, 0);
}
inline Json::items_iterator<true> Json::items_proxy::begin() const {
    if (!owner_) return {};
    if (owner_->is_object())
        return items_iterator<true>(owner_, true, std::get<object_t>(owner_->data_).begin(), {}, 0);
    if (owner_->is_array())
        return items_iterator<true>(owner_, false, {}, std::get<array_t>(owner_->data_).begin(), 0);
    return items_iterator<true>(owner_, false, {}, {}, 0);
}
inline Json::items_iterator<true> Json::items_proxy::end() const {
    if (!owner_) return {};
    if (owner_->is_object())
        return items_iterator<true>(owner_, true, std::get<object_t>(owner_->data_).end(), {}, 0);
    if (owner_->is_array())
        return items_iterator<true>(owner_, false, {}, std::get<array_t>(owner_->data_).end(), 0);
    return items_iterator<true>(owner_, false, {}, {}, 0);
}
inline Json::items_iterator<true> Json::const_items_proxy::begin() const {
    if (!owner_) return {};
    if (owner_->is_object())
        return items_iterator<true>(owner_, true, std::get<object_t>(owner_->data_).begin(), {}, 0);
    if (owner_->is_array())
        return items_iterator<true>(owner_, false, {}, std::get<array_t>(owner_->data_).begin(), 0);
    return items_iterator<true>(owner_, false, {}, {}, 0);
}
inline Json::items_iterator<true> Json::const_items_proxy::end() const {
    if (!owner_) return {};
    if (owner_->is_object())
        return items_iterator<true>(owner_, true, std::get<object_t>(owner_->data_).end(), {}, 0);
    if (owner_->is_array())
        return items_iterator<true>(owner_, false, {}, std::get<array_t>(owner_->data_).end(), 0);
    return items_iterator<true>(owner_, false, {}, {}, 0);
}

template<class T, std::enable_if_t<std::is_arithmetic_v<T> && !std::is_same_v<std::remove_cv_t<T>, bool>, int>>
Json::Json(T value) {
    if constexpr (std::is_floating_point_v<T>) data_ = static_cast<number_float_t>(value);
    else if constexpr (std::is_signed_v<T>) data_ = static_cast<number_integer_t>(value);
    else data_ = static_cast<number_unsigned_t>(value);
}

template<class T, std::enable_if_t<!std::is_same_v<std::remove_cv_t<T>, Json>, int>>
Json::Json(const std::vector<T>& values) : data_(array_t{}) {
    auto& out = std::get<array_t>(data_);
    out.reserve(values.size());
    for (const auto& value : values) out.emplace_back(value);
}

template<class T, class Compare, class Alloc,
         std::enable_if_t<!std::is_same_v<std::remove_cv_t<T>, Json>, int>>
Json::Json(const std::map<std::string, T, Compare, Alloc>& values) : data_(object_t{}) {
    auto& out = std::get<object_t>(data_);
    for (const auto& [key, value] : values) out.emplace(key, Json(value));
}

template<class ValueType>
auto Json::value(std::string_view key, ValueType&& default_value) const {
    using Raw = std::remove_cv_t<std::remove_reference_t<ValueType>>;
    if constexpr (std::is_convertible_v<ValueType, const char*>) {
        using R = std::string;
        if (contains(key)) return at(key).get<R>();
        return R(default_value);
    } else {
        using R = std::decay_t<ValueType>;
        if (contains(key)) return at(key).get<R>();
        return R(std::forward<ValueType>(default_value));
    }
}

template<class T>
T Json::get() const {
    if constexpr (std::is_same_v<T, Json>) {
        return *this;
    } else if constexpr (std::is_same_v<T, std::string>) {
        if (!is_string()) throw type_error("type must be string");
        return std::get<string_t>(data_);
    } else if constexpr (std::is_same_v<T, std::string_view>) {
        if (!is_string()) throw type_error("type must be string");
        return std::string_view(std::get<string_t>(data_));
    } else if constexpr (std::is_same_v<T, bool>) {
        if (!is_boolean()) throw type_error("type must be boolean");
        return std::get<bool>(data_);
    } else if constexpr (std::is_integral_v<T> && !std::is_same_v<T, bool>) {
        if (std::holds_alternative<number_integer_t>(data_))
            return static_cast<T>(std::get<number_integer_t>(data_));
        if (std::holds_alternative<number_unsigned_t>(data_))
            return static_cast<T>(std::get<number_unsigned_t>(data_));
        if (std::holds_alternative<number_float_t>(data_))
            return static_cast<T>(std::get<number_float_t>(data_));
        throw type_error("type must be number");
    } else if constexpr (std::is_floating_point_v<T>) {
        if (!is_number()) throw type_error("type must be number");
        if (std::holds_alternative<number_float_t>(data_))
            return static_cast<T>(std::get<number_float_t>(data_));
        if (std::holds_alternative<number_integer_t>(data_))
            return static_cast<T>(std::get<number_integer_t>(data_));
        return static_cast<T>(std::get<number_unsigned_t>(data_));
    } else if constexpr (std::is_same_v<T, std::vector<std::string>>) {
        if (!is_array()) throw type_error("type must be array");
        std::vector<std::string> out;
        const auto& arr = std::get<array_t>(data_);
        out.reserve(arr.size());
        for (const auto& item : arr) out.push_back(item.get<std::string>());
        return out;
    } else if constexpr (std::is_same_v<T, array_t>) {
        if (!is_array()) throw type_error("type must be array");
        return std::get<array_t>(data_);
    } else if constexpr (std::is_same_v<T, object_t>) {
        if (!is_object()) throw type_error("type must be object");
        return std::get<object_t>(data_);
    } else {
        static_assert(sizeof(T) == 0, "unsupported Json::get type");
    }
}

template<class T>
T& Json::get_ref() {
    using U = std::remove_cv_t<std::remove_reference_t<T>>;
    if constexpr (std::is_same_v<U, string_t>) {
        if (!is_string()) throw type_error("type must be string");
        return std::get<string_t>(data_);
    } else if constexpr (std::is_same_v<U, array_t>) {
        if (!is_array()) throw type_error("type must be array");
        return std::get<array_t>(data_);
    } else if constexpr (std::is_same_v<U, object_t>) {
        if (!is_object()) throw type_error("type must be object");
        return std::get<object_t>(data_);
    } else {
        static_assert(sizeof(T) == 0, "unsupported Json::get_ref type");
    }
}

template<class T>
const T& Json::get_ref() const {
    using U = std::remove_cv_t<std::remove_reference_t<T>>;
    if constexpr (std::is_same_v<U, string_t>) {
        if (!is_string()) throw type_error("type must be string");
        return std::get<string_t>(data_);
    } else if constexpr (std::is_same_v<U, array_t>) {
        if (!is_array()) throw type_error("type must be array");
        return std::get<array_t>(data_);
    } else if constexpr (std::is_same_v<U, object_t>) {
        if (!is_object()) throw type_error("type must be object");
        return std::get<object_t>(data_);
    } else {
        static_assert(sizeof(T) == 0, "unsupported Json::get_ref type");
    }
}

} // namespace camo

namespace std {
template<bool Const>
struct tuple_size<camo::detail::items_value<Const>> : integral_constant<size_t, 2> {};
template<bool Const>
struct tuple_element<0, camo::detail::items_value<Const>> {
    using type = const std::string&;
};
template<bool Const>
struct tuple_element<1, camo::detail::items_value<Const>> {
    using type = conditional_t<Const, const camo::Json&, camo::Json&>;
};
} // namespace std

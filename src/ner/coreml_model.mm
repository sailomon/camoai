// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#import <CoreML/CoreML.h>
#import <Foundation/Foundation.h>
#import <TargetConditionals.h>
#import <dispatch/dispatch.h>

#include "ner/coreml_model.hpp"

#include <CommonCrypto/CommonDigest.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fstream>
#include <algorithm>
#include <cerrno>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string_view>
#include <utility>

namespace camo::detail {

namespace {

std::string error_text(NSError* error, std::string_view fallback) {
    if (!error) return std::string(fallback);
    const char* text = error.localizedDescription.UTF8String;
    return text && *text ? std::string(text) : std::string(fallback);
}

#ifdef CAMOAI_TEST_COREML_FAILURE_INJECTION
bool inject_predict_failure(std::string& error) {
    const char* raw = std::getenv("CAMOAI_TEST_COREML_FAIL_PREDICT");
    static std::mutex hook_mutex;
    static std::string mode;
    static std::size_t remaining = 0;
    static bool always = false;
    std::lock_guard lock(hook_mutex);
    if (!raw || !*raw) {
        mode.clear();
        remaining = 0;
        always = false;
        return false;
    }
    const std::string value(raw);
    if (value != mode) {
        mode = value;
        remaining = 0;
        always = value == "always";
        if (!always) {
            errno = 0;
            char* end = nullptr;
            const unsigned long long count = std::strtoull(value.c_str(), &end, 10);
            if (errno == 0 && end && *end == '\0' && count > 0)
                remaining = static_cast<std::size_t>(count);
        }
    }
    if (!always && remaining == 0) return false;
    if (!always) --remaining;
    error = "injected Core ML prediction failure (CAMOAI_TEST_COREML_FAIL_PREDICT)";
    return true;
}
#endif

namespace fs = std::filesystem;

// Frame names and contents separately so traversal order and file boundaries
// cannot alias different packages. Leave symlinked packages to Core ML.
std::string tree_digest(const fs::path& root) {
    if (!fs::is_directory(fs::symlink_status(root))) return {};
    std::vector<fs::path> files;
    for (const auto& entry : fs::recursive_directory_iterator(root)) {
        const auto status = entry.symlink_status();
        if (fs::is_directory(status)) continue;
        if (!fs::is_regular_file(status)) return {};
        files.push_back(entry.path());
    }
    if (files.empty()) return {};
    std::sort(files.begin(), files.end());
    CC_SHA256_CTX hash;
    CC_SHA256_Init(&hash);
    std::vector<char> buffer(256 * 1024);
    for (const auto& file : files) {
        const auto name = file.lexically_relative(root).string();
        const auto size = fs::file_size(file);
        CC_SHA256_Update(&hash, name.c_str(), static_cast<CC_LONG>(name.size() + 1));
        CC_SHA256_Update(&hash, &size, sizeof(size));
        std::ifstream input(file, std::ios::binary);
        std::uintmax_t bytes = 0;
        while (input.read(buffer.data(), buffer.size()) || input.gcount()) {
            CC_SHA256_Update(&hash, buffer.data(), static_cast<CC_LONG>(input.gcount()));
            bytes += input.gcount();
        }
        if (!input.eof() || input.bad() || bytes != size) return {};
    }
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Final(digest, &hash);
    constexpr char hex[] = "0123456789abcdef";
    std::string result;
    for (auto byte : digest) {
        result += hex[byte >> 4];
        result += hex[byte & 15];
    }
    return result;
}

bool private_directory(const fs::path& path) {
    if (::mkdir(path.c_str(), 0700) && errno != EEXIST) return false;
    struct stat st{};
    return ::lstat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode) &&
           st.st_uid == geteuid() && (st.st_mode & 077) == 0;
}

// One directory lock per package and OS version. Cache errors are always
// recoverable via the original temporary compilation path.
struct CompilationCache {
    int fd = -1;
    fs::path directory;
    fs::path published;
    std::string key;

    ~CompilationCache() { if (fd >= 0) ::close(fd); }

    NSURL* lookup(const fs::path& package) try {
        NSURL* base = [[NSFileManager defaultManager] URLsForDirectory:NSCachesDirectory
                                                           inDomains:NSUserDomainMask].firstObject;
        if (!base.fileSystemRepresentation) return nil;
        auto root = fs::path(base.fileSystemRepresentation) / "camoai-coreml-v1";
#ifdef CAMOAI_TEST_COREML_FAILURE_INJECTION
        if (const char* test_root = std::getenv("CAMOAI_TEST_COREML_CACHE")) root = test_root;
#endif
        if (!private_directory(root)) return nil;
        key = tree_digest(package);
        if (key.empty()) return nil;
        const auto version = NSProcessInfo.processInfo.operatingSystemVersion;
        auto dir = root / (std::to_string(version.majorVersion) + "." +
                           std::to_string(version.minorVersion) + "." +
                           std::to_string(version.patchVersion) + "-" + key);
        if (!private_directory(dir)) return nil;
        fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0 || ::flock(fd, LOCK_EX)) return nil;
        directory = dir;
        for (const auto& entry : fs::directory_iterator(dir)) {
            const auto& path = entry.path();
            if (path.extension() != ".mlmodelc" || path.stem().string().size() != 64) continue;
            if (tree_digest(path) == path.stem().string())
                return [NSURL fileURLWithFileSystemRepresentation:path.c_str() isDirectory:YES relativeToURL:nil];
        }
        return nil;
    } catch (const fs::filesystem_error&) { return nil; }

    void publish(const fs::path& package, const fs::path& compiled) try {
        if (directory.empty() || compiled.empty() || tree_digest(package) != key) return;
        const auto digest = tree_digest(compiled);
        if (digest.empty()) return;
        const auto target = directory / (digest + ".mlmodelc");
        const auto stage = directory / "pending";
        fs::remove_all(stage);
        std::error_code ec;
        fs::copy(compiled, stage, fs::copy_options::recursive, ec);
        if (!ec) {
            fs::remove_all(target, ec);
            if (!ec) fs::rename(stage, target, ec);
        }
        if (ec) fs::remove_all(stage, ec);
        else published = target;
    } catch (const fs::filesystem_error&) {}
};

float half_to_float(uint16_t bits) {
    const uint32_t sign = static_cast<uint32_t>(bits & 0x8000u) << 16;
    const uint32_t exponent = (bits >> 10) & 0x1fu;
    const uint32_t mantissa = bits & 0x3ffu;
    uint32_t value = 0;
    if (exponent == 0) {
        if (mantissa == 0) {
            value = sign;
        } else {
            uint32_t m = mantissa;
            int shift = 0;
            while ((m & 0x400u) == 0) {
                m <<= 1;
                ++shift;
            }
            value = sign | ((127u - 14u - shift) << 23) | ((m & 0x3ffu) << 13);
        }
    } else if (exponent == 0x1fu) {
        value = sign | 0x7f800000u | (mantissa << 13);
    } else {
        value = sign | ((exponent + (127u - 15u)) << 23) | (mantissa << 13);
    }
    float result = 0;
    std::memcpy(&result, &value, sizeof(result));
    return result;
}

bool read_shape(MLMultiArrayConstraint* constraint, std::vector<int64_t>& shape,
                MLMultiArrayDataType& data_type, std::string& error) {
    if (!constraint) {
        error = "NER Core ML feature is not a multi-array";
        return false;
    }
    data_type = constraint.dataType;
    for (NSNumber* value in constraint.shape) {
        shape.push_back(value.longLongValue);
    }
    return true;
}

bool check_input(MLFeatureDescription* description, const char* name,
                 std::size_t expected_tokens, MLMultiArrayDataType& data_type,
                 std::string& error) {
    if (description.type != MLFeatureTypeMultiArray) {
        error = std::string("NER Core ML input ") + name + " is not a multi-array";
        return false;
    }
    std::vector<int64_t> shape;
    if (!read_shape(description.multiArrayConstraint, shape, data_type, error)) {
        error = std::string("NER Core ML input ") + name + ": " + error;
        return false;
    }
    if (shape.size() != 2 || shape[0] != 1 ||
        shape[1] != static_cast<int64_t>(expected_tokens)) {
        error = std::string("NER Core ML input ") + name +
            " must have fixed shape [1," + std::to_string(expected_tokens) + "]";
        return false;
    }
    if (data_type != MLMultiArrayDataTypeInt32) {
        error = std::string("NER Core ML input ") + name + " must use int32 values";
        return false;
    }
    return true;
}

} // namespace

struct CoreMlModel::Impl {
    __strong MLModel* model = nil;
    __strong MLMultiArray* ids = nil;
    __strong MLMultiArray* mask = nil;
    __strong MLMultiArray* types = nil;
    bool has_mask = false;
    bool has_types = false;
    std::size_t sequence = 0;
    std::size_t labels = 0;
    std::filesystem::path compiled_temp;
    std::mutex mutex;

    ~Impl() {
        if (!compiled_temp.empty()) {
            std::error_code ignored;
            std::filesystem::remove_all(compiled_temp, ignored);
        }
    }
};

CoreMlModel::CoreMlModel(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
CoreMlModel::~CoreMlModel() = default;

std::unique_ptr<CoreMlModel> CoreMlModel::load(const std::filesystem::path& path,
                                               bool prefer_ane,
                                               std::size_t expected_tokens,
                                               std::size_t expected_labels,
                                               bool& used_ane,
                                               CoreMlError& error_kind,
                                               std::string& error) {
    used_ane = false;
    error_kind = CoreMlError::unavailable;
    error.clear();

    const std::string path_string = path.string();
    NSString* ns_path = [NSString stringWithUTF8String:path_string.c_str()];
    if (!ns_path) {
        error = "Invalid NER Core ML model path";
        return nullptr;
    }
    if (@available(macOS 12.3, *)) {
    } else {
        error = "NER Core ML requires macOS 12.3 or newer";
        return nullptr;
    }
    NSURL* model_url = [NSURL fileURLWithPath:ns_path];
    NSError* ns_error = nil;
    auto impl = std::make_unique<Impl>();

    const auto extension = path.extension().string();
    MLModelConfiguration* configuration = [[MLModelConfiguration alloc] init];
    configuration.computeUnits = MLComputeUnitsCPUOnly;
#if defined(TARGET_CPU_ARM64) && TARGET_CPU_ARM64
    if (@available(macOS 13.0, *)) {
        if (prefer_ane) configuration.computeUnits = MLComputeUnitsCPUAndNeuralEngine;
    }
#else
    (void)prefer_ane;
#endif
    CompilationCache cache;
    if (extension == ".mlpackage") {
        if (NSURL* hit = cache.lookup(path)) {
            impl->model = [MLModel modelWithContentsOfURL:hit configuration:configuration error:nil];
        }
    }
    if (extension == ".mlpackage" && !impl->model) {
        NSURL* compiled = nil;
        if (@available(macOS 13.0, *)) {
            __block NSURL* result_url = nil;
            __block NSError* result_error = nil;
            dispatch_semaphore_t done = dispatch_semaphore_create(0);
            [MLModel compileModelAtURL:model_url
                     completionHandler:^(NSURL* compiled_url, NSError* compile_error) {
                         result_url = compiled_url;
                         result_error = compile_error;
                         dispatch_semaphore_signal(done);
                     }];
            dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
            compiled = result_url;
            ns_error = result_error;
        } else {
            compiled = [MLModel compileModelAtURL:model_url error:&ns_error];
        }
        if (!compiled) {
            error = error_text(ns_error, "Cannot compile NER Core ML model");
            return nullptr;
        }
        const char* compiled_path = compiled.path.UTF8String;
        if (compiled_path) impl->compiled_temp = std::filesystem::path(compiled_path);
        model_url = compiled;
        // Load at the stable URL immediately so Core ML can reuse specialization
        // on the next launch. Keep the temporary model available for fallback.
        cache.publish(path, impl->compiled_temp);
        if (!cache.published.empty()) {
            NSURL* url = [NSURL fileURLWithFileSystemRepresentation:cache.published.c_str()
                                                        isDirectory:YES relativeToURL:nil];
            impl->model = [MLModel modelWithContentsOfURL:url configuration:configuration error:nil];
        }
    } else if (extension != ".mlmodelc" && extension != ".mlpackage") {
        error_kind = CoreMlError::incompatible;
        error = "Unsupported NER Core ML model path";
        return nullptr;
    }

    if (!impl->model) {
        impl->model = [MLModel modelWithContentsOfURL:model_url configuration:configuration error:&ns_error];
    }
    if (@available(macOS 13.0, *)) {
        used_ane = configuration.computeUnits == MLComputeUnitsCPUAndNeuralEngine;
    }
    if (!impl->model) {
        used_ane = false;
        error = error_text(ns_error, "Cannot load NER Core ML model");
        return nullptr;
    }

    MLModelDescription* description = impl->model.modelDescription;
    NSDictionary<NSString*, MLFeatureDescription*>* inputs = description.inputDescriptionsByName;
    bool has_ids = false;
    for (NSString* key in inputs) {
        MLFeatureDescription* feature = inputs[key];
        const std::string name = key.UTF8String ? key.UTF8String : "";
        if (name == "input_ids") {
            MLMultiArrayDataType type = MLMultiArrayDataTypeInt32;
            if (!check_input(feature, "input_ids", expected_tokens, type, error)) {
                error_kind = CoreMlError::incompatible;
                return nullptr;
            }
            has_ids = true;
        } else if (name == "attention_mask") {
            MLMultiArrayDataType type = MLMultiArrayDataTypeInt32;
            if (!check_input(feature, "attention_mask", expected_tokens, type, error)) {
                error_kind = CoreMlError::incompatible;
                return nullptr;
            }
            impl->has_mask = true;
        } else if (name == "token_type_ids") {
            MLMultiArrayDataType type = MLMultiArrayDataTypeInt32;
            if (!check_input(feature, "token_type_ids", expected_tokens, type, error)) {
                error_kind = CoreMlError::incompatible;
                return nullptr;
            }
            impl->has_types = true;
        } else {
            error_kind = CoreMlError::incompatible;
            error = "Unsupported NER Core ML input: " + name;
            return nullptr;
        }
    }
    if (!has_ids) {
        error_kind = CoreMlError::incompatible;
        error = "Missing NER Core ML input: input_ids";
        return nullptr;
    }

    MLFeatureDescription* output_description = description.outputDescriptionsByName[@"logits"];
    if (!output_description) {
        error_kind = CoreMlError::incompatible;
        error = "Missing NER Core ML output: logits";
        return nullptr;
    }
    if (output_description.type != MLFeatureTypeMultiArray) {
        error_kind = CoreMlError::incompatible;
        error = "NER Core ML output logits is not a multi-array";
        return nullptr;
    }
    std::vector<int64_t> output_shape;
    MLMultiArrayDataType output_type = MLMultiArrayDataTypeFloat32;
    if (!read_shape(output_description.multiArrayConstraint, output_shape, output_type, error)) {
        error_kind = CoreMlError::incompatible;
        return nullptr;
    }
    if (output_shape.size() != 3 || output_shape[0] != 1 ||
        output_shape[1] != static_cast<int64_t>(expected_tokens) ||
        output_shape[2] != static_cast<int64_t>(expected_labels)) {
        error_kind = CoreMlError::incompatible;
        error = "NER Core ML output logits must have fixed shape [1," +
            std::to_string(expected_tokens) + "," + std::to_string(expected_labels) + "]";
        return nullptr;
    }
    if (output_type != MLMultiArrayDataTypeFloat32 &&
        output_type != MLMultiArrayDataTypeFloat16 &&
        output_type != MLMultiArrayDataTypeFloat64) {
        error_kind = CoreMlError::incompatible;
        error = "NER Core ML output logits must use floating-point values";
        return nullptr;
    }

    NSArray<NSNumber*>* input_shape = @[@1, @(static_cast<long long>(expected_tokens))];
    impl->ids = [[MLMultiArray alloc] initWithShape:input_shape
                                           dataType:MLMultiArrayDataTypeInt32
                                              error:&ns_error];
    if (!impl->ids) {
        error = error_text(ns_error, "Cannot allocate NER Core ML input");
        return nullptr;
    }
    if (impl->has_mask) {
        impl->mask = [[MLMultiArray alloc] initWithShape:input_shape
                                                 dataType:MLMultiArrayDataTypeInt32
                                                    error:&ns_error];
        if (!impl->mask) {
            error = error_text(ns_error, "Cannot allocate NER Core ML attention mask");
            return nullptr;
        }
    }
    if (impl->has_types) {
        impl->types = [[MLMultiArray alloc] initWithShape:input_shape
                                                  dataType:MLMultiArrayDataTypeInt32
                                                     error:&ns_error];
        if (!impl->types) {
            error = error_text(ns_error, "Cannot allocate NER Core ML token types");
            return nullptr;
        }
    }
    impl->sequence = expected_tokens;
    impl->labels = expected_labels;
    error_kind = CoreMlError::none;
    return std::unique_ptr<CoreMlModel>(new CoreMlModel(std::move(impl)));
}

bool CoreMlModel::ane_available() {
#if defined(TARGET_CPU_ARM64) && TARGET_CPU_ARM64
    if (@available(macOS 13.0, *)) return true;
#endif
    return false;
}

std::size_t CoreMlModel::sequence_length() const { return impl_->sequence; }
std::size_t CoreMlModel::label_count() const { return impl_->labels; }

bool CoreMlModel::predict(const std::vector<int64_t>& ids,
                          const std::vector<int64_t>& mask,
                          std::vector<float>& logits,
                          std::string& error) {
    if (ids.size() != impl_->sequence) {
        error = "NER Core ML input length does not match model shape";
        return false;
    }
    if (mask.size() != impl_->sequence) {
        error = "NER Core ML attention mask length does not match model shape";
        return false;
    }
    std::lock_guard lock(impl_->mutex);
#ifdef CAMOAI_TEST_COREML_FAILURE_INJECTION
    if (inject_predict_failure(error)) return false;
#endif
    std::string write_error;
    auto fill = [&](MLMultiArray* array, const std::vector<int64_t>& values, bool identity) {
        auto copy = [&](void* bytes, NSInteger size, NSArray<NSNumber*>* strides) {
            if (strides.count < 2 || bytes == nullptr) {
                write_error = "NER Core ML input array has invalid strides";
                return;
            }
            const NSInteger lane = strides[1].integerValue;
            if (lane < 1) {
                write_error = "NER Core ML input array has invalid strides";
                return;
            }
            const auto capacity = static_cast<NSInteger>(size) / static_cast<NSInteger>(sizeof(int32_t));
            const auto count = static_cast<NSInteger>(impl_->sequence);
            if ((count - 1) * lane + 1 > capacity) {
                write_error = "NER Core ML input array is smaller than expected";
                return;
            }
            auto* destination = static_cast<int32_t*>(bytes);
            for (NSInteger i = 0; i < count; ++i) {
                const int32_t value = identity ? static_cast<int32_t>(i)
                                               : static_cast<int32_t>(values[static_cast<std::size_t>(i)]);
                destination[i * lane] = value;
            }
        };
        if (@available(macOS 12.3, *)) {
            [array getMutableBytesWithHandler:^(void* bytes, NSInteger size, NSArray<NSNumber*>* strides) {
                copy(bytes, size, strides);
            }];
        } else {
            write_error = "NER Core ML requires macOS 12.3 or newer";
        }
    };
    fill(impl_->ids, ids, false);
    if (!write_error.empty()) {
        error = std::move(write_error);
        return false;
    }
    if (impl_->has_mask) {
        fill(impl_->mask, mask, false);
        if (!write_error.empty()) {
            error = std::move(write_error);
            return false;
        }
    }
    if (impl_->has_types) {
        static const std::vector<int64_t> zeros(impl_->sequence, 0);
        fill(impl_->types, zeros, false);
        if (!write_error.empty()) {
            error = std::move(write_error);
            return false;
        }
    }

    NSMutableDictionary<NSString*, MLFeatureValue*>* features =
        [NSMutableDictionary dictionaryWithCapacity:3];
    features[@"input_ids"] = [MLFeatureValue featureValueWithMultiArray:impl_->ids];
    if (impl_->has_mask)
        features[@"attention_mask"] = [MLFeatureValue featureValueWithMultiArray:impl_->mask];
    if (impl_->has_types)
        features[@"token_type_ids"] = [MLFeatureValue featureValueWithMultiArray:impl_->types];
    NSError* ns_error = nil;
    MLDictionaryFeatureProvider* provider =
        [[MLDictionaryFeatureProvider alloc] initWithDictionary:features error:&ns_error];
    if (!provider) {
        error = error_text(ns_error, "Cannot build NER Core ML input");
        return false;
    }
    id<MLFeatureProvider> output =
        [impl_->model predictionFromFeatures:provider error:&ns_error];
    if (!output) {
        error = error_text(ns_error, "NER Core ML inference failed");
        return false;
    }
    MLMultiArray* result = [output featureValueForName:@"logits"].multiArrayValue;
    if (!result) {
        error = "NER Core ML output logits missing";
        return false;
    }
    if (result.shape.count != 3 ||
        result.shape[0].integerValue != 1 ||
        result.shape[1].integerValue != static_cast<NSInteger>(impl_->sequence) ||
        result.shape[2].integerValue != static_cast<NSInteger>(impl_->labels)) {
        error = "NER Core ML output logits shape mismatch";
        return false;
    }
    if (result.strides.count != 3) {
        error = "NER Core ML output logits has invalid strides";
        return false;
    }
    const auto output_sequence = impl_->sequence;
    const auto output_labels = impl_->labels;
    const auto row_stride = result.strides[1].integerValue;
    const auto label_stride = result.strides[2].integerValue;
    if (row_stride < 1 || label_stride < 1) {
        error = "NER Core ML output logits has invalid strides";
        return false;
    }
    logits.assign(output_sequence * output_labels, 0.0f);
    bool read_ok = false;
    auto read_output = [&](const void* bytes, NSInteger size, std::size_t element_size) {
        if (bytes == nullptr) {
            error = "NER Core ML output logits has no data";
            return;
        }
        const auto capacity = static_cast<int64_t>(size / static_cast<NSInteger>(element_size));
        const auto rows = static_cast<int64_t>(output_sequence);
        const auto columns = static_cast<int64_t>(output_labels);
        const auto last_offset = (rows - 1) * static_cast<int64_t>(row_stride) +
            (columns - 1) * static_cast<int64_t>(label_stride);
        if (capacity <= 0 || last_offset >= capacity) {
            error = "NER Core ML output logits is smaller than expected";
            return;
        }
        read_ok = true;
        for (std::size_t row = 0; row < output_sequence; ++row) {
            for (std::size_t column = 0; column < output_labels; ++column) {
                const auto offset = static_cast<NSInteger>(row) * row_stride +
                    static_cast<NSInteger>(column) * label_stride;
                const auto index = row * output_labels + column;
                switch (result.dataType) {
                    case MLMultiArrayDataTypeFloat32:
                        logits[index] = static_cast<const float*>(bytes)[offset];
                        break;
                    case MLMultiArrayDataTypeFloat64:
                        logits[index] = static_cast<float>(static_cast<const double*>(bytes)[offset]);
                        break;
                    case MLMultiArrayDataTypeFloat16:
                        logits[index] = half_to_float(static_cast<const uint16_t*>(bytes)[offset]);
                        break;
                    default:
                        read_ok = false;
                        error = "Unsupported NER Core ML logits data type";
                        return;
                }
            }
        }
    };
    std::size_t element_size = 0;
    switch (result.dataType) {
        case MLMultiArrayDataTypeFloat32: element_size = sizeof(float); break;
        case MLMultiArrayDataTypeFloat64: element_size = sizeof(double); break;
        case MLMultiArrayDataTypeFloat16: element_size = sizeof(uint16_t); break;
        default:
            error = "Unsupported NER Core ML logits data type";
            return false;
    }
    if (@available(macOS 12.3, *)) {
        [result getBytesWithHandler:^(const void* bytes, NSInteger size) {
            read_output(bytes, size, element_size);
        }];
    } else {
        error = "NER Core ML requires macOS 12.3 or newer";
        return false;
    }
    if (!read_ok) return false;
    return true;
}

} // namespace camo::detail

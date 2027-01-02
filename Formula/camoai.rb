# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0
# frozen_string_literal: true

# Homebrew formula for CamoAI, a local privacy proxy for AI coding agents.
class Camoai < Formula
  desc "Local privacy proxy for AI coding agents"
  homepage "https://github.com/sailomon/camoai"
  url "https://github.com/sailomon/camoai/archive/6944dfa57d5b09404035320f1e58607bf3a7c7fc.tar.gz"
  version "0.1.0"
  sha256 "67879d23e18e5ffe5eedb2ee6a7520043162e04bebf1ef5f3f74b15d53379bbc"
  license "Apache-2.0"
  head "https://github.com/sailomon/camoai.git", branch: "main"

  depends_on "cmake" => :build
  depends_on "abseil"
  depends_on "boost"
  depends_on "icu4c"
  depends_on "libyaml"
  depends_on "onnxruntime"
  depends_on "re2"
  depends_on "yyjson"
  depends_on "zlib"
  depends_on "zstd"
  uses_from_macos "curl"

  resource "camoai-config" do
    url "https://huggingface.co/sailomon/camoai-pii-minilm/resolve/b0797cc0f300edc9c99d95450e01443d3203fb2b/config.json"
    sha256 "3c10513a68a750fabb97c32af5b7902e1d75a7a4f49b8ca568e6cbdd94af2ac4"
  end

  resource "camoai-tokenizer" do
    url "https://huggingface.co/sailomon/camoai-pii-minilm/resolve/b0797cc0f300edc9c99d95450e01443d3203fb2b/tokenizer.json"
    sha256 "acbd420e2269cdc1ef45332d3d5c418be4aef6b8cb5a0b7ccae0893485307153"
  end

  resource "camoai-onnx" do
    url "https://huggingface.co/sailomon/camoai-pii-minilm/resolve/b0797cc0f300edc9c99d95450e01443d3203fb2b/onnx/model_int8.onnx"
    sha256 "23e3d512a5552dba75d55d89083477f4cf4a7d76303a9f9623e28b4153571fa9"
  end

  resource "camoai-coreml-manifest" do
    url "https://huggingface.co/sailomon/camoai-pii-minilm/resolve/b0797cc0f300edc9c99d95450e01443d3203fb2b/coreml/pii_ane_256.mlpackage/Manifest.json"
    sha256 "e8afa5bb8e58e43d2cf2054ba55709b04cb9db822a7af0d9a08afe22e9ad01c9"
  end

  resource "camoai-coreml-model" do
    url "https://huggingface.co/sailomon/camoai-pii-minilm/resolve/b0797cc0f300edc9c99d95450e01443d3203fb2b/coreml/pii_ane_256.mlpackage/Data/com.apple.CoreML/model.mlmodel"
    sha256 "b270f5bbe390779d2d853192e7eb59e08ef79326bd0adc1612746062372a760c"
  end

  resource "camoai-coreml-weights" do
    url "https://huggingface.co/sailomon/camoai-pii-minilm/resolve/b0797cc0f300edc9c99d95450e01443d3203fb2b/coreml/pii_ane_256.mlpackage/Data/com.apple.CoreML/weights/weight.bin"
    sha256 "150828c42cbb22b31701f36e7949b1a20250a0efa39e1b11da580e93f63da5d8"
  end

  resource "camoai-license" do
    url "https://huggingface.co/sailomon/camoai-pii-minilm/resolve/b0797cc0f300edc9c99d95450e01443d3203fb2b/LICENSE"
    sha256 "139c1a7ccaf107396e38a6985991ec01fc34a89c60259ba5baf1cf020d4ad42a"
  end

  resource "camoai-notice" do
    url "https://huggingface.co/sailomon/camoai-pii-minilm/resolve/b0797cc0f300edc9c99d95450e01443d3203fb2b/NOTICE"
    sha256 "345cc096972953b6f4c4144994c6369fc2ae3562dadbddff90b5b3a02b946275"
  end

  # Stable pins lag main until homebrew.yml updates url/sha256/version on a
  # release, so only enable model install/test for sources that contain it.
  def source_has_model_support?
    (buildpath/"scripts/camoai_assets.json").exist? &&
      (buildpath/"CMakeLists.txt").read.include?("build-assets/camoai/config.json")
  end

  def install
    if source_has_model_support?
      {
        "camoai-config"          => ["config.json", "config.json"],
        "camoai-tokenizer"       => ["tokenizer.json", "tokenizer.json"],
        "camoai-onnx"            => ["model_int8.onnx", "model_int8.onnx"],
        "camoai-coreml-manifest" => ["Manifest.json", "pii_ane_256.mlpackage/Manifest.json"],
        "camoai-coreml-model"    => ["model.mlmodel", "pii_ane_256.mlpackage/Data/com.apple.CoreML/model.mlmodel"],
        "camoai-coreml-weights"  => ["weight.bin", "pii_ane_256.mlpackage/Data/com.apple.CoreML/weights/weight.bin"],
        "camoai-license"         => ["LICENSE", "LICENSE"],
        "camoai-notice"          => ["NOTICE", "NOTICE"],
      }.each do |name, (source, destination)|
        target = buildpath/"build-assets/camoai"/destination
        target.dirname.mkpath
        resource(name).stage { cp source, target }
      end
    end

    args = [
      "-DCMAKE_BUILD_TYPE=Release",
      "-DBUILD_TESTING=OFF",
      "-DICU_ROOT=#{formula_opt_prefix("icu4c")}",
    ]
    args << "-DCAMOAI_ONNXRUNTIME_ROOT=#{formula_opt_prefix("onnxruntime")}" if source_has_model_support?
    system "cmake", "-S", ".", "-B", "build", *args, *std_cmake_args
    system "cmake", "--build", "build"
    system "cmake", "--install", "build"

    return unless source_has_model_support?

    %w[camoai.ner.json model_int8.onnx].each do |name|
      installed = prefix/"share/camoai/models/camoai"/name
      raise "missing #{installed}" unless installed.exist?
    end
  end

  test do
    assert_match "camoai scan", shell_output("#{bin}/camoai --help")
    assert_match '"configuration_valid":true', shell_output("#{bin}/camoai doctor --json")
    if (prefix/"share/camoai/models/camoai").directory?
      assert_path_exists prefix/"share/camoai/models/camoai/camoai.ner.json"
      assert_path_exists prefix/"share/camoai/models/camoai/model_int8.onnx"
    end

    output = pipe_output(
      "#{bin}/camoai scan --stdin --json",
      "Send the synthetic report to person@example.org",
      1,
    )
    assert_match '"blocked":false', output
    refute_match "person@example.org", output
  end
end

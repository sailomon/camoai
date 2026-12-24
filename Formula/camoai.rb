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
  depends_on "nlohmann-json"
  depends_on "re2"
  depends_on "zlib"
  depends_on "zstd"
  uses_from_macos "curl"

  def install
    system "cmake", "-S", ".", "-B", "build",
           "-DCMAKE_BUILD_TYPE=Release",
           "-DBUILD_TESTING=OFF",
           "-DICU_ROOT=#{formula_opt_prefix("icu4c")}",
           *std_cmake_args
    system "cmake", "--build", "build"
    system "cmake", "--install", "build"
  end

  test do
    assert_match "camoai scan", shell_output("#{bin}/camoai --help")
    assert_match '"configuration_valid":true', shell_output("#{bin}/camoai doctor --json")

    output = pipe_output(
      "#{bin}/camoai scan --stdin --json",
      "Send the synthetic report to person@example.org",
      1,
    )
    assert_match '"blocked":false', output
    refute_match "person@example.org", output
  end
end

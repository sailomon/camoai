#!/bin/sh
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0
# Exercise install.sh against a local mock release without network access.

set -eu

repo_root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
installer="$repo_root/install.sh"
tmpdir=$(mktemp -d "${TMPDIR:-/tmp}/camoai-installer-test.XXXXXX")

cleanup() {
    rm -rf "$tmpdir"
}
trap cleanup EXIT INT TERM

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

run_expect_status() {
    expected=$1
    name=$2
    shift 2
    status=0
    "$@" >"$tmpdir/$name.out" 2>"$tmpdir/$name.err" || status=$?
    if [ "$status" -ne "$expected" ]; then
        echo "--- stdout ($name) ---" >&2
        cat "$tmpdir/$name.out" >&2
        echo "--- stderr ($name) ---" >&2
        cat "$tmpdir/$name.err" >&2
        fail "$name: expected exit $expected, got $status"
    fi
}

run_expect_failure() {
    name=$1
    shift
    status=0
    "$@" >"$tmpdir/$name.out" 2>"$tmpdir/$name.err" || status=$?
    if [ "$status" -eq 0 ]; then
        fail "$name: expected failure, got exit 0"
    fi
}

write_checksums() {
    checksum_dir=$1
    shift
    (
        cd "$checksum_dir"
        if command -v sha256sum >/dev/null 2>&1; then
            sha256sum "$@" > SHA256SUMS
        else
            shasum -a 256 "$@" > SHA256SUMS
        fi
    )
}

run_expect_status 0 help "$installer" --help
grep -q "Usage:" "$tmpdir/help.out" || fail "help output is missing Usage"

run_expect_status 2 relative-prefix env CAMOAI_PREFIX=relative "$installer"
grep -q "must be an absolute path" "$tmpdir/relative-prefix.err" ||
    fail "relative prefix was not rejected clearly"

run_expect_status 2 no-home env -u HOME "$installer"
grep -q "HOME is not set" "$tmpdir/no-home.err" || fail "missing HOME was not reported clearly"

run_expect_status 2 empty-version "$installer" --prefix "$tmpdir/prefix" --version ""
grep -q "must not be empty" "$tmpdir/empty-version.err" ||
    fail "empty version was not rejected clearly"

os=$(uname -s)
case "$os" in
    Linux)
        platform=linux
        ;;
    Darwin)
        platform=macos
        ;;
    *)
        fail "unsupported host OS for installer test: $os"
        ;;
esac

machine=$(uname -m)
case "$platform:$machine" in
    linux:x86_64|linux:amd64)
        arch=x86_64
        ;;
    linux:aarch64|linux:arm64)
        arch=arm64
        ;;
    macos:arm64|macos:aarch64)
        arch=arm64
        ;;
    macos:x86_64|macos:amd64)
        if [ "$(sysctl -in sysctl.proc_translated 2>/dev/null || true)" = "1" ]; then
            arch=arm64
        else
            arch=x86_64
        fi
        ;;
    *)
        fail "unsupported host architecture for installer test: $platform:$machine"
        ;;
esac

version=0.1.0
tag="v$version"
bundle_name="camoai-${version}-${platform}-${arch}"
asset="${bundle_name}.tar.gz"
release_root="$tmpdir/release"
asset_dir="$release_root/$tag"
bundle_dir="$tmpdir/bundle/$bundle_name"
mkdir -p "$asset_dir" "$bundle_dir/bin" "$bundle_dir/lib"

cat > "$bundle_dir/bin/camoai" <<'STUB'
#!/bin/sh
echo "camoai-stub $*"
STUB
chmod 755 "$bundle_dir/bin/camoai"
printf 'stub library\n' > "$bundle_dir/lib/libcamoai-stub.txt"
printf 'license\n' > "$bundle_dir/LICENSE"
printf 'notice\n' > "$bundle_dir/NOTICE"
printf 'running\n' > "$bundle_dir/RUNNING.md"

model_asset=camoai-pii-minilm.tar.gz
model_stage="$tmpdir/model-stage"
mkdir -p "$model_stage"
printf '{"model_type":"xlm-roberta"}\n' > "$model_stage/config.json"
printf 'tokenizer\n' > "$model_stage/tokenizer.json"
printf 'onnx-weights\n' > "$model_stage/model_int8.onnx"
printf '{"ner":{}}\n' > "$model_stage/camoai.ner.json"
printf 'model license\n' > "$model_stage/LICENSE"
printf 'model notice\n' > "$model_stage/NOTICE"
tar -czf "$asset_dir/$model_asset" -C "$model_stage" .

tar -czf "$asset_dir/$asset" -C "$tmpdir/bundle" "$bundle_name"
write_checksums "$asset_dir" "./$asset" "./$model_asset"

sim="$tmpdir/install-sim.sh"
sed "s#https://github.com/\$REPO/releases/download/\$tag#file://${release_root}/\$tag#" \
    "$installer" > "$sim"
chmod 755 "$sim"
grep -qF "file://${release_root}/\$tag" "$sim" ||
    fail "installer URL substitution did not inject the local release root"
if grep -qF 'https://github.com/$REPO/releases/download/$tag' "$sim"; then
    fail "installer URL substitution left the GitHub download URL intact"
fi

prefix="$tmpdir/prefix"
run_expect_status 0 install env CAMOAI_VERSION="$version" CAMOAI_PREFIX="$prefix" sh "$sim"
[ -x "$prefix/bin/camoai" ] || fail "wrapper was not installed"
[ -f "$prefix/lib/camoai/lib/libcamoai-stub.txt" ] || fail "bundle libraries were not installed"
[ -f "$prefix/lib/camoai/LICENSE" ] || fail "bundle license was not installed"
[ -f "$prefix/lib/camoai/models/camoai/model_int8.onnx" ] || fail "model assets were not installed"
[ -f "$prefix/lib/camoai/models/camoai/camoai.ner.json" ] || fail "model config was not installed"
grep -q "Installed CamoAI $tag" "$tmpdir/install.out" ||
    fail "installer did not report a successful install"
output=$("$prefix/bin/camoai" hello)
[ "$output" = "camoai-stub hello" ] || fail "wrapper output mismatch: $output"

run_expect_status 0 reinstall sh "$sim" --version "$version" --prefix "$prefix"
output=$("$prefix/bin/camoai" again)
[ "$output" = "camoai-stub again" ] || fail "wrapper failed after reinstall: $output"

run_expect_status 2 invalid-version env CAMOAI_VERSION="$version" \
    CAMOAI_PREFIX="$tmpdir/invalid-version-prefix" \
    sh "$sim" --version not-a-version
grep -q "Invalid version: not-a-version" "$tmpdir/invalid-version.err" ||
    fail "invalid version was not rejected clearly"

home_dir="$tmpdir/home"
mkdir -p "$home_dir"
run_expect_status 0 default-prefix env -u CAMOAI_PREFIX -u CAMOAI_VERSION \
    HOME="$home_dir" sh "$sim" --version "$version"
[ -x "$home_dir/.local/bin/camoai" ] ||
    fail "default prefix wrapper was not installed"
output=$("$home_dir/.local/bin/camoai" default)
[ "$output" = "camoai-stub default" ] ||
    fail "default prefix wrapper output mismatch: $output"
[ -f "$home_dir/.local/lib/camoai/LICENSE" ] ||
    fail "default prefix bundle license was not installed"

printf 'stale file\n' > "$prefix/lib/camoai/stale.txt"
upgrade_version=0.2.0
upgrade_tag="v$upgrade_version"
upgrade_bundle_name="camoai-${upgrade_version}-${platform}-${arch}"
upgrade_asset="${upgrade_bundle_name}.tar.gz"
upgrade_asset_dir="$release_root/$upgrade_tag"
upgrade_bundle_dir="$tmpdir/upgrade-bundle/$upgrade_bundle_name"
mkdir -p "$upgrade_asset_dir" "$upgrade_bundle_dir/bin" "$upgrade_bundle_dir/lib"
cat > "$upgrade_bundle_dir/bin/camoai" <<'STUB2'
#!/bin/sh
echo "camoai-stub-v2 $*"
STUB2
chmod 755 "$upgrade_bundle_dir/bin/camoai"
printf 'v2 library\n' > "$upgrade_bundle_dir/lib/libcamoai-v2.txt"
printf 'license v2\n' > "$upgrade_bundle_dir/LICENSE"
printf 'notice v2\n' > "$upgrade_bundle_dir/NOTICE"
cp "$asset_dir/$model_asset" "$upgrade_asset_dir/$model_asset"
tar -czf "$upgrade_asset_dir/$upgrade_asset" -C "$tmpdir/upgrade-bundle" "$upgrade_bundle_name"
write_checksums "$upgrade_asset_dir" "./$upgrade_asset" "./$model_asset"
run_expect_status 0 upgrade sh "$sim" --version "$upgrade_version" --prefix "$prefix"
output=$("$prefix/bin/camoai" upgraded)
[ "$output" = "camoai-stub-v2 upgraded" ] ||
    fail "upgrade did not replace the existing binary: $output"
[ -f "$prefix/lib/camoai/lib/libcamoai-v2.txt" ] ||
    fail "upgrade did not install new bundle libraries"
grep -q "license v2" "$prefix/lib/camoai/LICENSE" ||
    fail "upgrade did not replace bundle files"
[ ! -e "$prefix/lib/camoai/stale.txt" ] ||
    fail "upgrade left stale files in the existing prefix"

fakebin="$tmpdir/fakebin"
mkdir -p "$fakebin"
cat > "$fakebin/uname" <<'FAKEUNAME'
#!/bin/sh
case "$1" in
    -s) echo Linux ;;
    -m) echo riscv64 ;;
    *) exec /usr/bin/uname "$@" ;;
esac
FAKEUNAME
chmod 755 "$fakebin/uname"
run_expect_status 1 unsupported-arch env PATH="$fakebin:$PATH" \
    CAMOAI_VERSION="$version" CAMOAI_PREFIX="$tmpdir/unsupported-arch-prefix" sh "$sim"
grep -q "Unsupported architecture for linux: riscv64" "$tmpdir/unsupported-arch.err" ||
    fail "unsupported architecture was not rejected clearly"

printf '0000000000000000000000000000000000000000000000000000000000000000  ./%s\n' \
    "$asset" > "$asset_dir/SHA256SUMS"
bad_prefix="$tmpdir/bad-prefix"
run_expect_status 1 bad-checksum env CAMOAI_VERSION="$version" \
    CAMOAI_PREFIX="$bad_prefix" sh "$sim"
grep -q "Checksum verification failed" "$tmpdir/bad-checksum.err" ||
    fail "checksum mismatch was not reported"
[ ! -e "$bad_prefix" ] || fail "installer created prefix despite checksum mismatch"

write_checksums "$asset_dir" "./$asset" "./$model_asset"
printf '0000000000000000000000000000000000000000000000000000000000000000  ./other.tar.gz\n' \
    > "$asset_dir/SHA256SUMS"
missing_entry_prefix="$tmpdir/missing-entry-prefix"
run_expect_status 1 missing-checksum-entry env CAMOAI_VERSION="$version" \
    CAMOAI_PREFIX="$missing_entry_prefix" sh "$sim"
grep -qF "No checksum entry for $asset in SHA256SUMS" \
    "$tmpdir/missing-checksum-entry.err" ||
    fail "missing checksum entry was not reported"
[ ! -e "$missing_entry_prefix" ] ||
    fail "installer created prefix without a checksum entry"

printf 'not-a-sha  ./%s\n' "$asset" > "$asset_dir/SHA256SUMS"
malformed_prefix="$tmpdir/malformed-prefix"
run_expect_status 1 malformed-checksum env CAMOAI_VERSION="$version" \
    CAMOAI_PREFIX="$malformed_prefix" sh "$sim"
grep -qF "Invalid checksum entry for $asset in SHA256SUMS" \
    "$tmpdir/malformed-checksum.err" ||
    fail "malformed checksum manifest was not reported"
[ ! -e "$malformed_prefix" ] ||
    fail "installer created prefix with a malformed checksum manifest"

write_checksums "$asset_dir" "./$asset" "./$model_asset"
mv "$asset_dir/$asset" "$tmpdir/$asset.missing"
missing_tarball_prefix="$tmpdir/missing-tarball-prefix"
run_expect_failure missing-tarball env CAMOAI_VERSION="$version" \
    CAMOAI_PREFIX="$missing_tarball_prefix" sh "$sim"
[ ! -e "$missing_tarball_prefix" ] ||
    fail "installer created prefix without a tarball"
mv "$tmpdir/$asset.missing" "$asset_dir/$asset"

mv "$asset_dir/SHA256SUMS" "$tmpdir/SHA256SUMS.missing"
missing_manifest_prefix="$tmpdir/missing-manifest-prefix"
run_expect_failure missing-checksum-file env CAMOAI_VERSION="$version" \
    CAMOAI_PREFIX="$missing_manifest_prefix" sh "$sim"
[ ! -e "$missing_manifest_prefix" ] ||
    fail "installer created prefix without SHA256SUMS"
mv "$tmpdir/SHA256SUMS.missing" "$asset_dir/SHA256SUMS"

mv "$asset_dir/$model_asset" "$tmpdir/$model_asset.missing"
missing_model_prefix="$tmpdir/missing-model-prefix"
run_expect_failure missing-model env CAMOAI_VERSION="$version" \
    CAMOAI_PREFIX="$missing_model_prefix" sh "$sim"
[ ! -e "$missing_model_prefix" ] ||
    fail "installer created prefix without the model archive"
mv "$tmpdir/$model_asset.missing" "$asset_dir/$model_asset"

write_checksums "$asset_dir" "./$asset" "./$model_asset"
{
    awk -v keep="./$asset" '$2 == keep { print }' "$asset_dir/SHA256SUMS"
    printf '0000000000000000000000000000000000000000000000000000000000000000  ./%s\n' \
        "$model_asset"
} > "$tmpdir/SHA256SUMS.bad-model"
mv "$tmpdir/SHA256SUMS.bad-model" "$asset_dir/SHA256SUMS"
bad_model_prefix="$tmpdir/bad-model-prefix"
run_expect_status 1 bad-model-checksum env CAMOAI_VERSION="$version" \
    CAMOAI_PREFIX="$bad_model_prefix" sh "$sim"
grep -qF "Checksum verification failed for $model_asset" "$tmpdir/bad-model-checksum.err" ||
    fail "model checksum mismatch was not reported"
[ ! -e "$bad_model_prefix" ] ||
    fail "installer created prefix with a bad model checksum"
write_checksums "$asset_dir" "./$asset" "./$model_asset"

if [ "$arch" = arm64 ]; then
    other_arch=x86_64
else
    other_arch=arm64
fi
wrong_bundle_name="camoai-${version}-${platform}-${other_arch}"
wrong_bundle_dir="$tmpdir/wrong-bundle/$wrong_bundle_name"
wrong_release_root="$tmpdir/wrong-release"
wrong_asset_dir="$wrong_release_root/$tag"
mkdir -p "$wrong_asset_dir" "$wrong_bundle_dir/bin" "$wrong_bundle_dir/lib"
cat > "$wrong_bundle_dir/bin/camoai" <<'STUBWRONG'
#!/bin/sh
echo "wrong-arch-stub $*"
STUBWRONG
chmod 755 "$wrong_bundle_dir/bin/camoai"
printf 'wrong arch library\n' > "$wrong_bundle_dir/lib/libwrong.txt"
cp "$asset_dir/$model_asset" "$wrong_asset_dir/$model_asset"
tar -czf "$wrong_asset_dir/$asset" -C "$tmpdir/wrong-bundle" "$wrong_bundle_name"
write_checksums "$wrong_asset_dir" "./$asset" "./$model_asset"
wrong_sim="$tmpdir/install-sim-wrong-arch.sh"
sed "s#https://github.com/\$REPO/releases/download/\$tag#file://${wrong_release_root}/\$tag#" \
    "$installer" > "$wrong_sim"
chmod 755 "$wrong_sim"
wrong_prefix="$tmpdir/wrong-arch-prefix"
run_expect_status 1 wrong-arch env CAMOAI_VERSION="$version" \
    CAMOAI_PREFIX="$wrong_prefix" sh "$wrong_sim"
grep -qF "Archive $asset does not contain bin/camoai" "$tmpdir/wrong-arch.err" ||
    fail "wrong-architecture archive was not rejected"
[ ! -e "$wrong_prefix" ] || fail "installer wrote prefix from wrong-architecture archive"

file_prefix="$tmpdir/prefix-is-file"
: > "$file_prefix"
run_expect_failure invalid-prefix env CAMOAI_VERSION="$version" \
    CAMOAI_PREFIX="$file_prefix/install" sh "$sim"
[ ! -e "$file_prefix/install" ] ||
    fail "installer created files under a non-directory prefix"

readonly_parent="$tmpdir/readonly-parent"
mkdir -p "$readonly_parent"
chmod 0555 "$readonly_parent"
readonly_prefix="$readonly_parent/prefix"
if [ "$(id -u)" -ne 0 ]; then
    run_expect_failure readonly-prefix env CAMOAI_VERSION="$version" \
        CAMOAI_PREFIX="$readonly_prefix" sh "$sim"
    [ ! -e "$readonly_prefix" ] ||
        fail "installer wrote files into an unwritable prefix"
else
    echo "Skipping read-only prefix installer check as root"
fi
chmod 0755 "$readonly_parent"

echo "installer tests passed"

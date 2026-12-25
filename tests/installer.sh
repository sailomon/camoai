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

tar -czf "$asset_dir/$asset" -C "$tmpdir/bundle" "$bundle_name"
(
    cd "$asset_dir"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "./$asset" > SHA256SUMS
    else
        shasum -a 256 "./$asset" > SHA256SUMS
    fi
)

sim="$tmpdir/install-sim.sh"
sed "s#https://github.com/\$REPO/releases/download/\$tag#file://${release_root}/\$tag#" \
    "$installer" > "$sim"
chmod 755 "$sim"

prefix="$tmpdir/prefix"
run_expect_status 0 install env CAMOAI_VERSION="$version" CAMOAI_PREFIX="$prefix" sh "$sim"
[ -x "$prefix/bin/camoai" ] || fail "wrapper was not installed"
[ -f "$prefix/lib/camoai/lib/libcamoai-stub.txt" ] || fail "bundle libraries were not installed"
[ -f "$prefix/lib/camoai/LICENSE" ] || fail "bundle license was not installed"
grep -q "Installed CamoAI $tag" "$tmpdir/install.out" ||
    fail "installer did not report a successful install"
output=$("$prefix/bin/camoai" hello)
[ "$output" = "camoai-stub hello" ] || fail "wrapper output mismatch: $output"

run_expect_status 0 reinstall sh "$sim" --version "$version" --prefix "$prefix"
output=$("$prefix/bin/camoai" again)
[ "$output" = "camoai-stub again" ] || fail "wrapper failed after reinstall: $output"

printf '0000000000000000000000000000000000000000000000000000000000000000  ./%s\n' \
    "$asset" > "$asset_dir/SHA256SUMS"
bad_prefix="$tmpdir/bad-prefix"
run_expect_status 1 bad-checksum env CAMOAI_VERSION="$version" CAMOAI_PREFIX="$bad_prefix" sh "$sim"
grep -q "Checksum verification failed" "$tmpdir/bad-checksum.err" ||
    fail "checksum mismatch was not reported"
[ ! -e "$bad_prefix/bin/camoai" ] || fail "installer wrote files despite checksum mismatch"

echo "installer tests passed"

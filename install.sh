#!/bin/sh
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0
# Install a prebuilt CamoAI release for Linux x86_64/arm64 or macOS
# arm64/x86_64 into a local prefix.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/sailomon/camoai/main/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/sailomon/camoai/main/install.sh | \
#     CAMOAI_VERSION=0.1.0 sh
#   curl -fsSL https://raw.githubusercontent.com/sailomon/camoai/main/install.sh | \
#     CAMOAI_PREFIX="$HOME/.local" sh
#
# Environment:
#   CAMOAI_VERSION  Release tag or version to install (default: latest)
#   CAMOAI_PREFIX   Install prefix (default: $HOME/.local)

set -eu

REPO="sailomon/camoai"
VERSION="${CAMOAI_VERSION:-latest}"
PREFIX="${CAMOAI_PREFIX:-}"
prefix_set=0
if [ -n "$PREFIX" ]; then
    prefix_set=1
fi

usage() {
    cat <<'EOF'
Install a prebuilt CamoAI release.

Usage:
  install.sh [--version VERSION] [--prefix DIR]

Options:
  --version VERSION  Release tag or version to install (default: latest)
  --prefix DIR       Install prefix (default: $HOME/.local)
  -h, --help         Show this help

Environment variables CAMOAI_VERSION and CAMOAI_PREFIX override the defaults.
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --version)
            [ "$#" -ge 2 ] || { echo "Missing value for --version" >&2; exit 2; }
            VERSION=$2
            shift 2
            ;;
        --prefix)
            [ "$#" -ge 2 ] || { echo "Missing value for --prefix" >&2; exit 2; }
            PREFIX=$2
            prefix_set=1
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [ "$prefix_set" -eq 0 ]; then
    if [ -n "${HOME:-}" ]; then
        PREFIX="$HOME/.local"
    else
        echo "HOME is not set; set CAMOAI_PREFIX to an absolute install prefix" >&2
        exit 2
    fi
fi

case "$PREFIX" in
    /*)
        ;;
    *)
        echo "CAMOAI_PREFIX/--prefix must be an absolute path: $PREFIX" >&2
        exit 2
        ;;
esac
if [ -z "$VERSION" ]; then
    echo "CAMOAI_VERSION/--version must not be empty" >&2
    exit 2
fi

for tool in curl tar mktemp; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "Required tool not found: $tool" >&2
        exit 1
    fi
done

if command -v sha256sum >/dev/null 2>&1; then
    sha256_check() {
        sha256sum -c -
    }
elif command -v shasum >/dev/null 2>&1; then
    sha256_check() {
        shasum -a 256 -c -
    }
else
    echo "Required tool not found: sha256sum or shasum" >&2
    exit 1
fi

os=$(uname -s)
case "$os" in
    Linux)
        platform=linux
        ;;
    Darwin)
        platform=macos
        ;;
    *)
        echo "Unsupported operating system: $os (supported: Linux, macOS)" >&2
        exit 1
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
        echo "Unsupported architecture for $platform: $machine" >&2
        exit 1
        ;;
esac

if [ "$VERSION" = "latest" ]; then
    latest_url=$(curl -fsSLI -o /dev/null -w '%{url_effective}' \
        "https://github.com/$REPO/releases/latest")
    tag=${latest_url##*/}
    case "$tag" in
        v[0-9]*)
            ;;
        *)
            echo "Could not determine the latest release tag (got: $tag)" >&2
            exit 1
            ;;
    esac
else
    case "$VERSION" in
        v*)
            tag=$VERSION
            ;;
        *)
            tag="v$VERSION"
            ;;
    esac
    case "$tag" in
        v[0-9]*)
            ;;
        *)
            echo "Invalid version: $VERSION" >&2
            exit 2
            ;;
    esac
fi

version=${tag#v}
asset="camoai-${version}-${platform}-${arch}.tar.gz"
model_asset="camoai-pii-minilm.tar.gz"
base_url="https://github.com/$REPO/releases/download/$tag"

tmpdir=$(mktemp -d "${TMPDIR:-/tmp}/camoai-install.XXXXXX")
cleanup() {
    rm -rf "$tmpdir"
}
trap cleanup EXIT INT TERM

echo "Downloading CamoAI $tag for $platform-$arch..."
curl -fsSL --retry 3 "$base_url/$asset" -o "$tmpdir/$asset"
echo "Downloading CamoAI PII MiniLM model..."
curl -fsSL --retry 3 "$base_url/$model_asset" -o "$tmpdir/$model_asset"
curl -fsSL --retry 3 "$base_url/SHA256SUMS" -o "$tmpdir/SHA256SUMS"

verify_checksum() {
    target=$1
    expected=$(awk -v target="$target" '
        {
            name = $2
            sub(/^\.\//, "", name)
            if (name == target) {
                print $1
                exit
            }
        }
    ' "$tmpdir/SHA256SUMS")
    if [ -z "$expected" ]; then
        echo "No checksum entry for $target in SHA256SUMS" >&2
        exit 1
    fi
    case "$expected" in
        *[!0-9a-fA-F]*)
            echo "Invalid checksum entry for $target in SHA256SUMS" >&2
            exit 1
            ;;
    esac
    if [ "${#expected}" -ne 64 ]; then
        echo "Invalid checksum entry for $target in SHA256SUMS" >&2
        exit 1
    fi

    (
        cd "$tmpdir"
        printf '%s  %s\n' "$expected" "$target" | sha256_check >/dev/null
    ) || {
        echo "Checksum verification failed for $target" >&2
        exit 1
    }
}

verify_checksum "$asset"
verify_checksum "$model_asset"

tar -xzf "$tmpdir/$asset" -C "$tmpdir"
bundle="$tmpdir/camoai-${version}-${platform}-${arch}"
if [ ! -x "$bundle/bin/camoai" ]; then
    echo "Archive $asset does not contain bin/camoai" >&2
    exit 1
fi

mkdir -p "$tmpdir/model"
tar -xzf "$tmpdir/$model_asset" -C "$tmpdir/model"
for required in config.json tokenizer.json model_int8.onnx camoai.ner.json LICENSE NOTICE; do
    if [ ! -f "$tmpdir/model/$required" ]; then
        echo "Model archive $model_asset does not contain $required" >&2
        exit 1
    fi
done

libexec="$PREFIX/lib/camoai"
bindir="$PREFIX/bin"
staged="$libexec.new"

rm -rf "$staged"
mkdir -p "$staged" "$bindir"
cp -R "$bundle/bin" "$bundle/lib" "$staged/"
for doc in LICENSE NOTICE RUNNING.md; do
    if [ -f "$bundle/$doc" ]; then
        cp "$bundle/$doc" "$staged/"
    fi
done
mkdir -p "$staged/models/camoai"
cp -R "$tmpdir/model/." "$staged/models/camoai/"
rm -rf "$libexec"
mv "$staged" "$libexec"

wrapper="$bindir/camoai"
cat > "$wrapper" <<EOF
#!/bin/sh
if [ -z "\${CAMOAI_CONFIG:-}" ] && [ -f "$libexec/models/camoai/camoai.ner.json" ]; then
    CAMOAI_CONFIG="$libexec/models/camoai/camoai.ner.json"
    export CAMOAI_CONFIG
fi
exec "$libexec/bin/camoai" "\$@"
EOF
chmod 755 "$wrapper"

if ! "$wrapper" --help >/dev/null 2>&1; then
    echo "Installed binary failed to start: $wrapper" >&2
    exit 1
fi

echo "Installed CamoAI $tag to $libexec"
echo "Command: $wrapper"
case ":$PATH:" in
    *":$bindir:"*)
        ;;
    *)
        echo
        echo "Add $bindir to your PATH, for example:"
        echo "  export PATH=\"$bindir:\$PATH\""
        ;;
esac

#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0
# Package a built camoai binary and its non-system runtime libraries into a
# relocatable release archive.

set -euo pipefail

binary=""
version=""
platform=""
arch=""
out_dir="dist"
onnxruntime_root=""

usage() {
    echo "usage: $0 --binary PATH --version VERSION --platform linux|macos --arch ARCH [--onnxruntime-root DIR] [--out-dir DIR]" >&2
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --binary)
            binary=${2:?}
            shift 2
            ;;
        --version)
            version=${2:?}
            shift 2
            ;;
        --platform)
            platform=${2:?}
            shift 2
            ;;
        --arch)
            arch=${2:?}
            shift 2
            ;;
        --onnxruntime-root)
            onnxruntime_root=${2:?}
            shift 2
            ;;
        --out-dir)
            out_dir=${2:?}
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage
            exit 2
            ;;
    esac
done

if [ -z "$binary" ] || [ -z "$version" ] || [ -z "$platform" ] || [ -z "$arch" ]; then
    usage
    exit 2
fi
if [ ! -x "$binary" ]; then
    echo "Binary is missing or not executable: $binary" >&2
    exit 1
fi
case "$platform" in
    linux|macos) ;;
    *)
        echo "Unsupported platform: $platform" >&2
        exit 2
        ;;
esac
case "$version" in
    *[!0-9A-Za-z._+-]*|"")
        echo "Invalid version: $version" >&2
        exit 2
        ;;
esac
if [ -n "$onnxruntime_root" ] && [ ! -d "$onnxruntime_root/lib" ]; then
    echo "ONNX Runtime root is missing lib/: $onnxruntime_root" >&2
    exit 1
fi

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
name="camoai-${version}-${platform}-${arch}"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
bundle="$stage/$name"

mkdir -p "$bundle/bin" "$bundle/lib"
cp "$binary" "$bundle/bin/camoai"
chmod 755 "$bundle/bin/camoai"
cp "$repo_root/LICENSE" "$repo_root/NOTICE" "$bundle/"

cat > "$bundle/RUNNING.md" <<EOF
# CamoAI ${version} (${platform}-${arch})

This archive contains the \`camoai\` executable in \`bin/\` and its non-system
runtime libraries in \`lib/\`. Keep \`bin/\` and \`lib/\` together.

\`\`\`sh
cd ${name}
./bin/camoai --help
CAMOAI_API_KEY=sk-... ./bin/camoai
\`\`\`

The server listens on \`http://127.0.0.1:8080\` by default. See
https://github.com/sailomon/camoai for configuration and client setup.
Optional OCR support calls the \`tesseract\` executable from \`PATH\` when
\`privacy.ocr\` is configured.
EOF

if [ "$platform" = "linux" ]; then
    if ! command -v patchelf >/dev/null 2>&1; then
        echo "patchelf is required to package Linux binaries" >&2
        exit 1
    fi

    # Stage ONNX Runtime libraries (including providers shared libraries)
    # before dependency discovery so the binary's bundled RPATH can resolve
    # them from bundle/lib. Preserve symlink chains: copy real files before
    # links, never chmod a symlink (chmod follows it to a target that may not
    # be staged yet, aborting under set -e), and verify every link resolves
    # inside bundle/lib.
    if [ -n "$onnxruntime_root" ]; then
        ort_link_target() {
            local target
            target=$(readlink "$1") || return 1
            case "$target" in
                ./*) target=${target#./} ;;
            esac
            case "$target" in
                ""|/*|*/*|..) return 1 ;;
            esac
            printf '%s\n' "$target"
        }

        stage_ort_entry() {
            local src=$1
            local base dest
            base=$(basename "$src")
            dest="$bundle/lib/$base"
            if [ -L "$src" ]; then
                if [ ! -e "$dest" ] && [ ! -L "$dest" ]; then
                    cp -P "$src" "$dest" || return 1
                fi
            elif [ ! -e "$dest" ]; then
                cp -L "$src" "$dest" || return 1
                chmod u+w "$dest" || return 1
            fi
        }

        stage_ort_chain() {
            local src=$1
            local dir target link next hops=0
            dir=$(dirname "$src")
            target=$src
            while [ -L "$target" ]; do
                next=$(ort_link_target "$target") || return 1
                target="$dir/$next"
                hops=$((hops + 1))
                [ "$hops" -le 16 ] || return 1
            done
            [ -f "$target" ] || return 1
            stage_ort_entry "$target" || return 1
            link=$src
            while [ -L "$link" ]; do
                next=$(ort_link_target "$link") || return 1
                stage_ort_entry "$link" || return 1
                link="$dir/$next"
            done
        }

        verify_ort_lib() {
            local current=$1
            local next hops=0
            while [ -L "$bundle/lib/$current" ]; do
                next=$(ort_link_target "$bundle/lib/$current") || return 1
                current=$next
                hops=$((hops + 1))
                [ "$hops" -le 16 ] || return 1
            done
            [ -f "$bundle/lib/$current" ]
        }

        for lib in "$onnxruntime_root"/lib/libonnxruntime*.so*; do
            [ -e "$lib" ] || [ -L "$lib" ] || continue
            if ! stage_ort_chain "$lib"; then
                echo "Invalid ONNX Runtime library or symlink chain: $lib" >&2
                exit 1
            fi
        done

        for lib in "$onnxruntime_root"/lib/libonnxruntime*.so*; do
            [ -e "$lib" ] || [ -L "$lib" ] || continue
            base=$(basename "$lib")
            if ! verify_ort_lib "$base"; then
                echo "Unresolved ONNX Runtime library in bundle: $base" >&2
                exit 1
            fi
        done
    fi

    # Use the final bundle layout while discovering dependencies so ldd sees
    # staged ONNX Runtime libraries and the relocatable RPATHs.
    for lib in "$bundle"/lib/*; do
        [ -f "$lib" ] || continue
        [ ! -L "$lib" ] || continue
        patchelf --set-rpath '$ORIGIN' "$lib"
    done
    patchelf --set-rpath '$ORIGIN/../lib' "$bundle/bin/camoai"

    # Keep glibc and the dynamic loader from the target system; bundle every
    # other shared library and make the bundle self-contained via $ORIGIN.
    while IFS= read -r line; do
        case "$line" in
            *"=>"*) ;;
            *) continue ;;
        esac
        lib=${line#*=> }
        lib=${lib%% (*}
        [ -n "$lib" ] || continue
        base=$(basename "$lib")
        case "$base" in
            libc.so.*|libm.so.*|libmvec.so.*|libpthread.so.*|libdl.so.*|\
            librt.so.*|libresolv.so.*|libutil.so.*|ld-linux*|linux-vdso*)
                continue
                ;;
        esac
        if [ ! -e "$bundle/lib/$base" ]; then
            cp -L "$lib" "$bundle/lib/$base"
            chmod u+w "$bundle/lib/$base"
        fi
    done < <(ldd "$bundle/bin/camoai")

    for lib in "$bundle"/lib/*; do
        [ -f "$lib" ] || continue
        [ ! -L "$lib" ] || continue
        patchelf --set-rpath '$ORIGIN' "$lib"
    done
    patchelf --set-rpath '$ORIGIN/../lib' "$bundle/bin/camoai"

    ldd_output=$(ldd "$bundle/bin/camoai")
    if grep -Fq "not found" <<< "$ldd_output"; then
        echo "Linux binary has unresolved shared library dependencies" >&2
        exit 1
    fi
    if ! grep -Fq "$bundle/bin/../lib/" <<< "$ldd_output"; then
        echo "Bundled Linux libraries are not resolved through the binary RPATH" >&2
        exit 1
    fi
elif [ "$platform" = "macos" ]; then
    mac_libs=()

    copy_mac_lib() {
        local src=$1
        local base dest dep
        base=$(basename "$src")
        dest="$bundle/lib/$base"
        [ -f "$dest" ] && return 0
        cp -L "$src" "$dest"
        chmod u+w "$dest"
        install_name_tool -id "@rpath/$base" "$dest"
        install_name_tool -add_rpath "@loader_path" "$dest" 2>/dev/null || true
        mac_libs+=("$dest")
        # A dylib's first otool -L entry is its own install name.
        while IFS= read -r dep; do
            handle_mac_dep "$dest" "$src" "$dep"
        done < <(otool -L "$src" | awk 'NR > 2 {print $1}')
    }

    handle_mac_dep() {
        local target=$1
        local origin=$2
        local dep=$3
        local src base
        case "$dep" in
            @rpath/*)
                [ -n "$onnxruntime_root" ] || return 0
                base=$(basename "$dep")
                src="$onnxruntime_root/lib/$base"
                if [ -f "$src" ] && [ ! -f "$bundle/lib/$base" ]; then
                    copy_mac_lib "$src"
                fi
                return 0
                ;;
            /usr/lib/*|/System/Library/*|@executable_path/*)
                return 0
                ;;
            @loader_path/*)
                src="$(dirname "$origin")/${dep#@loader_path/}"
                ;;
            /*)
                src=$dep
                ;;
            *)
                return 0
                ;;
        esac
        if [ ! -f "$src" ]; then
            echo "Missing macOS dependency for $target: $dep (resolved to $src)" >&2
            exit 1
        fi
        base=$(basename "$src")
        copy_mac_lib "$src"
        install_name_tool -change "$dep" "@rpath/$base" "$target"
    }

    while IFS= read -r dep; do
        handle_mac_dep "$bundle/bin/camoai" "$bundle/bin/camoai" "$dep"
    done < <(otool -L "$bundle/bin/camoai" | awk 'NR > 1 {print $1}')
    if ! install_name_tool -add_rpath "@executable_path/../lib" "$bundle/bin/camoai" 2>/dev/null; then
        install_name_tool -rpath "@loader_path/../lib" "@executable_path/../lib" \
            "$bundle/bin/camoai" 2>/dev/null || true
    fi

    if grep -Eq '(/opt/homebrew/|/usr/local/)' < <(otool -L "$bundle/bin/camoai"); then
        echo "macOS binary still references build-machine libraries" >&2
        exit 1
    fi
    for lib in "${mac_libs[@]}"; do
        if grep -Eq '(/opt/homebrew/|/usr/local/)' < <(otool -L "$lib"); then
            echo "Bundled macOS library still references build-machine libraries: $lib" >&2
            exit 1
        fi
    done

    for lib in "${mac_libs[@]}"; do
        codesign --force --sign - "$lib"
    done
    codesign --force --sign - "$bundle/bin/camoai"
fi

if [ -n "$onnxruntime_root" ]; then
    mkdir -p "$bundle/licenses/onnxruntime"
    for doc in LICENSE ThirdPartyNotices.txt; do
        if [ -f "$onnxruntime_root/$doc" ]; then
            cp "$onnxruntime_root/$doc" "$bundle/licenses/onnxruntime/$doc"
        fi
    done
fi

# Verify the packaged executable can start before producing the archive.
"$bundle/bin/camoai" --help >/dev/null

mkdir -p "$out_dir"
archive="$out_dir/${name}.tar.gz"
COPYFILE_DISABLE=1 tar -czf "$archive" -C "$stage" "$name"
echo "$archive"

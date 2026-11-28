#!/usr/bin/env bash
# Installs development tools only in this checkout. No sudo or system changes.
set -euo pipefail
project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
tool_dir="$project_root/.tools"
mkdir -p "$tool_dir/downloads"
export RUSTUP_HOME="$tool_dir/rustup"
export CARGO_HOME="$tool_dir/cargo"
curl --fail --location --proto '=https' --tlsv1.2 https://sh.rustup.rs -o "$tool_dir/downloads/rustup-init.sh"
sh "$tool_dir/downloads/rustup-init.sh" -y --no-modify-path --profile minimal --default-toolchain 1.90.0 --component rustfmt --component clippy
node_version=v22.14.0
archive="node-$node_version-linux-x64.tar.xz"
curl --fail --location --proto '=https' --tlsv1.2 "https://nodejs.org/dist/$node_version/$archive" -o "$tool_dir/downloads/$archive"
curl --fail --location --proto '=https' --tlsv1.2 "https://nodejs.org/dist/$node_version/SHASUMS256.txt" -o "$tool_dir/downloads/node-SHASUMS256.txt"
(cd "$tool_dir/downloads" && awk -v archive="$archive" '$2 == archive' node-SHASUMS256.txt | sha256sum --check --strict)
tar -xf "$tool_dir/downloads/$archive" -C "$tool_dir"
ln -sfn "node-$node_version-linux-x64" "$tool_dir/node"
printf 'Toolchain locale pronta. Usa: source packaging/dev-env.sh\n'

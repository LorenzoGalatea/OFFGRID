# Source from bash: source packaging/dev-env.sh
_offgrid_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
export RUSTUP_HOME="$_offgrid_root/.tools/rustup"
export CARGO_HOME="$_offgrid_root/.tools/cargo"
export PATH="$_offgrid_root/.tools/cargo/bin:$_offgrid_root/.tools/node/bin:$PATH"
unset _offgrid_root

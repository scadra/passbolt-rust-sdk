#!/usr/bin/env bash
# Build the Python wheel of passbolt-ffi for one version (before|after|after-2|after-3|after-4|after-5|after-6) and install it in sdk/<v>/venv.
# Recipe of .github/workflows/sdk.yml (python job): maturin build --release --locked, release
# profile NOT stripped (maturin reads the UniFFI metadata of the library), from crates/passbolt-ffi.
# Difference with the CI: no `--features gopenpgp` for "after", "after-2", "after-3", "after-4", "after-5" and "after-6" (no Go on this machine), see README.
# The sources are a git worktree of this repository at the commit of sdk/versions.json, created in
# sdk/<v>/src on the first build (remove it with `git worktree remove --force sdk/<v>/src`).
set -euo pipefail
v="$1"
here="$(cd "$(dirname "$0")/.." && pwd)"
dir="$here/$v"
repo="$(git -C "$here" rev-parse --show-toplevel)"
commit="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))[sys.argv[2]]["commit"])' "$here/versions.json" "$v")"
if [[ ! -e "$dir/src/.git" ]]; then
  git -C "$repo" worktree add --detach "$dir/src" "$commit"
fi
actual="$(git -C "$dir/src" rev-parse HEAD)"
if [[ "$actual" != "$(git -C "$repo" rev-parse "$commit^{commit}")" ]]; then
  echo "$dir/src is at $actual, not $commit (sdk/versions.json)" >&2
  exit 1
fi
export CARGO_TARGET_DIR="$dir/target"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-8}"
export CARGO_PROFILE_RELEASE_STRIP=false
start=$(date +%s)
rm -rf "$dir/dist"
( cd "$dir/src/crates/passbolt-ffi" && uvx --from 'maturin>=1.8,<2' maturin build --release --locked --out "$dir/dist" --interpreter python3 )
end=$(date +%s)
echo "$v: build ${CARGO_BUILD_JOBS} jobs, $((end - start)) s" | tee "$dir/build-time.txt"
rm -rf "$dir/venv"
uv venv --python python3 "$dir/venv"
uv pip install --python "$dir/venv/bin/python" "$dir"/dist/*.whl

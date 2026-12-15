#!/usr/bin/env bash
set -euo pipefail
umask 022
cd "$(dirname "$0")/.."
[[ $(uname -s) == Linux && $(uname -m) == x86_64 ]]
[[ -f Cargo.lock && ! -e dist ]]
cargo build --locked --offline --release
version=$(target/release/execbudget --version)
version=${version#execbudget }
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+([-][a-zA-Z0-9.]+)?$ ]]
name="execbudget-$version-linux-x86_64"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/$name/docs" "$work/$name/reference"
install -m 755 target/release/execbudget "$work/$name/execbudget"
install -m 644 README.md LICENSE "$work/$name/"
install -m 644 docs/*.md "$work/$name/docs/"
install -m 644 reference/*.py reference/*.json reference/*.c "$work/$name/reference/"
mkdir dist
TZ=UTC tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -C "$work" -cf - "$name" | gzip -n > "dist/$name.tar.gz"
(cd dist && sha256sum "$name.tar.gz" > SHA256SUMS)

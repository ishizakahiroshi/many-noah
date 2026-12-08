#!/bin/sh
# Install Many Noah from an offline kit built by scripts/make_kit.py.
# Run as root on the target host: sh install.sh
# Needs python3 (3.11 or later), sha256sum, tar and unzip support in Python.
set -eu
kit=$(cd "$(dirname "$0")" && pwd)
prefix=${NOAH_PREFIX:-/opt/many-noah}
bin=${NOAH_BIN:-/usr/local/bin/many-noah}
py=$(command -v python3)
cd "$kit"
sha256sum --check --quiet --strict SHA256SUMS
"$py" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' || {
  echo "python3 3.11 or later is required" >&2; exit 1; }
tag=$("$py" -c 'import sys; print("cp%d%d" % sys.version_info[:2])')
arch=$(uname -m)
stage="$prefix.new"
rm -rf "$stage"
mkdir -p "$stage/lib"
tar -xzf many-noah-src.tar.gz -C "$stage"
mv "$stage/many_noah_src" "$stage/src"
found=0
for wheel in wheels/*.whl; do
  case "$wheel" in *"$arch"*|*-none-any.whl) ;; *) continue ;; esac
  case "$wheel" in *-abi3-*|*-none-*|*-"$tag"-*) ;; *) continue ;; esac
  "$py" -m zipfile -e "$wheel" "$stage/lib"
  found=$((found + 1))
done
[ "$found" -gt 0 ] || { echo "no wheel matches $tag $arch" >&2; exit 1; }
cp COMMIT "$stage/COMMIT"
chmod -R go-w "$stage"
"$py" -I -c "import sys; sys.path[:0] = ['$stage/lib', '$stage/src']; import cryptography, many_noah.host"
if [ -e "$prefix" ]; then
  rm -rf "$prefix.old"
  mv "$prefix" "$prefix.old"
fi
mv "$stage" "$prefix"
cat > "$bin.new" <<EOF
#!/bin/sh
exec $py -I -c "import sys; sys.path[:0] = ['$prefix/lib', '$prefix/src']; sys.argv[0] = 'many-noah'; from many_noah.__main__ import main; sys.exit(main())" "\$@"
EOF
chmod 0755 "$bin.new"
mv "$bin.new" "$bin"
echo "installed many-noah $(cat "$prefix/COMMIT") to $prefix"

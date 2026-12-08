#!/bin/sh
# Install Many Noah from an offline kit built by scripts/make_kit.py.
# Run as root on the target host with the kit fingerprint recorded when the kit
# was built (the SHA-256 of SHA256SUMS), taken from a trusted place, not from
# the kit itself:
#   sha256sum SHA256SUMS        # compare with the recorded value first
#   sh install.sh <fingerprint>
# Needs python3 (3.11 or later), sha256sum and tar.
set -eu
[ $# -eq 1 ] || { echo "usage: sh install.sh <sha256 of SHA256SUMS>" >&2; exit 2; }
expected=$1
case "$expected" in
  *[!0-9a-f]*|"") echo "the fingerprint is 64 lowercase hex digits" >&2; exit 2 ;;
esac
[ ${#expected} -eq 64 ] || { echo "the fingerprint is 64 lowercase hex digits" >&2; exit 2; }
kit=$(cd "$(dirname "$0")" && pwd)
prefix=${NOAH_PREFIX:-/opt/many-noah}
bin=${NOAH_BIN:-/usr/local/bin/many-noah}
py=$(command -v python3) || { echo "python3 is required" >&2; exit 1; }
for value in "$prefix" "$bin" "$py"; do
  case "$value" in
    /*) ;;
    *) echo "paths must be absolute" >&2; exit 2 ;;
  esac
  case "$value" in
    *[!A-Za-z0-9/._-]*|*/../*|*/..|*//*) echo "unsupported characters in $value" >&2; exit 2 ;;
  esac
done
case "$prefix" in
  /|/usr|/usr/*|/etc|/etc/*|/bin|/sbin|/lib|/lib/*|/home|/root|/var) echo "choose a dedicated prefix" >&2; exit 2 ;;
esac
cd "$kit"
actual=$(sha256sum SHA256SUMS | cut -d' ' -f1)
[ "$actual" = "$expected" ] || { echo "kit fingerprint does not match; nothing was installed" >&2; exit 1; }
sha256sum --check --quiet --strict SHA256SUMS
# Only the files that the fingerprinted list names may be installed.
if [ -n "$(find . -mindepth 1 ! -type d ! -type f -print)" ]; then
  echo "the kit holds links or special files; nothing was installed" >&2; exit 1
fi
listed=$(cut -c67- SHA256SUMS | LC_ALL=C sort)
present=$(find . -mindepth 1 -type f ! -path ./SHA256SUMS -print | sed 's|^\./||' | LC_ALL=C sort)
[ "$listed" = "$present" ] || { echo "the kit holds files that SHA256SUMS does not list; nothing was installed" >&2; exit 1; }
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
#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
out=${1:-"$PWD/dist"}
arch=${2:-amd64}
case "$arch" in amd64|arm64|armhf|i386|all) ;; *) echo "unknown Debian architecture: $arch" >&2; exit 2;; esac
mkdir -p "$out"
out=$(cd "$out" && pwd)
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT HUP INT TERM
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-1797033600}
version=1.0.0
package="$stage/deb"
mkdir -p "$package/DEBIAN" "$package/usr/bin" "$package/usr/lib/qwen4-protection-sane"
cat > "$package/DEBIAN/control" <<CONTROL
Package: qwen4-protection-sane
Version: $version
Architecture: $arch
Maintainer: qwen4-protection-sane project
Homepage: https://github.com/staccDOTsol/qwen4-protection-sane
Depends: python3 (>= 3.10)
Section: utils
Priority: optional
Description: qwen4-protection-sane defensive protection loop and fleet CLI
 Defensive-only local protection loop plus the signed fleet substrate CLI.
 No background service, privileged checks, lateral movement, or remote repairs.
CONTROL
# Explicit allowlist of sane runtime modules (never glob *.py so support.py,
# test_*.py, and local helper scripts cannot leak into the Debian package).
RUNTIME_MODULES="
actions.py
adapter.py
catalog.py
crypto_env.py
daemon.py
egress.py
fleet.py
hostcap.py
identity.py
inventory.py
lan.py
mode.py
models.py
nashism.py
pilot.py
protection.py
ratios.py
scope.py
verify.py
version.py
workers.py
"
for m in $RUNTIME_MODULES; do
  if [ ! -f "$m" ]; then
    echo "missing allowlisted runtime module: $m" >&2
    exit 1
  fi
  cp "$m" "$package/usr/lib/qwen4-protection-sane/"
done
cat > "$package/usr/bin/qwen4-protection-sane" <<'LAUNCHER'
#!/bin/sh
set -eu
lib="$(dirname "$0")/../lib/qwen4-protection-sane"
exec /usr/bin/python3 -I -c 'import runpy,sys; path=sys.argv.pop(1);sys.path.insert(0,path);runpy.run_path(path+"/protection.py",run_name="__main__")' "$lib" "$@"
LAUNCHER
chmod 0755 "$package/usr/bin/qwen4-protection-sane"
cat > "$package/usr/bin/qwen4-fleet" <<'LAUNCHER'
#!/bin/sh
set -eu
lib="$(dirname "$0")/../lib/qwen4-protection-sane"
exec /usr/bin/python3 -I -c 'import runpy,sys; path=sys.argv.pop(1);sys.path.insert(0,path);runpy.run_path(path+"/fleet.py",run_name="__main__")' "$lib" "$@"
LAUNCHER
chmod 0755 "$package/usr/bin/qwen4-fleet"
# GitHub sanitizes '~' in release asset names, which would desync published
# checksums from the downloaded filename. Normalize '~' to '-' in filenames.
sversion=$(printf '%s' "$version" | tr '~' '-')
name=qwen4-protection-sane_${sversion}_${arch}.deb
dpkg-deb --root-owner-group --build "$package" "$out/$name"
(cd "$out"; sha256sum "$name" > "$name.sha256")
echo "built $out/$name"

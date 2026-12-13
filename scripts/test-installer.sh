#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
temporary=$(mktemp -d "${TMPDIR:-/tmp}/wifistriker-installer-test.XXXXXX")
cleanup() {
    rm -rf "$temporary"
}
trap cleanup EXIT

target=x86_64-unknown-linux-musl
release_dir="$temporary/release"
prefix="$temporary/prefix"
mkdir -p "$release_dir/package"

cargo build --quiet --manifest-path "$repo_root/Cargo.toml"
cp "$repo_root/target/debug/wifistriker" "$release_dir/package/wifistriker"
cp "$repo_root/packaging/wifistriker-privileged" "$release_dir/package/"
cp "$repo_root/packaging/wifistriker.desktop.in" "$release_dir/package/"
cp "$repo_root/packaging/wifistriker.svg" "$release_dir/package/"
tar -C "$release_dir/package" -czf "$release_dir/wifistriker-$target.tar.gz" .
(
    cd "$release_dir"
    sha256sum "wifistriker-$target.tar.gz" > "wifistriker-$target.tar.gz.sha256"
)

WIFISTRIKER_ARCH=x86_64 \
WIFISTRIKER_SKIP_DEPENDENCIES=1 \
WIFISTRIKER_RELEASE_BASE_URL="file://$release_dir" \
WIFISTRIKER_ALLOW_INSECURE=1 \
    sh "$repo_root/install.sh" --prefix "$prefix"

"$prefix/bin/wifistriker" --version
test -f "$prefix/share/applications/wifistriker.desktop"
test -f "$prefix/share/icons/hicolor/scalable/apps/wifistriker.svg"
test -x "$prefix/libexec/wifistriker-privileged"
grep -Fq "Exec=$prefix/bin/wifistriker" "$prefix/share/applications/wifistriker.desktop"
if command -v desktop-file-validate >/dev/null 2>&1; then
    desktop-file-validate "$prefix/share/applications/wifistriker.desktop"
fi

WIFISTRIKER_PREFIX="$prefix" sh "$repo_root/install.sh" --uninstall
test ! -e "$prefix/bin/wifistriker"
test ! -e "$prefix/libexec/wifistriker-privileged"
test ! -e "$prefix/share/applications/wifistriker.desktop"
test ! -e "$prefix/share/icons/hicolor/scalable/apps/wifistriker.svg"

if [ "${WIFISTRIKER_TEST_SYSTEM_INSTALL:-0}" = "1" ]; then
    system_prefix="/opt/wifistriker-installer-test-$$"
    sudo install -d -m 0755 "$system_prefix"
    WIFISTRIKER_ARCH=x86_64 \
    WIFISTRIKER_SKIP_DEPENDENCIES=1 \
    WIFISTRIKER_PRIVILEGE_SETUP=1 \
    WIFISTRIKER_RELEASE_BASE_URL="file://$release_dir" \
    WIFISTRIKER_ALLOW_INSECURE=1 \
        sh "$repo_root/install.sh" --prefix "$system_prefix"

    test "$(stat -c %u "$system_prefix/libexec/wifistriker-privileged")" = "0"
    test "$(stat -c %a "$system_prefix/libexec/wifistriker-privileged")" = "755"
    sudo visudo -cf "/etc/sudoers.d/wifistriker-$(id -u)" >/dev/null
    set +e
    helper_output=$(sudo -n "$system_prefix/libexec/wifistriker-privileged" 2>&1)
    helper_status=$?
    set -e
    test "$helper_status" -ne 0
    grep -Fq "unsupported action or argument count" <<<"$helper_output"

    WIFISTRIKER_PREFIX="$system_prefix" \
    WIFISTRIKER_PRIVILEGE_SETUP=1 \
        sh "$repo_root/install.sh" --uninstall
    test ! -e "/etc/sudoers.d/wifistriker-$(id -u)"
    sudo find "$system_prefix" -depth -type d -empty -delete
fi

printf '%s\n' "Installer smoke test passed."

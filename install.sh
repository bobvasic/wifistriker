#!/bin/sh
set -eu

REPOSITORY="bobvasic/wifistriker"
PREFIX=${WIFISTRIKER_PREFIX:-/usr/local}
RELEASE=${WIFISTRIKER_VERSION:-latest}
SKIP_DEPENDENCIES=${WIFISTRIKER_SKIP_DEPENDENCIES:-0}
ARCH_OVERRIDE=${WIFISTRIKER_ARCH:-}
BASE_URL_OVERRIDE=${WIFISTRIKER_RELEASE_BASE_URL:-}
ALLOW_INSECURE=${WIFISTRIKER_ALLOW_INSECURE:-0}
PRIVILEGE_SETUP=${WIFISTRIKER_PRIVILEGE_SETUP:-auto}
UNINSTALL=0

say() {
    printf '%s\n' "[WiFiStriker] $*"
}

fail() {
    printf '%s\n' "[WiFiStriker] ERROR: $*" >&2
    exit 1
}

usage() {
    cat <<'EOF'
WiFiStriker installer

Usage: install.sh [options]

Options:
  --prefix PATH         Installation prefix (default: /usr/local)
  --release VERSION     Release tag such as v0.1.0 (default: latest)
  --skip-dependencies   Do not install missing host utilities
  --no-privilege-setup  Do not configure the scoped passwordless helper
  --uninstall           Remove the application, launcher, and icon
  -h, --help            Show this help

Environment equivalents:
  WIFISTRIKER_PREFIX
  WIFISTRIKER_VERSION
  WIFISTRIKER_SKIP_DEPENDENCIES=1
  WIFISTRIKER_PRIVILEGE_SETUP=0
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --prefix)
            [ "$#" -ge 2 ] || fail "--prefix requires a path"
            PREFIX=$2
            shift 2
            ;;
        --release)
            [ "$#" -ge 2 ] || fail "--release requires a version"
            RELEASE=$2
            shift 2
            ;;
        --skip-dependencies)
            SKIP_DEPENDENCIES=1
            shift
            ;;
        --no-privilege-setup)
            PRIVILEGE_SETUP=0
            shift
            ;;
        --uninstall)
            UNINSTALL=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            fail "unknown option: $1"
            ;;
    esac
done

case "$PREFIX" in
    /*) ;;
    *) fail "installation prefix must be an absolute path" ;;
esac
case "$PREFIX" in
    *[!A-Za-z0-9_./-]*) fail "installation prefix contains unsupported characters" ;;
esac
case "$RELEASE" in
    *[!A-Za-z0-9._-]*) fail "release version contains unsupported characters" ;;
esac
case "$SKIP_DEPENDENCIES:$ALLOW_INSECURE" in
    0:0|0:1|1:0|1:1) ;;
    *) fail "installer boolean environment values must be 0 or 1" ;;
esac
case "$PRIVILEGE_SETUP" in
    auto)
        if [ "$PREFIX" = "/usr/local" ]; then
            PRIVILEGE_SETUP=1
        else
            PRIVILEGE_SETUP=0
        fi
        ;;
    0|1) ;;
    *) fail "WIFISTRIKER_PRIVILEGE_SETUP must be auto, 0, or 1" ;;
esac

if [ "$(id -u)" -eq 0 ]; then
    SYSTEM_ROOT=""
elif command -v sudo >/dev/null 2>&1; then
    SYSTEM_ROOT="sudo"
else
    SYSTEM_ROOT=""
fi

as_system_root() {
    if [ -n "$SYSTEM_ROOT" ]; then
        "$SYSTEM_ROOT" "$@"
    else
        "$@"
    fi
}

if [ -d "$PREFIX" ] && [ -w "$PREFIX" ]; then
    INSTALL_ROOT=""
elif [ ! -e "$PREFIX" ] && [ -w "$(dirname "$PREFIX")" ]; then
    INSTALL_ROOT=""
elif [ -n "$SYSTEM_ROOT" ]; then
    INSTALL_ROOT=$SYSTEM_ROOT
else
    fail "sudo is required to install into $PREFIX"
fi

as_install_root() {
    if [ -n "$INSTALL_ROOT" ]; then
        "$INSTALL_ROOT" "$@"
    else
        "$@"
    fi
}

remove_installation() {
    say "Removing application files from $PREFIX"
    as_install_root rm -f \
        "$PREFIX/bin/wifistriker" \
        "$PREFIX/libexec/wifistriker-privileged" \
        "$PREFIX/share/applications/wifistriker.desktop" \
        "$PREFIX/share/icons/hicolor/scalable/apps/wifistriker.svg"
    if [ "$PRIVILEGE_SETUP" -eq 1 ]; then
        runtime_uid=$(id -u)
        as_system_root rm -f "/etc/sudoers.d/wifistriker-$runtime_uid"
    fi
    say "Uninstalled. Engagement evidence under the user's data directory was preserved."
}

if [ "$UNINSTALL" -eq 1 ]; then
    remove_installation
    exit 0
fi

say "LEGAL NOTICE: authorized Wi-Fi testing only. You assume sole responsibility for all use."
say "The author and contributors disclaim liability to the maximum extent permitted by law."
say "Terms: https://github.com/$REPOSITORY/blob/main/DISCLAIMER.md"

missing_commands() {
    missing=""
    for command_name in aircrack-ng airodump-ng curl ip iw nmcli rfkill setpriv sudo timeout; do
        if ! command -v "$command_name" >/dev/null 2>&1; then
            missing="$missing $command_name"
        fi
    done
    printf '%s' "$missing"
}

install_dependencies() {
    missing=$(missing_commands)
    if [ -z "$missing" ]; then
        say "Host wireless utilities are already installed."
        return
    fi
    if [ "$SKIP_DEPENDENCIES" -eq 1 ]; then
        say "Dependency installation skipped; missing:$missing"
        return
    fi
    if [ "$(id -u)" -ne 0 ] && [ -z "$SYSTEM_ROOT" ]; then
        fail "sudo is required to install missing host utilities:$missing"
    fi

    say "Installing missing host wireless utilities:$missing"
    if command -v apt-get >/dev/null 2>&1; then
        as_system_root apt-get update
        as_system_root env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
            aircrack-ng curl iw iproute2 network-manager rfkill sudo ca-certificates
    elif command -v dnf >/dev/null 2>&1; then
        as_system_root dnf install -y aircrack-ng curl iw iproute NetworkManager util-linux sudo ca-certificates
    elif command -v pacman >/dev/null 2>&1; then
        as_system_root pacman -S --needed --noconfirm \
            aircrack-ng curl iw iproute2 networkmanager util-linux sudo ca-certificates
    elif command -v zypper >/dev/null 2>&1; then
        as_system_root zypper --non-interactive install \
            aircrack-ng curl iw iproute2 NetworkManager util-linux sudo ca-certificates
    else
        fail "unsupported package manager; install aircrack-ng, curl, iw, iproute2, NetworkManager, rfkill, and sudo"
    fi

    remaining=$(missing_commands)
    [ -z "$remaining" ] || fail "required commands are still missing:$remaining"
}

download() {
    source_url=$1
    destination=$2
    if command -v curl >/dev/null 2>&1; then
        curl --fail --location --silent --show-error --retry 3 \
            --output "$destination" "$source_url"
    elif command -v wget >/dev/null 2>&1; then
        wget --quiet --tries=3 --output-document="$destination" "$source_url"
    else
        fail "curl or wget is required"
    fi
}

verify_checksum() {
    checksum_file=$1
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum --check "$checksum_file"
    elif command -v shasum >/dev/null 2>&1; then
        shasum --algorithm 256 --check "$checksum_file"
    else
        fail "sha256sum or shasum is required to verify the release"
    fi
}

install_dependencies

machine=${ARCH_OVERRIDE:-$(uname -m)}
case "$machine" in
    x86_64|amd64) target="x86_64-unknown-linux-musl" ;;
    aarch64|arm64) target="aarch64-unknown-linux-musl" ;;
    *) fail "unsupported CPU architecture: $machine" ;;
esac

artifact="wifistriker-$target.tar.gz"
if [ -n "$BASE_URL_OVERRIDE" ]; then
    base_url=${BASE_URL_OVERRIDE%/}
else
    if [ "$RELEASE" = "latest" ]; then
        base_url="https://github.com/$REPOSITORY/releases/latest/download"
    else
        case "$RELEASE" in
            v*) release_tag=$RELEASE ;;
            *) release_tag="v$RELEASE" ;;
        esac
        base_url="https://github.com/$REPOSITORY/releases/download/$release_tag"
    fi
fi
case "$base_url" in
    https://*) ;;
    *) [ "$ALLOW_INSECURE" -eq 1 ] || fail "release URL must use HTTPS" ;;
esac

temporary=$(mktemp -d "${TMPDIR:-/tmp}/wifistriker-install.XXXXXX")
cleanup() {
    rm -rf "$temporary"
}
trap cleanup EXIT HUP INT TERM

say "Downloading $artifact"
download "$base_url/$artifact" "$temporary/$artifact"
download "$base_url/$artifact.sha256" "$temporary/$artifact.sha256"
(
    cd "$temporary"
    verify_checksum "$artifact.sha256"
)
tar -xzf "$temporary/$artifact" -C "$temporary"
[ -x "$temporary/wifistriker" ] || fail "release archive does not contain the executable"
[ -x "$temporary/wifistriker-privileged" ] || fail "release archive does not contain the privileged helper"

say "Installing native application into $PREFIX"
as_install_root install -d \
    "$PREFIX/bin" \
    "$PREFIX/libexec" \
    "$PREFIX/share/applications" \
    "$PREFIX/share/icons/hicolor/scalable/apps"
as_install_root install -m 0755 "$temporary/wifistriker" "$PREFIX/bin/wifistriker"
as_install_root install -m 0755 \
    "$temporary/wifistriker-privileged" \
    "$PREFIX/libexec/wifistriker-privileged"

if [ "$PRIVILEGE_SETUP" -eq 1 ]; then
    command -v visudo >/dev/null 2>&1 || fail "visudo is required for scoped privilege setup"
    install_user=$(id -un)
    install_uid=$(id -u)
    case "$install_user" in
        ""|*[!A-Za-z0-9_.-]*) fail "cannot configure privileges for this user name" ;;
    esac
    helper_directory=$PREFIX/libexec
    helper_owner=$(stat -c %u "$helper_directory")
    helper_mode=$(stat -c %a "$helper_directory")
    if [ "$helper_owner" -ne 0 ] || [ $((0$helper_mode & 022)) -ne 0 ]; then
        fail "refusing passwordless privilege setup because $helper_directory is not root-owned and protected"
    fi
    sudoers_file=$temporary/wifistriker-sudoers
    printf '%s ALL=(root) NOPASSWD: %s/libexec/wifistriker-privileged *\n' \
        "$install_user" "$PREFIX" > "$sudoers_file"
    as_system_root visudo -cf "$sudoers_file" >/dev/null
    as_system_root install -m 0440 \
        "$sudoers_file" "/etc/sudoers.d/wifistriker-$install_uid"
    say "Configured one-time, scoped Wi-Fi privileges for $install_user."
else
    say "Scoped passwordless privilege setup was skipped."
fi

sed "s|@PREFIX@|$PREFIX|g" \
    "$temporary/wifistriker.desktop.in" > "$temporary/wifistriker.desktop"
as_install_root install -m 0644 \
    "$temporary/wifistriker.desktop" \
    "$PREFIX/share/applications/wifistriker.desktop"
as_install_root install -m 0644 \
    "$temporary/wifistriker.svg" \
    "$PREFIX/share/icons/hicolor/scalable/apps/wifistriker.svg"

if command -v update-desktop-database >/dev/null 2>&1; then
    as_install_root update-desktop-database "$PREFIX/share/applications" >/dev/null 2>&1 || true
fi

installed_version=$("$PREFIX/bin/wifistriker" --version)
say "Installed $installed_version"
say "Run 'wifistriker' or open WiFiStriker from the application menu."
say "Run 'wifistriker --legal' to display the complete embedded legal notice."

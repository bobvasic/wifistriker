#!/bin/sh
set -eu

REPOSITORY="bobvasic/wifistriker"
# The workflow that builds and attests release archives.
SIGNER_WORKFLOW="$REPOSITORY/.github/workflows/release.yml"
PREFIX=${WIFISTRIKER_PREFIX:-/usr/local}
RELEASE=${WIFISTRIKER_VERSION:-latest}
SKIP_DEPENDENCIES=${WIFISTRIKER_SKIP_DEPENDENCIES:-0}
ARCH_OVERRIDE=${WIFISTRIKER_ARCH:-}
BASE_URL_OVERRIDE=${WIFISTRIKER_RELEASE_BASE_URL:-}
ALLOW_INSECURE=${WIFISTRIKER_ALLOW_INSECURE:-0}
PRIVILEGE_SETUP=${WIFISTRIKER_PRIVILEGE_SETUP:-auto}
ATTESTATION=${WIFISTRIKER_ATTESTATION:-auto}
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
  --prefix PATH           Installation prefix (default: /usr/local)
  --release VERSION       Release tag such as v1.2.0 (default: latest)
  --skip-dependencies     Do not install missing host utilities
  --no-privilege-setup    Do not configure the scoped passwordless helper
  --require-attestation   Stop unless the archive's build provenance is verified
  --no-attestation        Do not check build provenance
  --uninstall             Remove the application, launcher, and icon
  -h, --help              Show this help

Build provenance: when the GitHub CLI (gh) is installed and signed in, the
installer checks that the release archive was built by this project's release
workflow, and stops if that check fails. Without gh it says that the check was
not made and continues, unless --require-attestation is given.

Environment equivalents:
  WIFISTRIKER_PREFIX
  WIFISTRIKER_VERSION
  WIFISTRIKER_SKIP_DEPENDENCIES=1
  WIFISTRIKER_PRIVILEGE_SETUP=0
  WIFISTRIKER_ATTESTATION=auto|require|skip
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
        --require-attestation)
            ATTESTATION=require
            shift
            ;;
        --no-attestation)
            ATTESTATION=skip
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
case "$ATTESTATION" in
    auto|require|skip) ;;
    *) fail "WIFISTRIKER_ATTESTATION must be auto, require, or skip" ;;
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
        if [ "$ALLOW_INSECURE" -eq 1 ]; then
            curl --fail --location --silent --show-error --retry 3 \
                --output "$destination" "$source_url"
        else
            # A redirect must not leave HTTPS either.
            curl --fail --location --silent --show-error --retry 3 \
                --proto '=https' --proto-redir '=https' --tlsv1.2 \
                --output "$destination" "$source_url"
        fi
    elif command -v wget >/dev/null 2>&1; then
        # wget cannot hold redirects to one protocol; the release URL itself
        # was checked to be HTTPS.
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

# Releases before 1.2.0 were published without build provenance.
predates_attestations() {
    case "$1" in
        v0.*|v1.0.*|v1.1.*) return 0 ;;
        *) return 1 ;;
    esac
}

# The newest release tag as GitHub's API reports it, so that the provenance
# check can tie the archive to that tag. Prints nothing when it cannot be asked.
latest_release_tag() {
    [ "$ATTESTATION" != "skip" ] || return 0
    command -v gh >/dev/null 2>&1 || return 0
    tag=$(gh release view --repo "$REPOSITORY" --json tagName --jq .tagName 2>/dev/null) || return 0
    case "$tag" in
        *[!A-Za-z0-9._-]*) return 0 ;;
        v[0-9]*) printf '%s' "$tag" ;;
    esac
}

provenance_not_checked() {
    if [ "$ATTESTATION" = "require" ]; then
        fail "build provenance is required but could not be checked: $1"
    fi
    say "Build provenance was NOT checked: $1."
    say "The SHA-256 file is published beside the archive: it shows an intact download, not who built it."
}

# Checks that the archive was built by this project's release workflow, from
# the release tag when that is known. The attestation is looked up by the
# archive's digest, so an archive that was replaced has none.
verify_provenance() {
    archive=$1
    [ "$ATTESTATION" != "skip" ] || return 0
    if [ -n "$release_tag" ] && predates_attestations "$release_tag"; then
        provenance_not_checked "release $release_tag was published before releases carried attestations"
        return 0
    fi
    if ! command -v gh >/dev/null 2>&1; then
        provenance_not_checked "the GitHub CLI (gh) is not installed"
        return 0
    fi
    # Attestations can be verified from gh 2.49 on, and tied to a tag from
    # gh 2.68 on. An older gh must not be mistaken for a failed check.
    gh_usage=$(gh attestation verify --help 2>/dev/null) || gh_usage=""
    case "$gh_usage" in
        *--signer-workflow*) ;;
        *)
            provenance_not_checked "this GitHub CLI is too old to verify build provenance (2.49 or newer is needed)"
            return 0
            ;;
    esac
    set -- attestation verify "$archive" \
        --repo "$REPOSITORY" --signer-workflow "$SIGNER_WORKFLOW"
    verified_tag=""
    if [ -n "$release_tag" ]; then
        case "$gh_usage" in
            *--source-ref*)
                set -- "$@" --source-ref "refs/tags/$release_tag"
                verified_tag=$release_tag
                ;;
        esac
    fi
    if verification=$(gh "$@" 2>&1); then
        say "Build provenance verified: built by $SIGNER_WORKFLOW${verified_tag:+ from tag $verified_tag}."
        if [ -n "$release_tag" ] && [ -z "$verified_tag" ]; then
            say "This GitHub CLI cannot tie the check to tag $release_tag; version 2.68 or newer can."
        fi
        return 0
    else
        verification_status=$?
    fi
    if [ "$verification_status" -eq 4 ]; then
        provenance_not_checked "the GitHub CLI is not signed in (run 'gh auth login')"
        return 0
    fi
    printf '%s\n' "$verification" | sed 's/^/    /' >&2
    fail "build provenance check failed: gh found no valid attestation that $SIGNER_WORKFLOW built this archive${verified_tag:+ from tag $verified_tag}. WiFiStriker was not installed. If you have another reason to trust the archive, repeat with --no-attestation."
}

install_dependencies

machine=${ARCH_OVERRIDE:-$(uname -m)}
case "$machine" in
    x86_64|amd64) target="x86_64-unknown-linux-musl" ;;
    aarch64|arm64) target="aarch64-unknown-linux-musl" ;;
    *) fail "unsupported CPU architecture: $machine" ;;
esac

artifact="wifistriker-$target.tar.gz"
release_tag=""
if [ "$RELEASE" != "latest" ]; then
    case "$RELEASE" in
        v*) release_tag=$RELEASE ;;
        *) release_tag="v$RELEASE" ;;
    esac
fi
if [ -n "$BASE_URL_OVERRIDE" ]; then
    base_url=${BASE_URL_OVERRIDE%/}
else
    if [ -z "$release_tag" ]; then
        release_tag=$(latest_release_tag)
    fi
    if [ -n "$release_tag" ]; then
        base_url="https://github.com/$REPOSITORY/releases/download/$release_tag"
    else
        base_url="https://github.com/$REPOSITORY/releases/latest/download"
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
verify_provenance "$temporary/$artifact"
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

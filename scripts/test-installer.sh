#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
temporary=$(mktemp -d "${TMPDIR:-/tmp}/wifistriker-installer-test.XXXXXX")
cleanup() {
    rm -rf "$temporary"
}
trap cleanup EXIT

fail() {
    printf '%s\n' "FAIL: $*" >&2
    exit 1
}

target=x86_64-unknown-linux-musl
release_dir="$temporary/release"
prefix="$temporary/prefix"
mkdir -p "$release_dir/package"

cargo build --quiet --locked --manifest-path "$repo_root/Cargo.toml"
cp "$repo_root/target/debug/wifistriker" "$release_dir/package/wifistriker"
cp "$repo_root/packaging/wifistriker-privileged" "$release_dir/package/"
cp "$repo_root/packaging/wifistriker.desktop.in" "$release_dir/package/"
cp "$repo_root/packaging/wifistriker.svg" "$release_dir/package/"
tar -C "$release_dir/package" -czf "$release_dir/wifistriker-$target.tar.gz" .
(
    cd "$release_dir"
    sha256sum "wifistriker-$target.tar.gz" > "wifistriker-$target.tar.gz.sha256"
)

# A stand-in for the GitHub CLI, so that the provenance check is exercised
# without the network. It answers as the file `gh.mode` says and records how
# it was called.
stub_bin="$temporary/stub-bin"
gh_mode="$temporary/gh.mode"
gh_log="$temporary/gh.log"
mkdir -p "$stub_bin"
cat > "$stub_bin/gh" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$GH_STUB_LOG"
mode=$(cat "$GH_STUB_MODE")
if [ "$*" = "attestation verify --help" ]; then
    case "$mode" in
        no-attestation-command)
            echo 'unknown command "attestation" for "gh"' >&2
            exit 1
            ;;
        no-source-ref)
            echo "      --signer-workflow string   Enforce the workflow that signed the attestation"
            ;;
        *)
            echo "      --signer-workflow string   Enforce the workflow that signed the attestation"
            echo "      --source-ref string        Enforce the git ref of the source repository"
            ;;
    esac
    exit 0
fi
case "$mode" in
    verified) exit 0 ;;
    no-source-ref)
        case " $* " in
            *" --source-ref "*)
                echo "unknown flag: --source-ref" >&2
                exit 1
                ;;
        esac
        exit 0
        ;;
    signed-out)
        echo "To get started with GitHub CLI, please run:  gh auth login" >&2
        exit 4
        ;;
    *)
        echo "Error: no attestations found" >&2
        exit 1
        ;;
esac
EOF
chmod 0755 "$stub_bin/gh"

# Runs the installer against the local archive. Its output is left in
# $installer_output and its exit status in $installer_status.
run_installer() {
    : > "$gh_log"
    set +e
    installer_output=$(
        PATH="$stub_bin:$PATH" \
        GH_STUB_MODE="$gh_mode" \
        GH_STUB_LOG="$gh_log" \
        WIFISTRIKER_ARCH=x86_64 \
        WIFISTRIKER_SKIP_DEPENDENCIES=1 \
        WIFISTRIKER_RELEASE_BASE_URL="file://$release_dir" \
        WIFISTRIKER_ALLOW_INSECURE=1 \
            sh "$repo_root/install.sh" "$@" 2>&1
    )
    installer_status=$?
    set -e
}

expect_installed() {
    [ "$installer_status" -eq 0 ] || fail "$1: the installer stopped: $installer_output"
    [ -x "$prefix/bin/wifistriker" ] || fail "$1: the executable is missing"
}

expect_refused() {
    [ "$installer_status" -ne 0 ] || fail "$1: the installer went ahead: $installer_output"
    [ ! -e "$prefix/bin/wifistriker" ] || fail "$1: the executable was installed anyway"
    [ ! -e "$prefix/libexec/wifistriker-privileged" ] || fail "$1: the helper was installed anyway"
}

expect_output() {
    grep -Fq -- "$2" <<<"$installer_output" || fail "$1: expected \"$2\" in: $installer_output"
}

uninstall() {
    WIFISTRIKER_PREFIX="$prefix" sh "$repo_root/install.sh" --uninstall >/dev/null
    [ ! -e "$prefix/bin/wifistriker" ] || fail "uninstall left the executable behind"
}

# A verified archive installs, and the check names this project's workflow.
echo verified > "$gh_mode"
run_installer --prefix "$prefix"
expect_installed "verified archive"
expect_output "verified archive" "Build provenance verified"
grep -Eq -- "^attestation verify /.*/wifistriker-${target}[.]tar[.]gz " "$gh_log" ||
    fail "gh was not asked to verify the downloaded archive: $(cat "$gh_log")"
grep -Fq -- "--repo bobvasic/wifistriker --signer-workflow bobvasic/wifistriker/.github/workflows/release.yml" "$gh_log" ||
    fail "the check does not name the repository and its release workflow: $(cat "$gh_log")"
if grep -Fq -- "--source-ref" "$gh_log"; then
    fail "a tag was named although none was requested"
fi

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

# A requested release ties the check to that release's tag.
run_installer --prefix "$prefix" --release 9.9.9
expect_installed "pinned release"
grep -Fq -- "--source-ref refs/tags/v9.9.9" "$gh_log" || fail "the check does not name the requested tag: $(cat "$gh_log")"
uninstall

# An archive that nobody attested is not installed.
echo unattested > "$gh_mode"
run_installer --prefix "$prefix"
expect_refused "unattested archive"
expect_output "unattested archive" "build provenance check failed"
expect_output "unattested archive" "no attestations found"

# Unless the operator says that the check is not wanted.
run_installer --prefix "$prefix" --no-attestation
expect_installed "check declined"
[ ! -s "$gh_log" ] || fail "gh was called although the check was declined"
uninstall

# Releases from before attestations are installed with a plain statement.
run_installer --prefix "$prefix" --release v1.1.4
expect_installed "older release"
expect_output "older release" "Build provenance was NOT checked"
[ ! -s "$gh_log" ] || fail "gh was asked about a release that has no attestation"
uninstall
run_installer --prefix "$prefix" --release v1.1.4 --require-attestation
expect_refused "older release, check required"

# Without a signed-in GitHub CLI the check cannot be made: said, not hidden.
echo signed-out > "$gh_mode"
run_installer --prefix "$prefix"
expect_installed "signed-out gh"
expect_output "signed-out gh" "Build provenance was NOT checked: the GitHub CLI is not signed in"
uninstall
run_installer --prefix "$prefix" --require-attestation
expect_refused "signed-out gh, check required"
expect_output "signed-out gh, check required" "build provenance is required but could not be checked"

# A GitHub CLI from before attestations cannot make the check either, and is
# not asked to.
echo no-attestation-command > "$gh_mode"
run_installer --prefix "$prefix"
expect_installed "gh without attestations"
expect_output "gh without attestations" "Build provenance was NOT checked: this GitHub CLI is too old"
if grep -Fvxq -- "attestation verify --help" "$gh_log"; then
    fail "an old gh was asked to verify: $(cat "$gh_log")"
fi
uninstall
run_installer --prefix "$prefix" --require-attestation
expect_refused "gh without attestations, check required"

# One that verifies but cannot name a tag checks the builder, and says so.
echo no-source-ref > "$gh_mode"
run_installer --prefix "$prefix" --release 9.9.9
expect_installed "gh that cannot name a tag"
expect_output "gh that cannot name a tag" "Build provenance verified"
expect_output "gh that cannot name a tag" "cannot tie the check to tag v9.9.9"
if grep -Fq -- "--source-ref" "$gh_log"; then
    fail "an option this gh does not have was used: $(cat "$gh_log")"
fi
uninstall

echo verified > "$gh_mode"
run_installer --prefix "$prefix" --require-attestation --no-such-option
expect_refused "unknown option"
expect_output "unknown option" "unknown option: --no-such-option"
export WIFISTRIKER_ATTESTATION=sometimes
run_installer --prefix "$prefix"
unset WIFISTRIKER_ATTESTATION
expect_refused "invalid attestation setting"
expect_output "invalid attestation setting" "WIFISTRIKER_ATTESTATION must be auto, require, or skip"

if [ "${WIFISTRIKER_TEST_SYSTEM_INSTALL:-0}" = "1" ]; then
    system_prefix="/opt/wifistriker-installer-test-$$"
    sudo install -d -m 0755 "$system_prefix"
    WIFISTRIKER_ARCH=x86_64 \
    WIFISTRIKER_SKIP_DEPENDENCIES=1 \
    WIFISTRIKER_PRIVILEGE_SETUP=1 \
    WIFISTRIKER_ATTESTATION=skip \
    WIFISTRIKER_RELEASE_BASE_URL="file://$release_dir" \
    WIFISTRIKER_ALLOW_INSECURE=1 \
        sh "$repo_root/install.sh" --prefix "$system_prefix"

    test "$(stat -c %u "$system_prefix/libexec/wifistriker-privileged")" = "0"
    test "$(stat -c %a "$system_prefix/libexec/wifistriker-privileged")" = "755"
    sudo visudo -cf "/etc/sudoers.d/wifistriker-$(id -u)" >/dev/null

    # The scoped rule reaches the helper without a password, and the helper
    # refuses anything that is not a request it knows.
    set +e
    helper_output=$(sudo -n "$system_prefix/libexec/wifistriker-privileged" 2>&1)
    helper_status=$?
    set -e
    test "$helper_status" -ne 0
    grep -Fq "protocol mismatch" <<<"$helper_output"
    set +e
    helper_output=$(sudo -n "$system_prefix/libexec/wifistriker-privileged" protocol-2 no-such-action 2>&1)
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

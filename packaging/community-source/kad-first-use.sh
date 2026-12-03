#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Verify that the ordinary compiler invocation uses the installed package.
set -euo pipefail
export LC_ALL=C

fail() {
    printf 'KAD first use: %s\n' "$*" >&2
    exit 1
}

fail_with_log() {
    local status=$1 log=$2 message=$3 saved
    printf 'KAD first use: %s\n' "$message" >&2
    if [[ -s $log ]] && saved=$(mktemp); then
        if cat -- "$log" >"$saved"; then
            printf 'KAD first use: detailed diagnostic saved to %s\n' "$saved" >&2
        fi
    fi
    exit "$status"
}

(( $# >= 1 && $# <= 2 )) || fail 'usage: bash kad-first-use.sh {oe|gnu} [path-to-gcc]'
family=$1
case $family in
    oe|gnu) ;;
    *) fail 'choose oe for GCC4OE or gnu for GNU GCC' ;;
esac
cc=$(type -P "${2:-gcc}") || fail 'compiler not found'
[[ $cc = /* ]] || cc=$PWD/$cc
objdump=$(type -P objdump) || fail 'objdump is missing (install binutils)'
[[ $objdump = /* ]] || objdump=$PWD/$objdump
rpm -q --quiet kad || fail 'install the KAD RPM first'
package_status=$(/usr/bin/kadctl package current) || {
    printf '%s\n' "$package_status" >&2
    fail 'package activation is incomplete; see the activation status and reinstall the verified RPM if needed'
}
grep -Eq '"status":[[:space:]]*"PACKAGE_ACTIVE"' <<<"$package_status" ||
    fail 'the installed RPM has no active KAD generation'

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cd "$tmp"
cat >main.c <<'EOF'
int main(void) { return 0; }
EOF

if [[ $family == oe ]]; then
    "$cc" -O3 -mcpu=native main.c -o app 2>build.log ||
        fail_with_log 1 build.log 'GCC4OE sample failed to build; verify the selected compiler and its installation'
else
    # Keep the reference implementation independent of the tested plugin.
    fixture=$script_dir/kad14_gnu
    [[ -r $fixture/kernels.c ]] || fixture=$script_dir/../../tests/kad14_gnu
    [[ -r $fixture/cases.h && -r $fixture/check.c && -r $fixture/kernels.c ]] ||
        fail 'GNU three-file fixture is missing'
    plugin=/usr/lib64/kad/kad.so
    [[ -r $plugin ]] || fail 'installed GNU plugin is missing'
    # Check the actual C front end before asking GCC to load the plugin.
    frontend=$("$cc" -print-prog-name=cc1) || fail 'cannot identify the selected GNU C front end'
    [[ $frontend = /* && -x $frontend ]] || fail 'cannot find the selected GNU C front end'
    host_id=$(readelf --notes "$frontend" | awk '/Build ID:/ { print $3 }') ||
        fail 'cannot read the selected GNU C front-end Build ID'
    expected_id=$(readelf --string-dump=.kad_gnu_hosts "$plugin" | awk -F 'cc1=' '/] *cc1=/ { print $2 }') ||
        fail 'cannot read the installed GNU plugin pairing'
    [[ $host_id =~ ^[0-9a-f]+$ && $host_id == "$expected_id" ]] ||
        fail 'the selected GNU C front end is not paired with this RPM; select the matching GNU GCC'
    printf 'int oracle_main(void); int main(void) { return oracle_main(); }\n' >main.c
    "$cc" -O2 -Dmain=oracle_main -c "$fixture/check.c" -o oracle.o 2>build.log ||
        fail_with_log "$?" build.log 'GNU reference program failed to compile'
    "$cc" -O3 -fplugin="$plugin" -fplugin-arg-kad-diagnostics=on \
        -c "$fixture/kernels.c" -o kernels.o 2>gnu-diagnostics.log || {
        fail_with_log 1 gnu-diagnostics.log 'GNU sample failed to compile with the installed plugin; verify the selected compiler and package'
    }
    grep -Eq 'total mode=on .*transforms=[1-9][0-9]*$' gnu-diagnostics.log ||
        fail_with_log 1 gnu-diagnostics.log 'GNU sample optimization was not observed; verify the compiler and host'
    "$cc" -O3 -fplugin="$plugin" -c main.c -o main.o 2>build.log ||
        fail_with_log "$?" build.log 'GNU sample entry point failed to compile with the installed plugin'
    "$cc" main.o kernels.o oracle.o -o app 2>build.log ||
        fail_with_log "$?" build.log 'GNU sample failed to link; verify the selected toolchain'
    echo 'GNU GCC: sample optimization verified'
fi

"$objdump" -d --disassemble=main app >main.asm
first_call=$(grep -m1 -E '[[:space:]]bl[[:space:]]' main.asm || :)
[[ $first_call == *'<__kad_guard_'* ]] ||
    fail 'the package is active, but the compiled sample does not show the expected KAD result; verify the compiler and host'

if result=$(./app 2>run.log); then
    if [[ $family == gnu ]]; then
        [[ $result == 'CHECK_OK cases=34419 digest=c08b59f057f40437' ]] ||
            fail 'GNU fixture did not return the expected output'
    else
        [[ -z $result ]] || fail 'GCC4OE fixture produced unexpected output'
    fi
else
    status=$?
    if (( status == 125 )); then
        fail_with_log "$status" run.log 'sample exited with status 125; check that the current host supports this build'
    fi
    fail_with_log "$status" run.log "sample execution failed with status $status; check the runtime environment"
fi
echo 'KAD first use: sample build and execution verified'

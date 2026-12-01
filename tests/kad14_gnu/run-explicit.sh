#!/bin/bash
set -euo pipefail
tc=$1 src=$2 component=$3
mkdir -p "$component/explicit"
cd "$component/explicit"
exec > >(tee run.log) 2>&1
trap 'printf "GNU compiler test failed at line %d\n" "$LINENO" >&2' ERR

reject_match() {
  if grep -Eq "$1" "$2"; then
    printf 'Unexpected result in %s\n' "$2" >&2
    return 1
  else
    test "$?" -eq 1
  fi
}
"$tc/bin/gcc" -O2 -c "$src/tests/kad14_gnu/check.c" -o oracle.o
for lang in c c++; do
  cc="$tc/bin/gcc"; kernel="$src/tests/kad14_gnu/kernels.c"
  test "$lang" != c++ || { cc="$tc/bin/g++"; kernel="$src/tests/kad14_gnu/kernels.cc"; }
  for mode in on off disabled; do
    args=(-fplugin="$component/kad.so" -fplugin-arg-kad-mode=off -fplugin-arg-kad-diagnostics=on)
    test "$mode" != on || args+=(-fplugin-arg-kad-ifcvt=on)
    test "$mode" != disabled || args+=(-fplugin-arg-kad-ifcvt=off)
    "$cc" -O3 "${args[@]}" -c "$kernel" -o "$lang-$mode.o" 2>"$lang-$mode.log"
    "$tc/bin/gcc" "$lang-$mode.o" oracle.o -o "$lang-$mode"
    "./$lang-$mode" >"$lang-$mode.out"
    if test "$mode" = on; then grep -Eq 'total mode=on .*transforms=[1-9][0-9]*' "$lang-$mode.log"; else grep -Eq 'total mode=off .*transforms=0$' "$lang-$mode.log"; fi
  done
  cmp "$lang-on.out" "$lang-off.out"
  cmp "$lang-off.out" "$lang-disabled.out"
done
for lang in c c++; do
  cc="$tc/bin/gcc"; kernel="$src/tests/kad14_gnu/kernels.c"
  test "$lang" != c++ || { cc="$tc/bin/g++"; kernel="$src/tests/kad14_gnu/kernels.cc"; }
  for mode in on off; do
    args=(-fplugin="$component/kad.so" -fplugin-arg-kad-mode=off -fplugin-arg-kad-diagnostics=on)
    test "$mode" != on || args+=(-fplugin-arg-kad-ifcvt=on)
    "$cc" -O2 "${args[@]}" -c "$kernel" -o "$lang-O2-$mode.o" 2>"$lang-O2-$mode.log"
    "$tc/bin/gcc" "$lang-O2-$mode.o" oracle.o -o "$lang-O2-$mode"
    "./$lang-O2-$mode" >"$lang-O2-$mode.out"
    if test "$mode" = on; then grep -Eq 'total mode=on .*transforms=[1-9][0-9]*' "$lang-O2-$mode.log"; else grep -Eq 'total mode=off .*transforms=0$' "$lang-O2-$mode.log"; fi
  done
  cmp "$lang-O2-on.out" "$lang-O2-off.out"
done
printf 'int main(void){return 0;}\n' > empty.c
"$tc/bin/gcc" -O3 -fplugin="$component/kad.so" -fplugin-arg-kad-mode=off -fplugin-arg-kad-ifcvt=on empty.c -o empty 2>silent.log
test ! -s silent.log
./empty
nm empty > empty.nm
reject_match '__kad' empty.nm
if "$tc/bin/gcc" -O3 -fplugin="$component/kad.so" -fplugin-arg-kad-mode=on -c empty.c -o invalid.o 2>invalid.log; then exit 1; fi
grep -q 'invalid mode' invalid.log
# Exercise a normal nonlocal return with the same supported compiler and plugin.
"$tc/bin/gcc" -O2 -fplugin="$component/kad.so" -fplugin-arg-kad-mode=off \
  -fplugin-arg-kad-ifcvt=on "$src/tests/kad14_gnu/nonlocal.c" -o nonlocal
./nonlocal
echo 'GNU explicit compilation tests passed'

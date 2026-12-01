#!/bin/bash
set -euo pipefail
# Arguments: matching GNU SDK, source tree, plugin and Core directory, expected selection.
tc=$1 src=$2 components=$3 expected=$4
out=$components/results
mkdir -p "$out"
cd "$out"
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
test "$("$tc/bin/gcc" -dumpfullversion)" = 14.3.0
inc=$("$tc/bin/gcc" -print-file-name=plugin)/include
if test "${5:-build}" != use-existing; then
  /usr/bin/g++ -std=c++11 -O2 -fPIC -shared -fno-rtti -I"$inc" -I"$src/include" -I"$src/adapters/gnu" "$src/plugins/kad14-gnu/g1.cc" -ldl -o "$components/kad.so"
fi
for input in "$components/kad.so" "$components/libkad-core.so" \
    "$src/plugins/kad14-gnu/g1.cc" "$src/plugins/kad14-gnu/adapter.inc" "$src/plugins/kad14-gnu/main.inc" \
    "$src/adapters/gnu/product-bridge-v1.h" "$src/adapters/oe/product-bridge-v3.h" \
    "$src/include/kad/guard.h" "$inc/plugin-version.h" \
    "$("$tc/bin/gcc" -print-prog-name=cc1)" "$("$tc/bin/g++" -print-prog-name=cc1plus)"; do
  digest=$(sha256sum <"$input")
  printf '%s  %s\n' "${digest%% *}" "${input##*/}"
done >inputs.sha256
"$tc/bin/gcc" -O2 -c "$src/tests/kad14_gnu/check.c" -o oracle.o
for lang in c c++; do
  cc="$tc/bin/gcc"; kernel="$src/tests/kad14_gnu/kernels.c"
  test "$lang" != c++ || { cc="$tc/bin/g++"; kernel="$src/tests/kad14_gnu/kernels.cc"; }
  for mode in auto off explicit disabled native; do
    args=()
    test "$mode" = native || args=(-fplugin="$components/kad.so" -fplugin-arg-kad-diagnostics=on)
    case $mode in
      off) args+=(-fplugin-arg-kad-mode=off);;
      explicit) args+=(-fplugin-arg-kad-mode=off -fplugin-arg-kad-ifcvt=on);;
      disabled) args+=(-fplugin-arg-kad-ifcvt=off);;
    esac
    "$cc" -x "$lang" -O3 "${args[@]}" -c "$kernel" -o "$lang-$mode.o" 2>"$lang-$mode.log"
    "$tc/bin/gcc" "$lang-$mode.o" oracle.o -o "$lang-$mode"
    "./$lang-$mode" >"$lang-$mode.out"
    if test "$mode" = explicit || { test "$mode" = auto && test "$expected" = 1; }; then
      grep -Eq 'total mode=on .*transforms=[1-9][0-9]*' "$lang-$mode.log"
    elif test "$mode" != native; then grep -Eq 'total mode=off .*transforms=0$' "$lang-$mode.log"; fi
  done
  for mode in auto off explicit disabled; do cmp "$lang-native.out" "$lang-$mode.out"; done
done
printf 'int main(void) { return 0; }\n' > empty.c
for mode in auto off explicit disabled O2; do
  args=(-O3)
  case $mode in off) args+=(-fplugin-arg-kad-mode=off);; explicit) args+=(-fplugin-arg-kad-mode=off -fplugin-arg-kad-ifcvt=on);; disabled) args+=(-fplugin-arg-kad-ifcvt=off);; O2) args=(-O2);; esac
  "$tc/bin/gcc" -fplugin="$components/kad.so" "${args[@]}" -fplugin-arg-kad-diagnostics=on empty.c -o "empty-$mode" 2>"empty-$mode.log"
  "./empty-$mode"
  nm "empty-$mode" >"empty-$mode.nm"
  objdump -d "empty-$mode" >"empty-$mode.asm"
  if test "$mode" = auto && test "$expected" = 1; then
    grep -q '__kad' "empty-$mode.nm"
    grep -Eq 'total mode=on .*transforms=0$' "empty-$mode.log"
  else reject_match '__kad' "empty-$mode.nm"; fi
done
printf 'namespace N {int main(){return 0;}} struct A{static int main(){return 1;}}; int call(){return A::main()+N::main();}\n' > nonmain.cc
"$tc/bin/g++" -O3 -fplugin="$components/kad.so" -c nonmain.cc -o nonmain.o 2>nonmain.log
nm nonmain.o > nonmain.nm
reject_match '__kad' nonmain.nm
printf '__attribute__((noinline,optimize("O2"))) unsigned negative_level(unsigned a,int c){return c?a+8:a;}\n__attribute__((noinline,optimize("no-if-conversion"))) unsigned negative_flag(unsigned a,int c){return c?a+8:a;}\nint main(void){return negative_level(2,1)!=10 || negative_flag(4,1)!=12;}\n' > function-negative.c
"$tc/bin/gcc" -O3 -fplugin="$components/kad.so" -fplugin-arg-kad-diagnostics=on function-negative.c -o function-negative 2>function-negative.log
./function-negative
reject_match 'function=negative_(level|flag)' function-negative.log
nm function-negative > function-negative.nm
if test "$expected" = 1; then grep -q '__kad' function-negative.nm; else reject_match '__kad' function-negative.nm; fi
"$tc/bin/g++" -x c++ -O3 -fplugin="$components/kad.so" empty.c -o empty-cxx 2>empty-cxx.log
test ! -s empty-cxx.log
./empty-cxx
nm empty-cxx > empty-cxx.nm
if test "$expected" = 1; then
  grep -q '__kad' empty-cxx.nm
  symbol=$(awk '$2 == "T" && $3 ~ /^__kad.*_entry$/ {print $3; exit}' empty-auto.nm)
  test -n "$symbol"
  printf 'int collision asm("%s"); int collision; int main(void){return 0;}\n' "$symbol" > collision.c
  if "$tc/bin/gcc" -O3 -fplugin="$components/kad.so" collision.c -o collision 2>collision.log; then exit 1; fi
  grep -q 'cannot safely insert' collision.log
else reject_match '__kad' empty-cxx.nm; fi
echo 'GNU automatic and explicit compilation tests passed'

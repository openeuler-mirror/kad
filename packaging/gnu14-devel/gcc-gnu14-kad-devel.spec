# SPDX-License-Identifier: GPL-3.0-or-later
%global gnu_prefix /opt/kad-toolchains/gnu14
%global gnu_source_sha512 cb4e3259640721bbd275c723fe4df53d12f9b1673afb3db274c22c6aa457865dccf2d6ea20b4fd4c591f6152e6d4b87516c402015900f06ce9d43af66d3b7a93
%global debug_package %{nil}

Name: gcc-gnu14-kad-devel
Version: 14.3.0
Release: 2%{?dist}
Summary: Native GNU GCC development toolchain for building the KAD plugin
License: GPL-3.0-or-later AND GPL-3.0-or-later WITH GCC-exception-3.1 AND LGPL-2.1-or-later
URL: https://gcc.gnu.org/
Source0: https://gcc.gnu.org/pub/gcc/releases/gcc-%{version}/gcc-%{version}.tar.xz
ExclusiveArch: aarch64

BuildRequires: binutils, bison, flex, gcc, gcc-c++, glibc-devel, gmp-devel, libmpc-devel
BuildRequires: make, mpfr-devel, texinfo, xz, zlib-devel, zstd-devel
# This isolated SDK must never satisfy dependencies on system runtime libraries.
AutoReqProv: no
Requires: binutils, glibc-devel, libgcc, libstdc++, zlib
Requires: gmp-devel, libmpc-devel, mpfr-devel
Requires: libzstd.so.1()(64bit)
Provides: kad-build-gnu-devel = %{version}

%description
Native AArch64 GCC, G++, GFortran, the matching generated plugin headers, and
the linker plugin and target libraries required by those tools. The package
is installed under its own prefix for building against GNU GCC 14.3.0.

%prep
echo '%{gnu_source_sha512}  %{SOURCE0}' | sha512sum -c -
%setup -q -n gcc-%{version}
test "$(cat gcc/BASE-VER)" = "%{version}"

%build
test "$(uname -m)" = aarch64
mkdir build
cd build
export CC=gcc CXX=g++ CFLAGS='-O2 -g0' CXXFLAGS='-O2 -g0'
../configure --prefix=%{gnu_prefix} \
    --build=aarch64-unknown-linux-gnu --host=aarch64-unknown-linux-gnu \
    --enable-languages=c,c++,fortran --enable-plugin --enable-checking=release \
    --disable-bootstrap --disable-multilib --disable-nls --without-isl \
    --with-system-zlib --disable-libsanitizer --disable-libvtv
make %{?_smp_mflags}

%install
make -C build DESTDIR="%{buildroot}" install

%check
sdk="%{buildroot}%{gnu_prefix}"
for driver in gcc g++ gfortran; do
    test "$("$sdk/bin/$driver" -dumpfullversion)" = "%{version}"
done
test "$("$sdk/bin/gcc" -dumpmachine)" = aarch64-unknown-linux-gnu
headers=$("$sdk/bin/gcc" -print-file-name=plugin)/include
test -s "$headers/gcc-plugin.h"
test -s "$headers/plugin-version.h"
for tool in cc1 cc1plus f951 lto1; do
    test -x "$("$sdk/bin/gcc" -print-prog-name="$tool")"
done
printf 'int main(void) { return 0; }\n' > sdk-probe.c
printf 'int main() { return 0; }\n' > sdk-probe.cc
printf 'program probe\nstop 0\nend program probe\n' > sdk-probe.f90
"$sdk/bin/gcc" -O2 -flto sdk-probe.c -o sdk-probe-c
"$sdk/bin/g++" -O2 sdk-probe.cc -o sdk-probe-cxx
"$sdk/bin/gfortran" -O2 sdk-probe.f90 -o sdk-probe-fortran
./sdk-probe-c
LD_LIBRARY_PATH="$sdk/lib64" ./sdk-probe-cxx
LD_LIBRARY_PATH="$sdk/lib64" ./sdk-probe-fortran

%files
%license COPYING COPYING3 COPYING.LIB COPYING3.LIB COPYING.RUNTIME
%dir /opt/kad-toolchains
%{gnu_prefix}

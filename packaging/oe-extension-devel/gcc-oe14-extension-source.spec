# SPDX-License-Identifier: GPL-3.0-or-later
%global debug_package %{nil}
%global gcc_base e358ddfaf65292e7c989a75f77dadb4c50ca1b23
%global gcc_revision 96371beabf7e6aa52e546983c65bc7a69932526e
%global gcc_tree d5c2d669083497a9c856f1addccae44d7c318012
Name: gcc-oe14-extension-devel
Version: 1
Release: 7%{?dist}
Summary: GCC4OE driver and frontend extension headers for AArch64
License: GPL-3.0-or-later WITH GCC-exception-3.1 AND GPL-3.0-or-later
URL: https://gitcode.com/openeuler/gcc
ExclusiveArch: aarch64
Source0: gcc4oe-%{gcc_base}.tar.gz
Source1: gcc4oe-inputs.sha256
Patch0: gcc4oe-extension-v1.patch
BuildRequires: gcc, gcc-c++, make, binutils, patch, python3
BuildRequires: flex, bison, gawk, gmp-devel, mpfr-devel, libmpc-devel
BuildRequires: isl-devel, zlib-devel, zstd-devel
Requires: gmp-devel, mpfr-devel, libmpc-devel, isl-devel

%description
GCC4OE plugin headers and generated compiler option definitions for the
version 1 extension interface. The source RPM contains the source tree
and the patch used to build and generate the headers.

%prep
(
  cd "%{_sourcedir}"
  sha256sum -c "%{SOURCE1}"
)
%setup -q -n gcc4oe-source
patch -p1 --batch --forward --fuzz=0 -i "%{PATCH0}"

%build
mkdir build
cd build
../configure --prefix=%{_prefix} --enable-languages=c,c++,fortran \
  --enable-plugin --disable-multilib --disable-bootstrap \
  --enable-checking=release --with-system-zlib --disable-nls --with-isl=/usr
make %{?_smp_mflags} MAKEINFO=true all-gcc

%install
stage="$PWD/header-stage"
make -C build/gcc DESTDIR="$stage" install-plugin
include=$(find "$stage" -type f -path '*/plugin/include/gcc-plugin.h' -printf '%%h\n')
test -n "$include"
test -f "$include/oe-extension-layout.h"
test -f "$include/options.h"
test -f "$include/plugin-version.h"
dest="%{buildroot}%{_includedir}/gcc-oe14-extension/1"
install -d "$dest"
cp -a "$include/." "$dest/"
printf 'base=%s\nrevision=%s\ntree=%s\n' \
  '%{gcc_base}' '%{gcc_revision}' '%{gcc_tree}' > GCC-REVISION
(
  cd "$dest"
  LC_ALL=C find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum
) > SHA256SUMS

%files
%license COPYING3 COPYING.RUNTIME
%doc GCC-REVISION SHA256SUMS
%{_includedir}/gcc-oe14-extension

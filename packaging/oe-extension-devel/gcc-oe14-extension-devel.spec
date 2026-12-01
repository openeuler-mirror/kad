# The payload consists entirely of compiler interface headers and source notices.
%global debug_package %{nil}
Name: gcc-oe14-extension-devel
Version: 1
Release: 7%{?dist}
Summary: GCC4OE driver and frontend extension development headers for AArch64
License: GPL-3.0-or-later WITH GCC-exception-3.1 AND GPL-3.0-or-later
ExclusiveArch: aarch64
Source0: %{name}-%{version}.tar.gz

%description
Plugin interface headers from a native GCC4OE 14.3.1 build, including its
configured target and generated compiler option definitions. These headers
are used to build KAD driver and frontend extensions for the version 1 interface.

%prep
%setup -q

%build
sha256sum -c SHA256SUMS

%install
install -d %{buildroot}%{_includedir}/gcc-oe14-extension/1
cp -pr include/. %{buildroot}%{_includedir}/gcc-oe14-extension/1/

%files
%license COPYING3 COPYING.RUNTIME
%doc GCC-REVISION SHA256SUMS
%{_includedir}/gcc-oe14-extension

%global debug_package %{nil}

Name:           virt-fido2
Version:        0.2.3
Release:        1%{?dist}
Summary:        TPM-backed virtual FIDO2 authenticator
License:        GPL-3.0-or-later AND GPL-2.0-or-later
URL:            https://github.com/VinVel/Virt-FIDO2
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  python3-devel
BuildRequires:  uv
BuildRequires:  gcc
BuildRequires:  pkgconfig(libsystemd)
BuildRequires:  pkgconfig(tss2-esys)
BuildRequires:  systemd-rpm-macros
BuildRequires:  swtpm
Requires:       python3
Requires:       tpm2-tss
Requires:       polkit
Requires:       systemd-udev

%description
Virt-FIDO2 presents a TPM-backed virtual FIDO2 security key through Linux
UHID. It supports CTAP2 passkeys and uses Polkit for user verification.

%prep
%autosetup -n %{name}-%{version}

%build
# uv builds the project and its Python dependencies for Fedora's Python ABI.
%{__python3} --version

%install
UV_CACHE_DIR=%{_builddir}/virt-fido2-uv-cache \
UV_PYTHON_DOWNLOADS=never \
uv pip install --python %{__python3} --target %{buildroot}%{_libdir}/virt-fido2 .
sed 's|@VENDOR_DIR@|%{_libdir}/virt-fido2|' packaging/virt-fido2-rpm > virt-fido2-rpm
install -Dpm 0755 virt-fido2-rpm %{buildroot}%{_bindir}/virt-fido2
install -Dpm 0644 src/assets/60-virt-fido2.rules %{buildroot}%{_udevrulesdir}/60-virt-fido2.rules
install -Dpm 0644 src/assets/io.github.virt-fido2.policy %{buildroot}%{_datadir}/polkit-1/actions/io.github.virt-fido2.policy
install -Dpm 0644 src/assets/virt-fido2.service %{buildroot}%{_userunitdir}/virt-fido2.service
install -Dpm 0644 src/assets/80-virt-fido2.preset %{buildroot}%{_userpresetdir}/80-virt-fido2.preset

%check
PYTHONPATH=%{buildroot}%{_libdir}/virt-fido2 %{__python3} -m unittest discover -s tests -v

%post
%systemd_user_post virt-fido2.service
udevadm control --reload-rules || :
udevadm trigger --subsystem-match=misc --subsystem-match=tpmrm || :

%preun
%systemd_user_preun virt-fido2.service

%postun
%systemd_user_postun_with_restart virt-fido2.service
udevadm control --reload-rules || :

%files
%license LICENSE libs/hid-tools/COPYING
%doc README.md
%{_bindir}/virt-fido2
%{_libdir}/virt-fido2/
%{_udevrulesdir}/60-virt-fido2.rules
%{_datadir}/polkit-1/actions/io.github.virt-fido2.policy
%{_userunitdir}/virt-fido2.service
%{_userpresetdir}/80-virt-fido2.preset

%changelog
* Thu Dec 17 2026 VinVel - 0.2.3-1
- Initial Fedora package

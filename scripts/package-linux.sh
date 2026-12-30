#!/usr/bin/env bash
set -euo pipefail
version=$1
appdir=$(realpath "$2")
test -x "$appdir/usr/bin/Plastun"
mkdir -p dist build/rpm/{BUILD,RPMS,SOURCES,SPECS,SRPMS,BUILDROOT}
export APPDIR_SOURCE="$appdir"
cat >build/rpm/SPECS/plastun.spec <<'SPEC'
%global _build_id_links none
%global debug_package %{nil}
%global __os_install_post %{nil}
Name: plastun
Version: %{buildver}
Release: 1
Summary: Plastun desktop client
License: GPL-3.0-or-later
AutoReqProv: no
Requires: glibc >= 2.41, glib2, gsettings-desktop-schemas
%description
Plastun desktop client.
%install
mkdir -p %{buildroot}/opt/plastun %{buildroot}/usr/bin
cp -a "$APPDIR_SOURCE"/. %{buildroot}/opt/plastun/
printf '#!/bin/sh\nexport PLASTUN_PACKAGE=host\nexec /opt/plastun/AppRun "$@"\n' > %{buildroot}/usr/bin/plastun
chmod 755 %{buildroot}/usr/bin/plastun
%files
/opt/plastun
/usr/bin/plastun
SPEC
rpmbuild --define "_topdir $PWD/build/rpm" --define "buildver $version" -bb build/rpm/SPECS/plastun.spec
cp build/rpm/RPMS/x86_64/*.rpm dist/
base=$(mktemp -d build/flatpak.XXXXXXXX)
trap 'rm -rf "$base"' EXIT
mkdir -p "$base/files/bin"
cp -a "$appdir/usr/bin" "$base/files/client"
cat >"$base/metadata" <<'META'
[Application]
name=app.plastun.Client
runtime=org.freedesktop.Platform/x86_64/25.08
META
cat >"$base/files/bin/plastun" <<'APP'
#!/bin/sh
export PLASTUN_PACKAGE=flatpak LD_LIBRARY_PATH=/app/client/_internal/bin
exec /app/client/Plastun "$@"
APP
chmod +x "$base/files/bin/plastun"
flatpak build-finish --command=plastun --share=network --share=ipc --socket=x11 --socket=wayland "$base"
flatpak build-export build/flatpak-repo "$base" stable
flatpak build-bundle build/flatpak-repo "dist/plastun-$version.flatpak" app.plastun.Client stable

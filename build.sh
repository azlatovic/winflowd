#!/bin/sh
# Builds the Windows x64 binaries and release packages.
#
#   ./build.sh            -> dist/winflowd.exe, dist/winflowd-setup.exe
#   ./build.sh release    -> also release/ with setup, portable zip, SHA256SUMS.txt
#
# Needs only Go (and "zip" for the release step). Run "go mod tidy" once
# before the first build. The version comes from the VERSION file, or from
# the environment variable VERSION (e.g. set by the release workflow).
# PROJECT_URL (optional) is shown in Programs and Features.
set -e
cd "$(dirname "$0")"
VERSION=${VERSION:-$(cat VERSION)}
VERSION=${VERSION#v}
export GOOS=windows GOARCH=amd64 CGO_ENABLED=0
LDFLAGS="-s -w -X main.version=$VERSION"
[ -n "$PROJECT_URL" ] && LDFLAGS="$LDFLAGS -X main.projectURL=$PROJECT_URL"
WD=third_party/windivert
PAYLOAD=cmd/winflowd-setup/payload

COPY="Copyright (c) 2026 The winflowd authors. MIT License."
mksyso() { GOOS= GOARCH= go run ./tools/mksyso -version "$VERSION" -product winflowd \
	-company "winflowd project" -copyright "$COPY" "$@"; }

mkdir -p dist "$PAYLOAD"
mksyso -description "winflowd NetFlow/IPFIX exporter" -filename winflowd.exe \
	-o cmd/winflowd/rsrc_windows_amd64.syso
go build -trimpath -ldflags="$LDFLAGS" -o dist/winflowd.exe ./cmd/winflowd
cp dist/winflowd.exe "$PAYLOAD/winflowd.exe"
cp README.md LICENSE THIRD_PARTY_NOTICES.md "$PAYLOAD/"
cp $WD/WinDivert.dll $WD/WinDivert64.sys $WD/LICENSE-WinDivert.txt "$PAYLOAD/"
cp $WD/WinDivert.dll $WD/WinDivert64.sys dist/

mksyso -description "winflowd setup" -filename winflowd-setup.exe \
	-manifest cmd/winflowd-setup/winflowd-setup.manifest \
	-o cmd/winflowd-setup/rsrc_windows_amd64.syso
go build -trimpath -ldflags="$LDFLAGS" -o dist/winflowd-setup.exe ./cmd/winflowd-setup
echo "built winflowd $VERSION"

if [ "$1" = "release" ]; then
	REL=release
	rm -rf "$REL" && mkdir -p "$REL/portable"
	cp dist/winflowd-setup.exe "$REL/winflowd-$VERSION-setup.exe"
	cp dist/winflowd.exe $WD/WinDivert.dll $WD/WinDivert64.sys $WD/LICENSE-WinDivert.txt \
		winflowd.ini README.md README.hr.md LICENSE THIRD_PARTY_NOTICES.md CODE_SIGNING.md "$REL/portable/"
	(cd "$REL/portable" && zip -q -X "../winflowd-$VERSION-portable.zip" *)
	rm -rf "$REL/portable"
	(cd "$REL" && sha256sum winflowd-* > SHA256SUMS.txt)
	ls -l "$REL"
fi

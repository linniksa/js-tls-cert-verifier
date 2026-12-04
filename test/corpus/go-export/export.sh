#!/bin/sh
# Exports Go's verifyTests and nameConstraintsTests with Go verdicts to
# test/corpus/go-upstream-cases.json. Requires the pinned Go toolchain.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
goroot=$(go env GOROOT)
version=$(go env GOVERSION)
[ "$version" = "go1.27.4" ] || { echo "expected go1.27.4, got $version" >&2; exit 1; }
cat > "$here/overlay.json" <<JSON
{"Replace": {"$goroot/src/crypto/x509/zz_export_test.go": "$here/zz_export_test.go"}}
JSON
X509_EXPORT="$here/../go-upstream-cases.json" go test -overlay "$here/overlay.json" -run TestZZExportCorpus -count=1 crypto/x509
rm -f "$here/overlay.json"

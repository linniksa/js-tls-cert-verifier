// Added to Go's crypto/x509 test package with `go test -overlay` (GOROOT is
// not modified). Exports the upstream table-driven verification tests
// (verify_test.go: verifyTests, name_constraints_test.go:
// nameConstraintsTests) with Go's actual verdicts. See export.sh.

package x509

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"os"
	"strconv"
	"testing"
	"time"
)

type exportedCase struct {
	Suite         string   `json:"suite"`
	Name          string   `json:"name"`
	Roots         []string `json:"roots"`
	Intermediates []string `json:"intermediates"`
	Leaf          string   `json:"leaf"`
	DNSName       string   `json:"dnsName"`
	Time          int64    `json:"time"`
	KeyUsages     []int    `json:"keyUsages"`
	GoOK          bool     `json:"goOk"`
	GoError       string   `json:"goError,omitempty"`
}

func pemOf(c *Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

func TestZZExportCorpus(t *testing.T) {
	out := os.Getenv("X509_EXPORT")
	if out == "" {
		t.Skip("X509_EXPORT not set")
	}
	var cases []exportedCase

	for _, test := range verifyTests {
		opts := VerifyOptions{Intermediates: NewCertPool(), Roots: NewCertPool(), DNSName: test.dnsName, CurrentTime: time.Unix(test.currentTime, 0), KeyUsages: test.keyUsages}
		for _, r := range test.roots {
			opts.Roots.AppendCertsFromPEM([]byte(r))
		}
		for _, i := range test.intermediates {
			opts.Intermediates.AppendCertsFromPEM([]byte(i))
		}
		leaf, err := certificateFromPEM(test.leaf)
		if err != nil {
			t.Fatal(err)
		}
		_, err = leaf.Verify(opts)
		ec := exportedCase{Suite: "verifyTests", Name: test.name, Roots: test.roots, Intermediates: test.intermediates, Leaf: test.leaf, DNSName: test.dnsName, Time: test.currentTime, GoOK: err == nil}
		for _, k := range test.keyUsages {
			ec.KeyUsages = append(ec.KeyUsages, int(k))
		}
		if err != nil {
			ec.GoError = err.Error()
		}
		cases = append(cases, ec)
	}

	// Same generation procedure as TestConstraintCases.
	for i, test := range nameConstraintsTests {
		rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		rootName := "Root " + strconv.Itoa(i)
		var parent *Certificate
		parentKey := rootKey
		var roots, inters []string
		rootPool, interPool := NewCertPool(), NewCertPool()
		for _, root := range test.roots {
			rc, err := makeConstraintsCACert(root, rootName, rootKey, nil, rootKey)
			if err != nil {
				t.Fatal(err)
			}
			parent = rc
			rootPool.AddCert(rc)
			roots = append(roots, pemOf(rc))
		}
		for level, intermediates := range test.intermediates {
			levelKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			levelName := "Intermediate level " + strconv.Itoa(level)
			var last *Certificate
			for _, intermediate := range intermediates {
				cc, err := makeConstraintsCACert(intermediate, levelName, levelKey, parent, parentKey)
				if err != nil {
					t.Fatal(err)
				}
				last = cc
				interPool.AddCert(cc)
				inters = append(inters, pemOf(cc))
			}
			parent = last
			parentKey = levelKey
		}
		leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		leafCert, err := makeConstraintsLeafCert(test.leaf, leafKey, parent, parentKey)
		if err != nil {
			t.Fatal(err)
		}
		_, err = leafCert.Verify(VerifyOptions{Roots: rootPool, Intermediates: interPool, CurrentTime: time.Unix(1500, 0), KeyUsages: test.requestedEKUs})
		ec := exportedCase{Suite: "nameConstraintsTests", Name: test.name, Roots: roots, Intermediates: inters, Leaf: pemOf(leafCert), Time: 1500, GoOK: err == nil}
		for _, k := range test.requestedEKUs {
			ec.KeyUsages = append(ec.KeyUsages, int(k))
		}
		if err != nil {
			ec.GoError = err.Error()
		}
		if (err == nil) != (test.expectedError == "") {
			t.Errorf("%s: Go result differs from the upstream expectation", test.name)
		}
		cases = append(cases, ec)
	}

	j, err := json.MarshalIndent(map[string]any{"go": "see export.sh", "cases": cases}, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, j, 0o644); err != nil {
		t.Fatal(err)
	}
}

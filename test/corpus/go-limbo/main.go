// Command go-limbo records Go crypto/x509 verdicts on the x509-limbo corpus
// using the same harness rules as Go's own src/crypto/x509/x509limbo_test.go
// (go1.27.4), but only public APIs.
//
//	go run ./test/corpus/go-limbo .cache/limbo.json > test/corpus/go-limbo-verdicts.json
package main

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"runtime"
	"slices"
	"time"
)

type peer struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

type testcase struct {
	ID                     string   `json:"id"`
	Features               []string `json:"features"`
	ValidationKind         string   `json:"validation_kind"`
	TrustedCerts           []string `json:"trusted_certs"`
	UntrustedIntermediates []string `json:"untrusted_intermediates"`
	PeerCertificate        string   `json:"peer_certificate"`
	ValidationTime         *string  `json:"validation_time"`
	SignatureAlgorithms    []string `json:"signature_algorithms"`
	KeyUsage               []string `json:"key_usage"`
	ExtendedKeyUsage       []string `json:"extended_key_usage"`
	ExpectedResult         string   `json:"expected_result"`
	ExpectedPeerName       *peer    `json:"expected_peer_name"`
}

type verdict struct {
	Skip string `json:"skip,omitempty"`
	OK   bool   `json:"ok"`
	Err  string `json:"err,omitempty"`
}

func main() {
	raw, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	var limbo struct {
		Testcases []testcase `json:"testcases"`
	}
	if err := json.Unmarshal(raw, &limbo); err != nil {
		panic(err)
	}
	out := map[string]verdict{}
	for _, tc := range limbo.Testcases {
		out[tc.ID] = run(tc)
	}
	res := map[string]any{"go": runtime.Version(), "verdicts": out}
	enc := json.NewEncoder(os.Stdout)
	if err := enc.Encode(res); err != nil {
		panic(err)
	}
}

func run(tc testcase) verdict {
	for _, f := range []string{"has-crl", "max-chain-depth", "name-constraint-dn"} {
		if slices.Contains(tc.Features, f) {
			return verdict{Skip: "feature " + f}
		}
	}
	if tc.ValidationKind != "SERVER" {
		return verdict{Skip: "client validation"}
	}
	if len(tc.SignatureAlgorithms) != 0 || (len(tc.KeyUsage) != 0 && !slices.Contains(tc.KeyUsage, "digitalSignature")) {
		return verdict{Skip: "custom algorithms or key usage"}
	}
	for _, e := range tc.ExtendedKeyUsage {
		if e != "serverAuth" {
			return verdict{Skip: "EKU " + e}
		}
	}
	dns := ""
	if tc.ExpectedPeerName != nil {
		switch tc.ExpectedPeerName.Kind {
		case "DNS":
			dns = tc.ExpectedPeerName.Value
		case "IP":
			dns = fmt.Sprintf("[%s]", tc.ExpectedPeerName.Value)
		default:
			return verdict{Skip: "peer kind " + tc.ExpectedPeerName.Kind}
		}
	}
	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	for _, p := range tc.TrustedCerts {
		roots.AppendCertsFromPEM([]byte(p))
	}
	for _, p := range tc.UntrustedIntermediates {
		inters.AppendCertsFromPEM([]byte(p))
	}
	block, _ := pem.Decode([]byte(tc.PeerCertificate))
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return verdict{OK: false, Err: "parse: " + err.Error()}
	}
	t := time.Now()
	if tc.ValidationTime != nil {
		t, _ = time.Parse(time.RFC3339, *tc.ValidationTime)
	}
	_, err = leaf.Verify(x509.VerifyOptions{DNSName: dns, Roots: roots, Intermediates: inters, CurrentTime: t, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	if err != nil {
		return verdict{OK: false, Err: err.Error()}
	}
	return verdict{OK: true}
}

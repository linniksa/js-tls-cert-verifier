// Command gen creates the public test PKI used by the TypeScript tests and
// records Go crypto/x509's verdict for every case (explicit root pool, fixed
// time) as an oracle.
//
//	cd test/fixtures/gen && go run . -out ..
//
// All keys are throwaway test keys generated on each run; the generated files
// are committed so tests are reproducible without Go.
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

var (
	verifyTime = time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	rootFrom   = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	rootTo     = time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC)
	from       = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to         = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
)

type entity struct {
	cert *x509.Certificate
	der  []byte
	key  crypto.Signer
}

var (
	ents   = map[string]*entity{}
	serial = int64(1000)
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func ecKey() crypto.Signer {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	return k
}

func rsaKey(bits int) crypto.Signer {
	k, err := rsa.GenerateKey(rand.Reader, bits)
	must(err)
	return k
}

func edKey() crypto.Signer {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	return k
}

func skid(pub crypto.PublicKey) []byte {
	der, err := x509.MarshalPKIXPublicKey(pub)
	must(err)
	h := sha256.Sum256(der)
	return h[:20]
}

type opt func(*x509.Certificate)

func caTmpl(cn string) *x509.Certificate {
	return &x509.Certificate{
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"x509-offline-verify test PKI"}},
		NotBefore:             from,
		NotAfter:              to,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
}

func leafTmpl(dns ...string) *x509.Certificate {
	if len(dns) == 0 {
		dns = []string{}
	}
	return &x509.Certificate{
		Subject:     pkix.Name{CommonName: "leaf " + strings.Join(dns, ",")},
		NotBefore:   from,
		NotAfter:    to,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    dns,
	}
}

// issue creates name, signed by parent ("" = self-signed).
func issue(name string, tmpl *x509.Certificate, key crypto.Signer, parent string, opts ...opt) *entity {
	serial++
	tmpl.SerialNumber = big.NewInt(serial)
	for _, o := range opts {
		o(tmpl)
	}
	if tmpl.SubjectKeyId == nil {
		tmpl.SubjectKeyId = skid(key.Public())
	}
	issuerCert, issuerKey := tmpl, key
	if parent != "" {
		p := ents[parent]
		issuerCert, issuerKey = p.cert, p.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuerCert, key.Public(), issuerKey)
	must(err)
	c, err := x509.ParseCertificate(der)
	must(err)
	e := &entity{c, der, key}
	if _, dup := ents[name]; dup {
		panic("duplicate entity " + name)
	}
	ents[name] = e
	return e
}

func ext(oid asn1.ObjectIdentifier, critical bool, value []byte) opt {
	return func(t *x509.Certificate) {
		t.ExtraExtensions = append(t.ExtraExtensions, pkix.Extension{Id: oid, Critical: critical, Value: value})
	}
}

func tlv(tag byte, content ...[]byte) []byte {
	var body []byte
	for _, c := range content {
		body = append(body, c...)
	}
	n := len(body)
	var l []byte
	switch {
	case n < 0x80:
		l = []byte{byte(n)}
	case n < 0x100:
		l = []byte{0x81, byte(n)}
	case n < 0x10000:
		l = []byte{0x82, byte(n >> 8), byte(n)}
	default:
		l = []byte{0x83, byte(n >> 16), byte(n >> 8), byte(n)}
	}
	return append(append([]byte{tag}, l...), body...)
}

type fixtureCase struct {
	Name          string   `json:"name"`
	Description   string   `json:"description"`
	Bundle        []string `json:"bundle"`
	Leaf          string   `json:"leaf"`
	Intermediates []string `json:"intermediates"`
	Hostname      string   `json:"hostname"`
	Time          string   `json:"time"`
	Expect        string   `json:"expect"`
	// Go oracle (explicit pools: self-signed bundle certs are roots, the
	// rest of the bundle plus the presented certs are intermediates).
	GoOK    bool   `json:"goOk"`
	GoError string `json:"goError,omitempty"`
}

var (
	cases []fixtureCase
	raw   = map[string][]byte{} // extra DER blobs (tampered etc.), written as certs/<name>.der
)

func addCase(name, desc string, bundle []string, leaf string, inters []string, host string, expect string) {
	cases = append(cases, fixtureCase{Name: name, Description: desc, Bundle: bundle, Leaf: leaf, Intermediates: inters, Hostname: host, Time: verifyTime.Format(time.RFC3339), Expect: expect})
}

func derOf(name string) []byte {
	if b, ok := raw[name]; ok {
		return b
	}
	return ents[name].der
}

func runOracle(c *fixtureCase) {
	t, _ := time.Parse(time.RFC3339, c.Time)
	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	for _, n := range c.Bundle {
		cert, err := x509.ParseCertificate(derOf(n))
		if err != nil {
			continue
		}
		if string(cert.RawSubject) == string(cert.RawIssuer) && cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil {
			roots.AddCert(cert)
		} else {
			inters.AddCert(cert)
		}
	}
	for _, n := range c.Intermediates {
		cert, err := x509.ParseCertificate(derOf(n))
		if err == nil {
			inters.AddCert(cert)
		}
	}
	leaf, err := x509.ParseCertificate(derOf(c.Leaf))
	if err != nil {
		c.GoOK, c.GoError = false, "parse: "+err.Error()
		return
	}
	_, err = leaf.Verify(x509.VerifyOptions{DNSName: c.Hostname, Roots: roots, Intermediates: inters, CurrentTime: t})
	c.GoOK = err == nil
	if err != nil {
		c.GoError = err.Error()
	}
}

func main() {
	out := flag.String("out", "..", "fixtures directory")
	flag.Parse()

	// --- Base PKI A: root → intermediate → leaves (ECDSA P-256)
	rootA := issue("rootA", func() *x509.Certificate { t := caTmpl("Test Root A"); t.NotBefore, t.NotAfter = rootFrom, rootTo; return t }(), ecKey(), "")
	_ = rootA
	interAKey := ecKey()
	issue("interA", caTmpl("Test Intermediate A"), interAKey, "rootA")
	issue("leafA", leafTmpl("app.example.com", "www.example.com"), ecKey(), "interA", func(t *x509.Certificate) {
		t.IPAddresses = []net.IP{net.ParseIP("10.1.2.3").To4(), net.ParseIP("2001:db8::1")}
	})
	std := []string{"rootA"}
	addCase("valid-leaf-intermediate-root", "leaf → presented intermediate → bundled root", std, "leafA", []string{"interA"}, "app.example.com", "ok")
	addCase("valid-second-san", "second dNSName", std, "leafA", []string{"interA"}, "www.example.com", "ok")
	addCase("valid-ipv4-san", "IPv4 iPAddress SAN", std, "leafA", []string{"interA"}, "10.1.2.3", "ok")
	addCase("valid-ipv6-san", "IPv6 iPAddress SAN, bracketed", std, "leafA", []string{"interA"}, "[2001:db8::1]", "ok")
	addCase("valid-ipv6-san-bare", "IPv6 iPAddress SAN, bare", std, "leafA", []string{"interA"}, "2001:db8::1", "ok")
	addCase("valid-uppercase-hostname", "ASCII case is folded", std, "leafA", []string{"interA"}, "APP.Example.COM", "ok")
	addCase("valid-trailing-dot", "absolute reference name", std, "leafA", []string{"interA"}, "app.example.com.", "ok")
	addCase("valid-intermediate-from-bundle", "intermediate only in the bundle, none presented", []string{"rootA", "interA"}, "leafA", nil, "app.example.com", "ok")
	addCase("valid-presented-root-copy", "server also sends the root", std, "leafA", []string{"interA", "rootA"}, "app.example.com", "ok")
	addCase("valid-duplicate-intermediates", "intermediate presented twice, bundle has duplicates", []string{"rootA", "rootA", "interA"}, "leafA", []string{"interA", "interA"}, "app.example.com", "ok")
	addCase("valid-shuffled-order", "presented certificates out of order", std, "leafA", []string{"rootA", "interA"}, "app.example.com", "ok")
	addCase("hostname-mismatch", "name not in SAN", std, "leafA", []string{"interA"}, "evil.example.com", "hostname_mismatch")
	addCase("ip-mismatch", "IP not in SAN", std, "leafA", []string{"interA"}, "10.1.2.4", "hostname_mismatch")
	addCase("missing-intermediate", "intermediate neither presented nor bundled", std, "leafA", nil, "app.example.com", "unknown_authority")
	addCase("invalid-hostname-spaces", "not a hostname", std, "leafA", []string{"interA"}, "app example.com", "invalid_hostname")
	addCase("invalid-hostname-legacy-ipv4", "non-canonical IPv4 literal", std, "leafA", []string{"interA"}, "0xa.1.2.3", "invalid_hostname")
	addCase("invalid-hostname-unicode", "U-label instead of A-label", std, "leafA", []string{"interA"}, "приложение.example.com", "invalid_hostname")

	// IP SAN as dNSName is not an IP SAN.
	issue("leafIPasDNS", leafTmpl("10.9.9.9"), ecKey(), "interA")
	addCase("ip-in-dnsname-only", "IP reference does not match a dNSName", std, "leafIPasDNS", []string{"interA"}, "10.9.9.9", "hostname_mismatch")

	// Domain outside .corp and internal-style names.
	issue("leafOrg", leafTmpl("portal.example.org"), ecKey(), "interA")
	addCase("valid-non-corp-domain", "any public-style domain, no corporate suffix", std, "leafOrg", []string{"interA"}, "portal.example.org", "ok")
	issue("leafCorp", leafTmpl("app.example.corp", "*.svc.example.corp"), ecKey(), "interA")
	addCase("valid-corp-domain", "unknown TLD, exact name", std, "leafCorp", []string{"interA"}, "app.example.corp", "ok")
	addCase("valid-corp-wildcard", "wildcard under a non-suffix of an unknown TLD", std, "leafCorp", []string{"interA"}, "x.svc.example.corp", "ok")

	// Wildcards.
	issue("leafWild", leafTmpl("*.example.com"), ecKey(), "interA")
	addCase("wildcard-match", "*.example.com matches app.example.com", std, "leafWild", []string{"interA"}, "app.example.com", "ok")
	addCase("wildcard-one-label-only", "*.example.com does not match a.b.example.com", std, "leafWild", []string{"interA"}, "a.b.example.com", "hostname_mismatch")
	addCase("wildcard-not-apex", "*.example.com does not match example.com", std, "leafWild", []string{"interA"}, "example.com", "hostname_mismatch")
	issue("leafWildCom", leafTmpl("*.com"), ecKey(), "interA")
	addCase("wildcard-public-suffix", "*.com must not match example.com", std, "leafWildCom", []string{"interA"}, "example.com", "hostname_mismatch")
	issue("leafWildCoUk", leafTmpl("*.co.uk", "*.example.co.uk"), ecKey(), "interA")
	addCase("wildcard-multilabel-suffix", "*.co.uk must not match example.co.uk", std, "leafWildCoUk", []string{"interA"}, "example.co.uk", "hostname_mismatch")
	addCase("wildcard-under-registrable", "*.example.co.uk matches app.example.co.uk", std, "leafWildCoUk", []string{"interA"}, "app.example.co.uk", "ok")
	issue("leafWildCorp", leafTmpl("*.corp"), ecKey(), "interA")
	addCase("wildcard-unknown-tld", "*.corp must not match app.corp", std, "leafWildCorp", []string{"interA"}, "app.corp", "hostname_mismatch")
	issue("leafPartialWild", leafTmpl("app*.example.com"), ecKey(), "interA")
	addCase("wildcard-partial-label", "partial-label wildcards are not supported", std, "leafPartialWild", []string{"interA"}, "app1.example.com", "hostname_mismatch")

	// --- Foreign PKI B with the same leaf names.
	issue("rootB", func() *x509.Certificate { t := caTmpl("Foreign Root B"); t.NotBefore, t.NotAfter = rootFrom, rootTo; return t }(), ecKey(), "")
	issue("interB", caTmpl("Foreign Intermediate B"), ecKey(), "rootB")
	issue("leafB", leafTmpl("app.example.com"), ecKey(), "interB")
	addCase("foreign-root", "chain to a root not in the bundle", std, "leafB", []string{"interB", "rootB"}, "app.example.com", "unknown_authority")
	addCase("bundle-intermediate-not-root", "an intermediate in the bundle is not a trust anchor", []string{"rootB", "interA"}, "leafA", nil, "app.example.com", "unknown_authority")
	// Impostor intermediate: same subject and SKI as interA, different key.
	issue("interAImpostor", caTmpl("Test Intermediate A"), ecKey(), "rootB", func(t *x509.Certificate) { t.SubjectKeyId = ents["interA"].cert.SubjectKeyId })
	issue("leafImpostor", leafTmpl("app.example.com"), ecKey(), "interAImpostor")
	addCase("impostor-chain", "impostor chain with interA's name leads to a foreign root", std, "leafImpostor", []string{"interAImpostor"}, "app.example.com", "unknown_authority")
	addCase("impostor-intermediate", "impostor with interA's name and SKI cannot have signed leafA", std, "leafA", []string{"interAImpostor"}, "app.example.com", "bad_signature")

	// Tampered signatures.
	tampered := append([]byte(nil), ents["leafA"].der...)
	tampered[len(tampered)-3] ^= 0x01
	raw["leafA-badsig"] = tampered
	addCase("tampered-signature", "a signature byte flipped", std, "leafA-badsig", []string{"interA"}, "app.example.com", "bad_signature")
	tbsTampered := append([]byte(nil), ents["leafA"].der...)
	idx := strings.Index(string(tbsTampered), "www.example.com")
	tbsTampered[idx] = 'v'
	raw["leafA-badtbs"] = tbsTampered
	addCase("tampered-tbs", "a SAN byte changed after signing", std, "leafA-badtbs", []string{"interA"}, "app.example.com", "bad_signature")

	// Corrupted candidate must not hide a valid path: same subject+SKI as
	// interA, bad signature, presented first.
	badInter := append([]byte(nil), ents["interA"].der...)
	badInter[len(badInter)-3] ^= 0x01
	raw["interA-badsig"] = badInter
	addCase("corrupted-candidate-then-valid", "first candidate has a bad signature, second is valid", std, "leafA", []string{"interA-badsig", "interA"}, "app.example.com", "ok")
	addCase("corrupted-candidate-only", "only the corrupted candidate", std, "leafA", []string{"interA-badsig"}, "app.example.com", "bad_signature")
	issue("interAExpired", caTmpl("Test Intermediate A"), interAKey, "rootA", func(t *x509.Certificate) {
		t.NotBefore, t.NotAfter = time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	})
	addCase("expired-candidate-then-valid", "expired copy of the intermediate is tried first", std, "leafA", []string{"interAExpired", "interA"}, "app.example.com", "ok")
	addCase("expired-intermediate", "only an expired intermediate", std, "leafA", []string{"interAExpired"}, "app.example.com", "expired")
	raw["garbage"] = []byte("this is not DER at all")
	addCase("malformed-candidate-then-valid", "an unparseable presented certificate is skipped", std, "leafA", []string{"garbage", "interA"}, "app.example.com", "ok")

	// Validity.
	issue("leafExpired", leafTmpl("app.example.com"), ecKey(), "interA", func(t *x509.Certificate) {
		t.NotBefore, t.NotAfter = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 6, 15, 11, 59, 59, 0, time.UTC)
	})
	addCase("expired-leaf", "notAfter one second before the verification time", std, "leafExpired", []string{"interA"}, "app.example.com", "expired")
	issue("leafNotYet", leafTmpl("app.example.com"), ecKey(), "interA", func(t *x509.Certificate) {
		t.NotBefore, t.NotAfter = time.Date(2026, 6, 15, 12, 0, 1, 0, time.UTC), to
	})
	addCase("not-yet-valid-leaf", "notBefore one second after the verification time", std, "leafNotYet", []string{"interA"}, "app.example.com", "not_yet_valid")
	issue("leafEdge", leafTmpl("app.example.com"), ecKey(), "interA", func(t *x509.Certificate) {
		t.NotBefore, t.NotAfter = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), verifyTime
	})
	addCase("valid-notafter-inclusive", "notAfter equal to the verification time is still valid", std, "leafEdge", []string{"interA"}, "app.example.com", "ok")
	issue("rootExpired", func() *x509.Certificate {
		t := caTmpl("Expired Root")
		t.NotBefore, t.NotAfter = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		return t
	}(), ecKey(), "")
	issue("leafUnderExpiredRoot", leafTmpl("app.example.com"), ecKey(), "rootExpired")
	addCase("expired-root", "trust anchor expired", []string{"rootExpired"}, "leafUnderExpiredRoot", nil, "app.example.com", "expired")

	// EKU.
	issue("leafClientAuth", leafTmpl("app.example.com"), ecKey(), "interA", func(t *x509.Certificate) { t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} })
	addCase("eku-client-only", "leaf EKU without serverAuth", std, "leafClientAuth", []string{"interA"}, "app.example.com", "incompatible_usage")
	issue("leafNoEKU", leafTmpl("app.example.com"), ecKey(), "interA", func(t *x509.Certificate) { t.ExtKeyUsage = nil })
	addCase("eku-absent", "leaf without EKU is accepted (Go, Chromium)", std, "leafNoEKU", []string{"interA"}, "app.example.com", "ok")
	issue("leafAnyEKU", leafTmpl("app.example.com"), ecKey(), "interA", func(t *x509.Certificate) { t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageAny} })
	addCase("eku-any", "anyExtendedKeyUsage is accepted (Go, Chromium non-strict)", std, "leafAnyEKU", []string{"interA"}, "app.example.com", "ok")
	interEKUKey := ecKey()
	issue("interClientOnly", caTmpl("Intermediate ClientAuth Only"), interEKUKey, "rootA", func(t *x509.Certificate) { t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} })
	issue("leafUnderClientInter", leafTmpl("app.example.com"), ecKey(), "interClientOnly")
	addCase("eku-intermediate-restricts", "intermediate EKU excludes serverAuth", std, "leafUnderClientInter", []string{"interClientOnly"}, "app.example.com", "incompatible_usage")
	issue("interServerEKU", caTmpl("Intermediate ClientAuth Only"), interEKUKey, "rootA", func(t *x509.Certificate) { t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} })
	addCase("eku-alternate-path", "first path fails EKU, an alternate intermediate allows it", std, "leafUnderClientInter", []string{"interClientOnly", "interServerEKU"}, "app.example.com", "ok")

	// Key usage.
	issue("leafKUCertSign", leafTmpl("app.example.com"), ecKey(), "interA", func(t *x509.Certificate) { t.KeyUsage = x509.KeyUsageCertSign })
	addCase("ku-leaf-wrong", "leaf KU without digitalSignature", std, "leafKUCertSign", []string{"interA"}, "app.example.com", "invalid_key_usage")
	issue("leafRSAKeyEnc", leafTmpl("app.example.com"), rsaKey(2048), "interA", func(t *x509.Certificate) { t.KeyUsage = x509.KeyUsageKeyEncipherment })
	addCase("ku-leaf-rsa-keyencipherment", "RSA leaf with keyEncipherment only", std, "leafRSAKeyEnc", []string{"interA"}, "app.example.com", "ok")
	issue("leafECKeyEnc", leafTmpl("app.example.com"), ecKey(), "interA", func(t *x509.Certificate) { t.KeyUsage = x509.KeyUsageKeyEncipherment })
	addCase("ku-leaf-ec-keyencipherment", "EC leaf with keyEncipherment only", std, "leafECKeyEnc", []string{"interA"}, "app.example.com", "invalid_key_usage")
	interNoCertSignKey := ecKey()
	issue("interNoCertSign", caTmpl("Intermediate Without CertSign"), interNoCertSignKey, "rootA", func(t *x509.Certificate) { t.KeyUsage = x509.KeyUsageDigitalSignature })
	issue("leafUnderNoCertSign", leafTmpl("app.example.com"), ecKey(), "interNoCertSign")
	addCase("ku-intermediate-no-certsign", "issuer KU lacks keyCertSign", std, "leafUnderNoCertSign", []string{"interNoCertSign"}, "app.example.com", "not_authorized_to_sign")

	// Basic constraints.
	issue("interNotCA", caTmpl("Intermediate CA False"), ecKey(), "rootA", func(t *x509.Certificate) { t.IsCA = false; t.KeyUsage = x509.KeyUsageCertSign })
	issue("leafUnderNotCA", leafTmpl("app.example.com"), ecKey(), "interNotCA")
	addCase("issuer-ca-false", "issuer has cA=FALSE", std, "leafUnderNotCA", []string{"interNotCA"}, "app.example.com", "not_authorized_to_sign")
	issue("interNoBC", caTmpl("Intermediate No BasicConstraints"), ecKey(), "rootA", func(t *x509.Certificate) { t.IsCA = false; t.BasicConstraintsValid = false; t.KeyUsage = x509.KeyUsageCertSign })
	issue("leafUnderNoBC", leafTmpl("app.example.com"), ecKey(), "interNoBC")
	addCase("issuer-no-basic-constraints", "issuer without basicConstraints", std, "leafUnderNoBC", []string{"interNoBC"}, "app.example.com", "not_authorized_to_sign")

	// pathLen.
	issue("interPL0", caTmpl("Intermediate PathLen 0"), ecKey(), "rootA", func(t *x509.Certificate) { t.MaxPathLen = 0; t.MaxPathLenZero = true })
	issue("subUnderPL0", caTmpl("Sub-intermediate under PathLen 0"), ecKey(), "interPL0")
	issue("leafUnderSubPL0", leafTmpl("app.example.com"), ecKey(), "subUnderPL0")
	addCase("pathlen-exceeded", "pathLen 0 CA followed by another intermediate", std, "leafUnderSubPL0", []string{"subUnderPL0", "interPL0"}, "app.example.com", "path_length_exceeded")
	issue("leafUnderPL0", leafTmpl("app.example.com"), ecKey(), "interPL0")
	addCase("pathlen-zero-ok", "pathLen 0 CA issuing the leaf directly", std, "leafUnderPL0", []string{"interPL0"}, "app.example.com", "ok")
	issue("interPL1", caTmpl("Intermediate PathLen 1"), ecKey(), "rootA", func(t *x509.Certificate) { t.MaxPathLen = 1 })
	issue("subUnderPL1", caTmpl("Sub-intermediate under PathLen 1"), ecKey(), "interPL1")
	issue("leafUnderSubPL1", leafTmpl("app.example.com"), ecKey(), "subUnderPL1")
	addCase("pathlen-one-ok", "pathLen 1 CA followed by one intermediate", std, "leafUnderSubPL1", []string{"subUnderPL1", "interPL1"}, "app.example.com", "ok")

	// Name constraints.
	issue("interNCPerm", caTmpl("Intermediate NC permitted example.com"), ecKey(), "rootA", func(t *x509.Certificate) {
		t.PermittedDNSDomainsCritical = true
		t.PermittedDNSDomains = []string{"example.com"}
		_, n, _ := net.ParseCIDR("10.0.0.0/8")
		t.PermittedIPRanges = []*net.IPNet{n}
	})
	issue("leafNCPermOK", leafTmpl("app.example.com"), ecKey(), "interNCPerm", func(t *x509.Certificate) { t.IPAddresses = []net.IP{net.ParseIP("10.1.2.3").To4()} })
	addCase("nc-permitted-ok", "DNS and IP inside permitted subtrees", std, "leafNCPermOK", []string{"interNCPerm"}, "app.example.com", "ok")
	issue("leafNCPermBad", leafTmpl("app.example.com", "evil.example.org"), ecKey(), "interNCPerm")
	addCase("nc-permitted-violation", "a second SAN outside the permitted subtree (all SANs are checked)", std, "leafNCPermBad", []string{"interNCPerm"}, "app.example.com", "name_constraints_violation")
	issue("leafNCPermBadIP", leafTmpl("app.example.com"), ecKey(), "interNCPerm", func(t *x509.Certificate) { t.IPAddresses = []net.IP{net.ParseIP("192.168.1.1").To4()} })
	addCase("nc-permitted-ip-violation", "IP SAN outside the permitted range", std, "leafNCPermBadIP", []string{"interNCPerm"}, "app.example.com", "name_constraints_violation")
	issue("interNCExcl", caTmpl("Intermediate NC excluded"), ecKey(), "rootA", func(t *x509.Certificate) {
		t.ExcludedDNSDomains = []string{"secret.example.com", "a.example.net"}
	})
	issue("leafNCExclOK", leafTmpl("app.example.com"), ecKey(), "interNCExcl")
	addCase("nc-excluded-ok", "name outside the excluded subtree", std, "leafNCExclOK", []string{"interNCExcl"}, "app.example.com", "ok")
	issue("leafNCExclBad", leafTmpl("db.secret.example.com"), ecKey(), "interNCExcl")
	addCase("nc-excluded-violation", "name inside the excluded subtree", std, "leafNCExclBad", []string{"interNCExcl"}, "db.secret.example.com", "name_constraints_violation")
	issue("leafNCExclWild", leafTmpl("*.example.net"), ecKey(), "interNCExcl")
	addCase("nc-excluded-wildcard", "wildcard SAN that could cover an excluded name", std, "leafNCExclWild", []string{"interNCExcl"}, "b.example.net", "name_constraints_violation")
	issue("rootNC", func() *x509.Certificate {
		t := caTmpl("Root NC permitted example.com")
		t.NotBefore, t.NotAfter = rootFrom, rootTo
		t.PermittedDNSDomains = []string{"example.com"}
		return t
	}(), ecKey(), "")
	issue("leafUnderRootNC", leafTmpl("evil.example.org"), ecKey(), "rootNC")
	addCase("nc-on-root", "constraints of the trust anchor apply (Go)", []string{"rootNC"}, "leafUnderRootNC", nil, "evil.example.org", "name_constraints_violation")
	// directoryName constraint, critical: unsupported → unhandled critical extension (Go).
	name, _ := asn1.Marshal(pkix.Name{CommonName: "x"}.ToRDNSequence())
	ncDir := tlv(0x30, tlv(0xa0, tlv(0x30, tlv(0xa4, name))))
	issue("interNCDir", caTmpl("Intermediate NC directoryName"), ecKey(), "rootA", ext(asn1.ObjectIdentifier{2, 5, 29, 30}, true, ncDir))
	issue("leafUnderNCDir", leafTmpl("app.example.com"), ecKey(), "interNCDir")
	addCase("nc-directoryname-critical", "critical NC with an unsupported name type", std, "leafUnderNCDir", []string{"interNCDir"}, "app.example.com", "unhandled_critical_extension")

	// Unknown critical extensions.
	unk := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1}
	issue("leafUnknownCrit", leafTmpl("app.example.com"), ecKey(), "interA", ext(unk, true, []byte{0x05, 0x00}))
	addCase("unknown-critical-leaf", "unknown critical extension on the leaf", std, "leafUnknownCrit", []string{"interA"}, "app.example.com", "unhandled_critical_extension")
	issue("leafUnknownNonCrit", leafTmpl("app.example.com"), ecKey(), "interA", ext(unk, false, []byte{0x05, 0x00}))
	addCase("unknown-noncritical-leaf", "unknown non-critical extension is ignored", std, "leafUnknownNonCrit", []string{"interA"}, "app.example.com", "ok")
	issue("interUnknownCrit", caTmpl("Intermediate Unknown Critical"), ecKey(), "rootA", ext(unk, true, []byte{0x05, 0x00}))
	issue("leafUnderUnknownCrit", leafTmpl("app.example.com"), ecKey(), "interUnknownCrit")
	addCase("unknown-critical-intermediate", "unknown critical extension on the intermediate", std, "leafUnderUnknownCrit", []string{"interUnknownCrit"}, "app.example.com", "unhandled_critical_extension")
	msap := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 21, 10}
	msapVal := tlv(0x30, tlv(0x30, tlv(0x06, []byte{0x2b, 6, 1, 5, 5, 7, 3, 1})))
	issue("leafMSAppPol", leafTmpl("app.example.com"), ecKey(), "interA", ext(msap, true, msapVal))
	addCase("ms-application-policies-with-eku", "critical msApplicationPolicies ignored when EKU is present (Chromium)", std, "leafMSAppPol", []string{"interA"}, "app.example.com", "ok")
	issue("leafMSAppPolNoEKU", leafTmpl("app.example.com"), ecKey(), "interA", func(t *x509.Certificate) { t.ExtKeyUsage = nil }, ext(msap, true, msapVal))
	addCase("ms-application-policies-without-eku", "critical msApplicationPolicies without EKU", std, "leafMSAppPolNoEKU", []string{"interA"}, "app.example.com", "unhandled_critical_extension")
	crldp := tlv(0x30, tlv(0x30, tlv(0xa0, tlv(0xa0, tlv(0x86, []byte("http://crl.example.com/a.crl"))))))
	issue("leafCritCRLDP", leafTmpl("app.example.com"), ecKey(), "interA", ext(asn1.ObjectIdentifier{2, 5, 29, 31}, true, crldp))
	addCase("critical-crldp", "critical CRL distribution points (Chromium rejects, Go accepts)", std, "leafCritCRLDP", []string{"interA"}, "app.example.com", "unhandled_critical_extension")

	// Policies.
	issue("interReqPolicy", caTmpl("Intermediate requireExplicitPolicy"), ecKey(), "rootA", ext(asn1.ObjectIdentifier{2, 5, 29, 36}, true, []byte{0x30, 0x03, 0x80, 0x01, 0x00}))
	issue("leafUnderReqPolicy", leafTmpl("app.example.com"), ecKey(), "interReqPolicy")
	addCase("policy-require-explicit", "requireExplicitPolicy is not evaluated (fail closed)", std, "leafUnderReqPolicy", []string{"interReqPolicy"}, "app.example.com", "unsupported_policy")

	// Algorithms and keys.
	issue("rootRSA", func() *x509.Certificate { t := caTmpl("Test Root RSA"); t.NotBefore, t.NotAfter = rootFrom, rootTo; return t }(), rsaKey(3072), "")
	issue("interRSAPSS", caTmpl("Intermediate RSA-PSS"), rsaKey(2048), "rootRSA", func(t *x509.Certificate) { t.SignatureAlgorithm = x509.SHA256WithRSAPSS })
	issue("leafRSAPSS", leafTmpl("app.example.com"), rsaKey(2048), "interRSAPSS", func(t *x509.Certificate) { t.SignatureAlgorithm = x509.SHA384WithRSAPSS })
	addCase("valid-rsa-pss", "RSA root, RSA-PSS signed intermediate and leaf", []string{"rootRSA"}, "leafRSAPSS", []string{"interRSAPSS"}, "app.example.com", "ok")
	issue("interRSA1024", caTmpl("Intermediate RSA 1024"), rsaKey(1024), "rootRSA")
	issue("leafUnderRSA1024", leafTmpl("app.example.com"), ecKey(), "interRSA1024")
	addCase("weak-rsa-issuer", "issuer RSA key below 2048 bits", []string{"rootRSA"}, "leafUnderRSA1024", []string{"interRSA1024"}, "app.example.com", "weak_key")
	issue("interEd", caTmpl("Intermediate Ed25519"), edKey(), "rootA")
	issue("leafUnderEd", leafTmpl("app.example.com"), ecKey(), "interEd")
	addCase("ed25519-issuer", "Ed25519 issuer is not accepted (Chromium)", std, "leafUnderEd", []string{"interEd"}, "app.example.com", "unsupported_algorithm")

	// Leaf that is itself a trust anchor.
	issue("selfSignedServer", func() *x509.Certificate {
		t := caTmpl("self-signed server")
		t.NotBefore, t.NotAfter = from, to
		t.DNSNames = []string{"app.example.com"}
		t.KeyUsage |= x509.KeyUsageDigitalSignature
		return t
	}(), ecKey(), "")
	addCase("leaf-is-trust-anchor", "bundled self-signed certificate used as the leaf (Chromium rejects, Go accepts)", []string{"selfSignedServer"}, "selfSignedServer", nil, "app.example.com", "leaf_is_trust_anchor")
	addCase("self-signed-leaf-not-in-bundle", "self-signed server certificate not in the bundle", std, "selfSignedServer", nil, "app.example.com", "unknown_authority")

	// Cycles: X and Y cross-signed, neither reaches a root.
	kx, ky := ecKey(), ecKey()
	issue("cycleX", caTmpl("Cycle X"), kx, "", func(t *x509.Certificate) { t.Subject.CommonName = "Cycle X" })
	issue("cycleY", caTmpl("Cycle Y"), ky, "cycleX")
	issue("cycleXbyY", caTmpl("Cycle X"), kx, "cycleY")
	issue("leafUnderCycle", leafTmpl("app.example.com"), ecKey(), "cycleXbyY")
	addCase("cycle-no-root", "mutually cross-signed intermediates without a path to a root", std, "leafUnderCycle", []string{"cycleXbyY", "cycleY"}, "app.example.com", "unknown_authority")
	issue("cycleXbyRoot", caTmpl("Cycle X"), kx, "rootA")
	addCase("cycle-with-exit", "cycle plus one cross-sign to the bundled root", std, "leafUnderCycle", []string{"cycleXbyY", "cycleY", "cycleXbyRoot"}, "app.example.com", "ok")

	// Limits: many same-name same-SKI candidates exhaust the signature budget.
	var bogus []string
	for i := 0; i < 110; i++ {
		n := fmt.Sprintf("bogusInterA%03d", i)
		issue(n, caTmpl("Test Intermediate A"), ecKey(), "rootA", func(t *x509.Certificate) { t.SubjectKeyId = ents["interA"].cert.SubjectKeyId })
		bogus = append(bogus, n)
	}
	addCase("limit-signature-checks", "110 same-name candidates before the real intermediate", append(append([]string{"rootA"}, bogus...), "interA"), "leafA", nil, "app.example.com", "path_building_limit")
	addCase("limit-few-bogus-candidates", "10 same-name candidates before the real intermediate", append(append([]string{"rootA"}, bogus[:10]...), "interA"), "leafA", nil, "app.example.com", "ok")
	var many []string
	for i := 0; i < 17; i++ {
		many = append(many, "interA")
	}
	addCase("limit-too-many-intermediates", "17 presented certificates", std, "leafA", many, "app.example.com", "input_too_large")
	issue("leafHuge", leafTmpl("app.example.com"), ecKey(), "interA", ext(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 2}, false, tlv(0x04, make([]byte, 70000))))
	addCase("limit-certificate-size", "leaf larger than 64 KiB", std, "leafHuge", []string{"interA"}, "app.example.com", "input_too_large")
	var ncNames, sanNames []string
	for i := 0; i < 1100; i++ {
		ncNames = append(ncNames, fmt.Sprintf("p%d.example.com", i))
		sanNames = append(sanNames, fmt.Sprintf("h%d.p%d.example.com", i, i%1000))
	}
	issue("interNCMany", caTmpl("Intermediate NC many"), ecKey(), "rootA", func(t *x509.Certificate) { t.PermittedDNSDomains = ncNames[:1000] })
	issue("leafManySANs", leafTmpl(sanNames...), ecKey(), "interNCMany", func(t *x509.Certificate) { t.Subject.CommonName = "many SANs" })
	addCase("limit-name-constraint-work", "1100 SANs × 1000 constraints exceeds the comparison budget", std, "leafManySANs", []string{"interNCMany"}, sanNames[0], "path_building_limit")
	issue("interNCManyEmpty", caTmpl("Intermediate NC many, empty last"), ecKey(), "rootA", func(t *x509.Certificate) { t.PermittedDNSDomains = append(append([]string(nil), ncNames[:1000]...), "") })
	issue("leafManySANsEmpty", leafTmpl(sanNames...), ecKey(), "interNCManyEmpty", func(t *x509.Certificate) { t.Subject.CommonName = "many SANs, empty constraint" })
	addCase("limit-name-constraint-empty-last", "scanning for an empty constraint is charged to the budget too", std, "leafManySANsEmpty", []string{"interNCManyEmpty"}, sanNames[0], "path_building_limit")

	// Review regressions: SAN entries in a form only another parser would read.
	sanCons := tlv(0x30, tlv(0xa2, tlv(0x04, []byte("victim.example.org"))))
	issue("leafConstructedDNS", leafTmpl(), ecKey(), "interNCPerm", func(t *x509.Certificate) { t.DNSNames = nil }, ext(asn1.ObjectIdentifier{2, 5, 29, 17}, false, sanCons))
	addCase("san-constructed-dnsname", "constructed [2] SAN cannot bypass name constraints", std, "leafConstructedDNS", []string{"interNCPerm"}, "victim.example.org", "malformed_certificate")
	sanConsIP := tlv(0x30, tlv(0xa7, tlv(0x04, []byte{8, 8, 8, 8})))
	issue("leafConstructedIP", leafTmpl(), ecKey(), "interNCPerm", func(t *x509.Certificate) { t.DNSNames = nil }, ext(asn1.ObjectIdentifier{2, 5, 29, 17}, false, sanConsIP))
	addCase("san-constructed-ip", "constructed [7] SAN cannot bypass IP name constraints", std, "leafConstructedIP", []string{"interNCPerm"}, "8.8.8.8", "malformed_certificate")
	// A ~30 KB single-arc OID (CPU DoS probe); bytes patched after signing.
	arcs := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555}
	for i := 0; i < 30000; i++ {
		arcs = append(arcs, 1)
	}
	issue("hugeOIDCert", caTmpl("Huge OID"), ecKey(), "rootA", ext(arcs, false, []byte{0x05, 0x00}))
	huge := append([]byte(nil), ents["hugeOIDCert"].der...)
	run := strings.Repeat("\x01", 30000)
	at := strings.Index(string(huge), run)
	for i := at; i < at+29999; i++ {
		huge[i] = 0x81
	}
	raw["hugeOID"] = huge
	var junk []string
	for i := 0; i < 15; i++ {
		junk = append(junk, "hugeOID")
	}
	addCase("limit-huge-oid", "15 presented certificates with a 30 KB OID do not stall verification", std, "leafA", append(junk, "interA"), "app.example.com", "ok")

	// URI and email host constraints: "host" is exactly that host, ".host" its subdomains (RFC 5280; Go also allows subdomains of "host").
	issue("interNCHost", caTmpl("Intermediate NC hosts"), ecKey(), "rootA", func(t *x509.Certificate) {
		t.PermittedDNSDomainsCritical = true
		t.PermittedDNSDomains = []string{"example.com"}
		t.PermittedURIDomains = []string{"service.example"}
		t.PermittedEmailAddresses = []string{"service.example"}
	})
	mustURL := func(s string) *url.URL { u, err := url.Parse(s); must(err); return u }
	withNames := func(uri, email string) opt {
		return func(t *x509.Certificate) {
			t.URIs = []*url.URL{mustURL(uri)}
			t.EmailAddresses = []string{email}
		}
	}
	issue("leafHostExact", leafTmpl("app.example.com"), ecKey(), "interNCHost", withNames("https://service.example/path", "user@service.example"))
	addCase("nc-uri-email-exact-host", "URI and email on exactly the permitted host", std, "leafHostExact", []string{"interNCHost"}, "app.example.com", "ok")
	issue("leafURISub", leafTmpl("app.example.com"), ecKey(), "interNCHost", withNames("https://sub.service.example/", "user@service.example"))
	addCase("nc-uri-subdomain", "URI host constraint without a leading dot does not permit subdomains", std, "leafURISub", []string{"interNCHost"}, "app.example.com", "name_constraints_violation")
	issue("leafEmailSub", leafTmpl("app.example.com"), ecKey(), "interNCHost", withNames("https://service.example/", "user@sub.service.example"))
	addCase("nc-email-subdomain", "email host constraint without a leading dot does not permit subdomains", std, "leafEmailSub", []string{"interNCHost"}, "app.example.com", "name_constraints_violation")
	issue("leafURINoAuthority", leafTmpl("app.example.com"), ecKey(), "interNCHost", withNames("https:service.example/path", "user@service.example"))
	addCase("nc-uri-no-authority", "URI without an authority has no host to match", std, "leafURINoAuthority", []string{"interNCHost"}, "app.example.com", "name_constraints_violation")
	issue("interNCHostDot", caTmpl("Intermediate NC host subdomains"), ecKey(), "rootA", func(t *x509.Certificate) {
		t.PermittedDNSDomainsCritical = true
		t.PermittedURIDomains = []string{".service.example"}
		t.PermittedEmailAddresses = []string{".service.example"}
	})
	issue("leafHostDot", leafTmpl("app.example.com"), ecKey(), "interNCHostDot", withNames("https://sub.service.example/", "user@sub.service.example"))
	addCase("nc-uri-email-leading-dot", "\".host\" permits subdomains", std, "leafHostDot", []string{"interNCHostDot"}, "app.example.com", "ok")

	issue("leafURIEmptyAuthority", leafTmpl("app.example.com"), ecKey(), "interNCHost", withNames("https:///service.example/path", "user@service.example"))
	addCase("nc-uri-empty-authority", "URI with an empty authority; WHATWG would take the host from the path", std, "leafURIEmptyAuthority", []string{"interNCHost"}, "app.example.com", "name_constraints_violation")
	issue("interNCHostExcl", caTmpl("Intermediate NC excluded hosts"), ecKey(), "rootA", func(t *x509.Certificate) {
		t.ExcludedURIDomains = []string{"service.example"}
		t.ExcludedEmailAddresses = []string{"service.example"}
	})
	issue("leafURIExclSub", leafTmpl("app.example.com"), ecKey(), "interNCHostExcl", withNames("https://sub.service.example/", "user@other.example"))
	addCase("nc-uri-excluded-subdomain", "an excluded URI host also excludes its subdomains (Go rule kept for exclusions)", std, "leafURIExclSub", []string{"interNCHostExcl"}, "app.example.com", "name_constraints_violation")
	issue("leafURIExclOther", leafTmpl("app.example.com"), ecKey(), "interNCHostExcl", withNames("https://other.example/", "user@other.example"))
	addCase("nc-uri-excluded-other", "names outside the excluded host are unaffected", std, "leafURIExclOther", []string{"interNCHostExcl"}, "app.example.com", "ok")

	// rfc822Name constraints apply to the subject emailAddress of a certificate without SAN (RFC 5280; Go skips it).
	issue("rootNCEmail", func() *x509.Certificate {
		t := caTmpl("Root NC email example.com")
		t.NotBefore, t.NotAfter = rootFrom, rootTo
		t.PermittedEmailAddresses = []string{"example.com"}
		return t
	}(), ecKey(), "")
	emailAttr := pkix.AttributeTypeAndValue{Type: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}, Value: "ca@other.example"}
	issue("interSubjectEmail", caTmpl("Intermediate subject email"), ecKey(), "rootNCEmail", func(t *x509.Certificate) { t.Subject.ExtraNames = []pkix.AttributeTypeAndValue{emailAttr} })
	issue("leafUnderSubjectEmail", leafTmpl("app.example.com"), ecKey(), "interSubjectEmail")
	addCase("nc-subject-email-no-san", "an email constraint applies to the subject emailAddress of a SAN-less intermediate", []string{"rootNCEmail"}, "leafUnderSubjectEmail", []string{"interSubjectEmail"}, "app.example.com", "name_constraints_violation")
	emailOK := pkix.AttributeTypeAndValue{Type: emailAttr.Type, Value: "ca@example.com"}
	issue("interSubjectEmailOK", caTmpl("Intermediate subject email ok"), ecKey(), "rootNCEmail", func(t *x509.Certificate) { t.Subject.ExtraNames = []pkix.AttributeTypeAndValue{emailOK} })
	issue("leafUnderSubjectEmailOK", leafTmpl("app.example.com"), ecKey(), "interSubjectEmailOK")
	addCase("nc-subject-email-permitted", "a permitted subject emailAddress passes", []string{"rootNCEmail"}, "leafUnderSubjectEmailOK", []string{"interSubjectEmailOK"}, "app.example.com", "ok")

	// Same subject and key, with and without SAN (cycle detection, test/parser.test.ts).
	sameKey := ecKey()
	issue("sameKeyWithSAN", caTmpl("Same Key CA"), sameKey, "rootA", func(t *x509.Certificate) { t.DNSNames = []string{"ca.example.com"} })
	issue("sameKeyNoSAN", caTmpl("Same Key CA"), sameKey, "rootA")

	// GeneralSubtree maximum: Go ignores it; ignoring it would widen the subtree.
	ncMax := tlv(0x30, tlv(0xa0, tlv(0x30, tlv(0x82, []byte("example.com")), tlv(0x81, []byte{0}))))
	issue("interNCMax", caTmpl("Intermediate NC maximum 0"), ecKey(), "rootA", ext(asn1.ObjectIdentifier{2, 5, 29, 30}, true, ncMax))
	issue("leafUnderNCMax", leafTmpl("www.example.com"), ecKey(), "interNCMax")
	addCase("nc-subtree-maximum", "a subtree bound is rejected, not ignored", std, "leafUnderNCMax", []string{"interNCMax"}, "www.example.com", "unknown_authority")

	// Key rollover: a self-issued CA signed by the previous key of the same name.
	issue("rootROld", func() *x509.Certificate { t := caTmpl("Test Root R"); t.NotBefore, t.NotAfter = rootFrom, rootTo; return t }(), ecKey(), "")
	issue("rootRNew", func() *x509.Certificate { t := caTmpl("Test Root R"); t.NotBefore, t.NotAfter = rootFrom, rootTo; return t }(), ecKey(), "rootROld", func(t *x509.Certificate) { t.AuthorityKeyId = ents["rootROld"].cert.SubjectKeyId })
	issue("leafUnderRNew", leafTmpl("app.example.com"), ecKey(), "rootRNew")
	addCase("rollover-new-with-old", "leaf → new root key (bundled, self-issued) → old root key", []string{"rootROld", "rootRNew"}, "leafUnderRNew", nil, "app.example.com", "ok")

	// Malformed DER.
	raw["leafA-truncated"] = ents["leafA"].der[:len(ents["leafA"].der)-10]
	addCase("malformed-truncated-leaf", "truncated DER", std, "leafA-truncated", []string{"interA"}, "app.example.com", "malformed_certificate")
	trailing := append(append([]byte(nil), ents["leafA"].der...), 0x00)
	raw["leafA-trailing"] = trailing
	addCase("malformed-trailing-data", "DER followed by a trailing byte", std, "leafA-trailing", []string{"interA"}, "app.example.com", "malformed_certificate")
	addCase("malformed-garbage-leaf", "not DER", std, "garbage", []string{"interA"}, "app.example.com", "malformed_certificate")
	// Long-form length where short form is required (non-minimal DER).
	d := ents["leafA"].der
	nonMin := append([]byte{0x30, 0x83, 0x00}, d[2:]...)
	if d[1] == 0x82 {
		nonMin = append([]byte{0x30, 0x83, 0x00, d[2], d[3]}, d[4:]...)
	}
	raw["leafA-nonminimal"] = nonMin
	addCase("malformed-nonminimal-length", "non-minimal length encoding", std, "leafA-nonminimal", []string{"interA"}, "app.example.com", "malformed_certificate")

	// --- Write
	for i := range cases {
		runOracle(&cases[i])
	}
	must(os.MkdirAll(filepath.Join(*out, "certs"), 0o755))
	names := make([]string, 0, len(ents))
	for n := range ents {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		p := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ents[n].der})
		must(os.WriteFile(filepath.Join(*out, "certs", n+".pem"), p, 0o644))
	}
	for n, b := range raw {
		must(os.WriteFile(filepath.Join(*out, "certs", n+".der"), b, 0o644))
	}
	meta := map[string]any{
		"generator":  "test/fixtures/gen (go run .)",
		"go":         runtime.Version(),
		"verifyTime": verifyTime.Format(time.RFC3339),
		"cases":      cases,
	}
	j, err := json.MarshalIndent(meta, "", "  ")
	must(err)
	must(os.WriteFile(filepath.Join(*out, "cases.json"), append(j, '\n'), 0o644))
	fmt.Printf("wrote %d certificates, %d raw blobs, %d cases\n", len(ents), len(raw), len(cases))
	_ = hex.EncodeToString
}

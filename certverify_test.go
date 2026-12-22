package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"net/http"
	"testing"
	"time"
)

// cvtPair holds a parsed certificate together with its private key
type cvtPair struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

var (
	cvtProxyOID = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 14} // RFC 3820 proxyCertInfo
	cvtBogusOID = asn1.ObjectIdentifier{1, 2, 3, 4, 5}              // unknown critical extension
	cvtCNOID    = asn1.ObjectIdentifier{2, 5, 4, 3}
)

func cvtTemplate(cn string, isCA bool, exts ...pkix.Extension) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber:          new(big.Int).SetInt64(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  isCA,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		ExtraExtensions:       exts,
	}
}

// cvtIssue creates a certificate; if parent is nil the certificate is self-signed
func cvtIssue(t *testing.T, tmpl *x509.Certificate, parent *cvtPair) cvtPair {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signerCert, signerKey := tmpl, key
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cvtPair{cert, key}
}

// cvtProxy issues an RFC 3820 style proxy of parent: subject = parent subject + one extra CN
func cvtProxy(t *testing.T, parent cvtPair, cn string) cvtPair {
	t.Helper()
	var rdns pkix.RDNSequence
	if _, err := asn1.Unmarshal(parent.cert.RawSubject, &rdns); err != nil {
		t.Fatal(err)
	}
	rdns = append(rdns, pkix.RelativeDistinguishedNameSET{{Type: cvtCNOID, Value: cn}})
	raw, err := asn1.Marshal(rdns)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := cvtTemplate(cn, false, pkix.Extension{Id: cvtProxyOID, Critical: true, Value: []byte{0x30, 0x00}})
	tmpl.RawSubject = raw
	return cvtIssue(t, tmpl, &parent)
}

func TestVerifyClientChain(t *testing.T) {
	ca := cvtIssue(t, cvtTemplate("Test CA", true), nil)
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	victim := cvtIssue(t, cvtTemplate("victim", false), &ca)
	now := time.Now()

	// attacker certs, never issued by the trusted CA
	attackerBogus := cvtIssue(t, cvtTemplate("attacker", false,
		pkix.Extension{Id: cvtBogusOID, Critical: true, Value: []byte{0x05, 0x00}}), nil)
	attackerFakeProxy := cvtIssue(t, cvtTemplate("attacker", false,
		pkix.Extension{Id: cvtProxyOID, Critical: true, Value: []byte{0x30, 0x00}}), nil)
	validProxy := cvtProxy(t, victim, "proxy1")

	tests := []struct {
		name    string
		chain   []*x509.Certificate
		roots   *x509.CertPool
		at      time.Time
		wantEE  *x509.Certificate // expected end-entity if success
		wantErr bool
	}{
		{"plain certificate passes", []*x509.Certificate{victim.cert}, roots, now, victim.cert, false},
		{"valid proxy chain passes and yields user cert", []*x509.Certificate{validProxy.cert, victim.cert}, roots, now, victim.cert, false},
		{"unknown critical extension leaf + victim cert is rejected", []*x509.Certificate{attackerBogus.cert, victim.cert}, roots, now, nil, true},
		{"self-signed proxy-looking leaf + victim cert is rejected", []*x509.Certificate{attackerFakeProxy.cert, victim.cert}, roots, now, nil, true},
		{"dangling proxy with no parent is rejected", []*x509.Certificate{validProxy.cert}, roots, now, nil, true},
		{"expired certificate is rejected", []*x509.Certificate{victim.cert}, roots, now.Add(48 * time.Hour), nil, true},
		{"not-yet-valid certificate is rejected", []*x509.Certificate{victim.cert}, roots, now.Add(-48 * time.Hour), nil, true},
		{"untrusted root is rejected", []*x509.Certificate{victim.cert}, x509.NewCertPool(), now, nil, true},
		{"nil root pool is rejected", []*x509.Certificate{victim.cert}, nil, now, nil, true},
		{"empty chain is rejected", nil, roots, now, nil, true},
		{"nil certificate in chain is rejected", []*x509.Certificate{nil}, roots, now, nil, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ee, err := verifyClientChain(tc.chain, tc.roots, tc.at)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got end-entity %v", ee.Subject)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if ee != tc.wantEE {
				t.Fatalf("wrong end-entity: got %v want %v", ee.Subject, tc.wantEE.Subject)
			}
		})
	}
}

// A proxy signed by a different key but carrying the victim's subject must be rejected
func TestVerifyClientChainForgedProxy(t *testing.T) {
	ca := cvtIssue(t, cvtTemplate("Test CA", true), nil)
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	victim := cvtIssue(t, cvtTemplate("victim", false), &ca)
	other := cvtIssue(t, cvtTemplate("victim", false), &ca) // same subject, different key
	forged := cvtProxy(t, other, "proxy1")                  // proxy of "other", not of victim
	if _, err := verifyClientChain([]*x509.Certificate{forged.cert, victim.cert}, roots, time.Now()); err == nil {
		t.Fatal("proxy not signed by the next certificate must be rejected")
	}
}

// A proxy whose subject does not extend the parent's subject must be rejected
func TestVerifyClientChainBadProxySubject(t *testing.T) {
	ca := cvtIssue(t, cvtTemplate("Test CA", true), nil)
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	victim := cvtIssue(t, cvtTemplate("victim", false), &ca)
	tmpl := cvtTemplate("somebody-else", false, pkix.Extension{Id: cvtProxyOID, Critical: true, Value: []byte{0x30, 0x00}})
	badSubject := cvtIssue(t, tmpl, &victim) // signed by victim, but subject unrelated
	if _, err := verifyClientChain([]*x509.Certificate{badSubject.cert, victim.cert}, roots, time.Now()); err == nil {
		t.Fatal("proxy with unrelated subject must be rejected")
	}
}

// Proxy chains deeper than maxProxyDepth must be rejected
func TestVerifyClientChainTooDeep(t *testing.T) {
	ca := cvtIssue(t, cvtTemplate("Test CA", true), nil)
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	cur := cvtIssue(t, cvtTemplate("victim", false), &ca)
	chain := []*x509.Certificate{cur.cert}
	for i := 0; i < maxProxyDepth+1; i++ {
		cur = cvtProxy(t, cur, "p")
		chain = append([]*x509.Certificate{cur.cert}, chain...)
	}
	if _, err := verifyClientChain(chain, roots, time.Now()); err == nil {
		t.Fatal("too deep proxy chain must be rejected")
	}
}

// VerifyPeerCertificate must reject the same attack when invoked as the TLS callback
func TestVerifyPeerCertificateCallback(t *testing.T) {
	ca := cvtIssue(t, cvtTemplate("Test CA", true), nil)
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	old := _rootCAs
	_rootCAs = roots
	defer func() { _rootCAs = old }()

	victim := cvtIssue(t, cvtTemplate("victim", false), &ca)
	attacker := cvtIssue(t, cvtTemplate("attacker", false,
		pkix.Extension{Id: cvtBogusOID, Critical: true, Value: []byte{0x05, 0x00}}), nil)

	if err := VerifyPeerCertificate([][]byte{victim.cert.Raw}, nil); err != nil {
		t.Fatalf("valid cert rejected: %v", err)
	}
	if err := VerifyPeerCertificate([][]byte{attacker.cert.Raw, victim.cert.Raw}, nil); err == nil {
		t.Fatal("attack chain must be rejected")
	}
	if err := VerifyPeerCertificate([][]byte{[]byte("garbage")}, nil); err == nil {
		t.Fatal("unparsable certificate must be rejected")
	}
}

func TestStripUntrustedHeaders(t *testing.T) {
	h := http.Header{}
	h.Set("Cms-Authz-Admin", "group:admin")
	h.Set("cms-authn-login", "victim")
	h.Set("Cms-Auth-Cert", "/DC=ch/CN=Victim")
	h.Set("Cms-Authn-Hmac", "deadbeef")
	h.Add("Cms-Dns", "/DC=ch/CN=A")
	h.Set("X-Auth-CouchDB-Roles", "_admin")
	h.Set("X-Auth-CouchDB-UserName", "admin")
	h.Set("Scope", "write:/")
	h.Set("Client-Host", "h")
	h.Set("Client-Id", "c")
	h.Set("Accept", "application/json")
	h.Set("Authorization", "Bearer token")
	h.Set("User-Agent", "test")

	stripUntrustedHeaders(h)

	if len(h) != 3 {
		t.Fatalf("expected only Accept, Authorization, User-Agent to remain, got %v", h)
	}
	for _, k := range []string{"Accept", "Authorization", "User-Agent"} {
		if h.Get(k) == "" {
			t.Errorf("header %s should be preserved", k)
		}
	}
}

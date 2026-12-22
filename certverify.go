package main

// certverify.go - strict validation of client certificate chains (including
// RFC 3820 / legacy Globus proxy certificates) and sanitization of
// identity-bearing request headers.

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// maxProxyDepth limits how many proxy certificates may precede the end-entity cert
const maxProxyDepth = 10

// critical extension OIDs that we explicitly accept on proxy certificates only
var proxyCertInfoOIDs = []asn1.ObjectIdentifier{
	{1, 3, 6, 1, 5, 5, 7, 1, 14},     // RFC 3820 id-pe-proxyCertInfo
	{1, 3, 6, 1, 4, 1, 3536, 1, 222}, // legacy Globus proxyCertInfo
}

func isProxyCertInfo(oid asn1.ObjectIdentifier) bool {
	for _, p := range proxyCertInfoOIDs {
		if oid.Equal(p) {
			return true
		}
	}
	return false
}

// isProxyCert returns true if the certificate carries only the proxy critical
// extension(s) as unhandled critical extensions (and at least one of them).
func isProxyCert(c *x509.Certificate) (bool, error) {
	if len(c.UnhandledCriticalExtensions) == 0 {
		return false, nil
	}
	for _, oid := range c.UnhandledCriticalExtensions {
		if !isProxyCertInfo(oid) {
			return false, fmt.Errorf("certificate %q has unsupported critical extension %v", c.Subject.String(), oid)
		}
	}
	return true, nil
}

// checkProxySubject requires proxy subject == parent subject + exactly one extra RDN.
// RDNs are compared on their raw DER encoding (pkix.Name collapses repeated CNs).
func checkProxySubject(proxy, parent *x509.Certificate) error {
	var ps, cs pkix.RDNSequence
	if _, err := asn1.Unmarshal(parent.RawSubject, &ps); err != nil {
		return fmt.Errorf("cannot parse parent subject: %w", err)
	}
	if _, err := asn1.Unmarshal(proxy.RawSubject, &cs); err != nil {
		return fmt.Errorf("cannot parse proxy subject: %w", err)
	}
	if len(cs) != len(ps)+1 {
		return errors.New("proxy subject must extend parent subject by exactly one RDN")
	}
	for i := range ps {
		a, err1 := asn1.Marshal(ps[i])
		b, err2 := asn1.Marshal(cs[i])
		if err1 != nil || err2 != nil || !bytes.Equal(a, b) {
			return errors.New("proxy certificate subject is not derived from parent subject")
		}
	}
	return nil
}

// checkProxyLink verifies that proxy was really issued by parent:
// issuer matches, subject is parent's subject plus extra RDN(s), and the
// signature verifies with parent's public key.
func checkProxyLink(proxy, parent *x509.Certificate) error {
	if string(proxy.RawIssuer) != string(parent.RawSubject) {
		return errors.New("proxy certificate issuer does not match parent subject")
	}
	if err := checkProxySubject(proxy, parent); err != nil {
		return err
	}
	// parent is an end-entity (or another proxy), not a CA, so we cannot use
	// CheckSignatureFrom (it enforces CA constraints); check the signature directly.
	if err := parent.CheckSignature(proxy.SignatureAlgorithm, proxy.RawTBSCertificate, proxy.Signature); err != nil {
		return fmt.Errorf("proxy certificate signature is invalid: %w", err)
	}
	return nil
}

// verifyClientChain validates the chain presented by a client and returns the
// effective end-entity certificate (the first non-proxy certificate), whose
// identity must be used for authorization. It fails closed: any certificate in
// the chain that cannot be validated causes an error.
func verifyClientChain(certs []*x509.Certificate, roots *x509.CertPool, now time.Time) (*x509.Certificate, error) {
	if len(certs) == 0 {
		return nil, errors.New("no client certificate provided")
	}
	// every presented certificate must be inside its validity window
	for _, c := range certs {
		if c == nil {
			return nil, errors.New("nil certificate in chain")
		}
		if now.Before(c.NotBefore) || now.After(c.NotAfter) {
			return nil, fmt.Errorf("certificate %q is not valid at %v (valid %v to %v)", c.Subject.String(), now, c.NotBefore, c.NotAfter)
		}
	}
	// walk the proxy certificates, each must be signed by the next one
	idx := 0
	for {
		isProxy, err := isProxyCert(certs[idx])
		if err != nil {
			return nil, err
		}
		if !isProxy {
			break
		}
		if idx+1 >= len(certs) || idx >= maxProxyDepth {
			return nil, errors.New("proxy certificate chain is incomplete or too deep")
		}
		if err := checkProxyLink(certs[idx], certs[idx+1]); err != nil {
			return nil, err
		}
		idx++
	}
	ee := certs[idx]
	if roots == nil {
		return nil, errors.New("no trusted root CAs are loaded")
	}
	inter := x509.NewCertPool()
	for _, c := range certs[idx+1:] {
		inter.AddCert(c)
	}
	_, err := ee.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		return nil, err
	}
	return ee, nil
}

// untrustedHeaderPrefixes lists inbound header name prefixes (lower case) that
// carry identity/authorization information and may only be set by this proxy.
var untrustedHeaderPrefixes = []string{
	"cms-",            // Cms-Authn-*, Cms-Authz-*, Cms-Auth-*, Cms-Dns, ...
	"x-auth-couchdb-", // CouchDB proxy authentication
}

// untrustedHeaderNames lists exact inbound header names (lower case) set by the proxy
var untrustedHeaderNames = []string{"scope", "client-host", "client-id"}

// stripUntrustedHeaders removes every identity-bearing header supplied by the
// client. It must run at the very start of each request handler, before the
// proxy sets its own headers.
func stripUntrustedHeaders(h http.Header) {
	for k := range h {
		lk := strings.ToLower(k)
		drop := false
		for _, p := range untrustedHeaderPrefixes {
			if strings.HasPrefix(lk, p) {
				drop = true
				break
			}
		}
		if !drop {
			for _, n := range untrustedHeaderNames {
				if lk == n {
					drop = true
					break
				}
			}
		}
		if drop {
			delete(h, k)
		}
	}
}

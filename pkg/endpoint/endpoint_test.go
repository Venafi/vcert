/*
 * Copyright Venafi, Inc. and CyberArk Software Ltd. ("CyberArk")
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package endpoint

import (
	"crypto/x509"
	"sort"
	"strings"
	"testing"

	"github.com/Venafi/vcert/v5/pkg/certificate"
)

func TestNewZoneConfiguration(t *testing.T) {
	zc := NewZoneConfiguration()
	if zc.CustomAttributeValues == nil {
		t.Fatalf("NewZoneConfiguration() did not initialize CustomAttributeValues map")
	}
}

func TestUpdateRequestSubject(t *testing.T) {
	req := certificate.Request{}
	req.Subject.CommonName = "vcert.test.vfidev.com"
	req.Subject.Organization = []string{"Venafi, Inc"}
	req.Subject.Locality = []string{"Las Vegas"}
	req.Subject.Province = []string{"Nevada"}
	req.Subject.Country = []string{"US"}

	z := getBaseZoneConfiguration()

	z.UpdateCertificateRequest(&req)

	sort.Strings(req.Subject.OrganizationalUnit)
	for _, val := range z.OrganizationalUnit {
		if sort.SearchStrings(req.Subject.OrganizationalUnit, val) >= len(req.Subject.OrganizationalUnit) {
			t.Fatalf("Updated request did not contain the expected OrganizationUnit: %s -- Actual Organizational Units %s", val, req.Subject.OrganizationalUnit)
		}
	}
	if req.SignatureAlgorithm != x509.SHA512WithRSA {
		t.Fatalf("Updated request did not contain the expected Signagure Algorithm: %v -- Actual: %v", x509.SHA512WithRSA, req.SignatureAlgorithm)
	}

	ks := req.KeyLength
	if ks != 4096 {
		t.Fatalf("1 getRequestKeySize did not return the expected value of 4096 -- Actual value %d", ks)
	}

	z.KeyConfiguration = nil
	req.KeyLength = 0
	z.UpdateCertificateRequest(&req)
	ks = req.KeyLength
	if ks != 2048 {
		t.Fatalf("2 getRequestKeySize did not return the expected value of %d -- Actual value %d", 2048, ks)
	}

	// an explicit key size the zone allows is kept, even below the recommended size
	z.KeyConfiguration = &AllowedKeyConfiguration{KeyType: certificate.KeyTypeRSA, KeySizes: []int{4096}}
	req.KeyType = certificate.KeyTypeRSA
	req.KeyLength = 2048
	z.UpdateCertificateRequest(&req)
	ks = req.KeyLength
	if ks != 2048 {
		t.Fatalf("3 getRequestKeySize did not return the expected value of 2048 -- Actual value %d", ks)
	}

	req.KeyLength = 0
	z.UpdateCertificateRequest(&req)
	ks = req.KeyLength
	if ks != 4096 {
		t.Fatalf("4 getRequestKeySize did not return the expected value of 4096 -- Actual value %d", ks)
	}
}

func TestUpdateRequestSubjectMostlyEmpty(t *testing.T) {
	req := certificate.Request{}
	req.Subject.CommonName = "vcert.test.vfidev.com"

	z := getBaseZoneConfiguration()

	z.UpdateCertificateRequest(&req)

	if req.Subject.Organization[0] != z.Organization {
		t.Fatalf("Updated request did not contain the expected Organization: %s -- Actual Organization: %s", z.Organization, req.Subject.Organization[0])
	}
	if !strings.EqualFold(req.Subject.Country[0], z.Country) {
		t.Fatalf("Updated request did not contain the expected Country: %s -- Actual Country %s", z.Country, req.Subject.Country[0])
	}
	if !strings.EqualFold(req.Subject.Province[0], z.Province) {
		t.Fatalf("Updated request did not contain the expected Province: %s -- Actual Province %s", z.Province, req.Subject.Province[0])
	}
	if !strings.EqualFold(req.Subject.Locality[0], z.Locality) {
		t.Fatalf("Updated request did not contain the expected Locality: %s -- Actual Locality %s", z.Locality, req.Subject.Locality[0])
	}

	sort.Strings(req.Subject.OrganizationalUnit)
	for _, val := range z.OrganizationalUnit {
		if sort.SearchStrings(req.Subject.OrganizationalUnit, val) >= len(req.Subject.OrganizationalUnit) {
			t.Fatalf("Updated request did not contain the expected OrganizationUnit: %s -- Actual Organizational Units %s", val, req.Subject.OrganizationalUnit)
		}
	}
	if req.SignatureAlgorithm != x509.SHA512WithRSA {
		t.Fatalf("Updated request did not contain the expected Signagure Algorithm: %v -- Actual: %v", x509.SHA512WithRSA, req.SignatureAlgorithm)
	}
}

func TestUpdateCertificateRequestKeepsExplicitRSAKeySize(t *testing.T) {
	cases := []struct {
		name        string
		requested   int
		recommended int
		allowed     []AllowedKeyConfiguration
		want        int
	}{
		{
			name:        "allowed size below the recommended size is kept",
			requested:   2048,
			recommended: 4096,
			allowed:     []AllowedKeyConfiguration{{KeyType: certificate.KeyTypeRSA, KeySizes: []int{2048, 4096}}},
			want:        2048,
		},
		{
			name:        "size below a locked key size is raised to the recommended size",
			requested:   2048,
			recommended: 4096,
			allowed:     []AllowedKeyConfiguration{{KeyType: certificate.KeyTypeRSA, KeySizes: []int{4096, 8192}}},
			want:        4096,
		},
		{
			name:        "size above the recommended size is kept",
			requested:   4096,
			recommended: 2048,
			allowed:     []AllowedKeyConfiguration{{KeyType: certificate.KeyTypeRSA, KeySizes: []int{2048, 4096}}},
			want:        4096,
		},
		{
			name:        "size is kept when the policy lists no RSA key sizes",
			requested:   2048,
			recommended: 4096,
			allowed:     []AllowedKeyConfiguration{{KeyType: certificate.KeyTypeECDSA, KeyCurves: []certificate.EllipticCurve{certificate.EllipticCurveP256}}},
			want:        2048,
		},
		{
			name:        "size below 2048 is raised to the recommended size even when allowed",
			requested:   1024,
			recommended: 2048,
			allowed:     []AllowedKeyConfiguration{{KeyType: certificate.KeyTypeRSA, KeySizes: certificate.AllSupportedKeySizes()}},
			want:        2048,
		},
		{
			name:        "size below 2048 is raised when the policy lists no RSA key sizes",
			requested:   1024,
			recommended: 2048,
			allowed:     []AllowedKeyConfiguration{{KeyType: certificate.KeyTypeECDSA, KeyCurves: []certificate.EllipticCurve{certificate.EllipticCurveP256}}},
			want:        2048,
		},
		{
			name:        "size below 2048 equal to the recommended size is kept",
			requested:   1024,
			recommended: 1024,
			allowed:     []AllowedKeyConfiguration{{KeyType: certificate.KeyTypeRSA, KeySizes: certificate.AllSupportedKeySizes()}},
			want:        1024,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			z := getBaseZoneConfiguration()
			z.AllowedKeyConfigurations = tc.allowed
			z.KeyConfiguration = &AllowedKeyConfiguration{KeyType: certificate.KeyTypeRSA, KeySizes: []int{tc.recommended}}
			req := certificate.Request{KeyType: certificate.KeyTypeRSA, KeyLength: tc.requested}

			z.UpdateCertificateRequest(&req)

			if req.KeyLength != tc.want {
				t.Fatalf("expected key length %d, got %d", tc.want, req.KeyLength)
			}
		})
	}
}

func TestUpdateCertificateRequestRSAKeySizeFromZone(t *testing.T) {
	for _, recommended := range []int{3072, 1024} {
		z := getBaseZoneConfiguration()
		z.AllowedKeyConfigurations = []AllowedKeyConfiguration{{KeyType: certificate.KeyTypeRSA, KeySizes: certificate.AllSupportedKeySizes()}}
		z.KeyConfiguration = &AllowedKeyConfiguration{KeyType: certificate.KeyTypeRSA, KeySizes: []int{recommended}}
		req := certificate.Request{KeyType: certificate.KeyTypeRSA}

		z.UpdateCertificateRequest(&req)

		if req.KeyLength != recommended {
			t.Fatalf("expected the recommended key length %d for a request with no size, got %d", recommended, req.KeyLength)
		}
	}
}

func TestGoodValiateRequest(t *testing.T) {
	req := new(certificate.Request)
	req.Subject.CommonName = "vcert.test.vfidev.com"
	req.Subject.Organization = []string{"Venafi, Inc"}
	req.Subject.OrganizationalUnit = []string{"Engineering", "Quality Assurance"}
	req.Subject.Locality = []string{"SLC"}
	req.Subject.Province = []string{"UT"}
	req.Subject.Country = []string{"US"}
	req.DNSNames = []string{"vcert.test.vfidev.com", "vcert.test1.vfidev.com"}
	req.KeyType = certificate.KeyTypeRSA
	req.KeyLength = 4096

	z := getBaseZoneConfiguration()
	z.SubjectCNRegexes = []string{".*.vfidev.com", ".*.venafi.com"}
	z.SubjectORegexes = []string{"Venafi.*"}
	z.SubjectOURegexes = []string{".*"}
	z.SubjectLRegexes = []string{"(SLC|Salt Lake City)"}
	z.SubjectSTRegexes = []string{"(UT|Utah)"}
	z.SubjectCRegexes = []string{"US"}
	z.DnsSanRegExs = []string{".*.vfidev.com"}

	err := z.ValidateCertificateRequest(req)
	if err != nil {
		t.Fatalf("%s", err)
	}
}

func TestBadCNValiateRequest(t *testing.T) {
	req := new(certificate.Request)
	req.Subject.CommonName = "vcert.test.bonjo.com"

	z := getBaseZoneConfiguration()
	z.SubjectCNRegexes = []string{".*.vfidev.com", ".*.venafi.com"}

	err := z.ValidateCertificateRequest(req)
	if err == nil {
		t.Fatalf("CN should not have matched")
	}
	if !strings.HasSuffix(err.Error(), "common name vcert.test.bonjo.com is not allowed in this policy: [.*.vfidev.com .*.venafi.com]") {
		t.Fatalf("Got unexpected error: %s", err)
	}
}

func TestBadOValiateRequest(t *testing.T) {
	req := new(certificate.Request)
	req.Subject.Organization = []string{"Bonjo Org"}

	z := getBaseZoneConfiguration()
	z.SubjectORegexes = []string{"Venafi.*"}

	err := z.ValidateCertificateRequest(req)
	if err == nil {
		t.Fatalf("O should not have matched")
	}
	if !strings.HasSuffix(err.Error(), "organization [Bonjo Org] doesn't match regular expressions: [Venafi.*]") {
		t.Fatalf("Got unexpected error: %s", err)
	}
}

func TestBadOUValiateRequest(t *testing.T) {
	req := new(certificate.Request)
	req.Subject.OrganizationalUnit = []string{"Oddballs", "Squares"}

	z := getBaseZoneConfiguration()
	z.SubjectOURegexes = []string{"Venafi", "Venafi, Inc."}

	err := z.ValidateCertificateRequest(req)
	if err == nil {
		t.Fatalf("OU should not have matched")
	}
	if !strings.HasSuffix(err.Error(), "organization unit [Oddballs Squares] doesn't match regular expressions: [Venafi Venafi, Inc.]") {
		t.Fatalf("Got unexpected error: %s", err)
	}
}

func TestBadLValiateRequest(t *testing.T) {
	req := new(certificate.Request)
	req.Subject.Locality = []string{"Not in SLC"}

	z := getBaseZoneConfiguration()
	z.SubjectLRegexes = []string{"^(SLC|Salt Lake City)"}

	err := z.ValidateCertificateRequest(req)
	if err == nil {
		t.Fatalf("L should not have matched")
	}
	if !strings.HasSuffix(err.Error(), "location [Not in SLC] doesn't match regular expressions: [^(SLC|Salt Lake City)]") {
		t.Fatalf("Got unexpected error: %s", err)
	}
}

func TestBadSTValiateRequest(t *testing.T) {
	req := new(certificate.Request)
	req.Subject.Province = []string{"CO"}

	z := getBaseZoneConfiguration()
	z.SubjectSTRegexes = []string{"(UT|Utah)"}

	err := z.ValidateCertificateRequest(req)
	if err == nil {
		t.Fatalf("ST should not have matched")
	}
	if !strings.HasSuffix(err.Error(), "state (province) [CO] doesn't match regular expressions: [(UT|Utah)]") {
		t.Fatalf("Got unexpected error: %s", err)
	}
}

func TestBadCValiateRequest(t *testing.T) {
	req := new(certificate.Request)
	req.Subject.Country = []string{"USA"}

	z := getBaseZoneConfiguration()
	z.SubjectCRegexes = []string{"^US$"}

	err := z.ValidateCertificateRequest(req)
	if err == nil {
		t.Fatalf("C should not have matched")
	}
	if !strings.HasSuffix(err.Error(), "country [USA] doesn't match regular expressions: [^US$]") {
		t.Fatalf("Got unexpected error: %s", err)
	}
}

func TestBadSANValiateRequest(t *testing.T) {
	req := new(certificate.Request)
	req.DNSNames = []string{"vcert.test.venafi.com", "vcert.test1.venafi.com"}

	z := getBaseZoneConfiguration()
	z.DnsSanRegExs = []string{".*.vfidev.com"}

	err := z.ValidateCertificateRequest(req)
	if err == nil {
		t.Fatalf("SANs should not have matched")
	}
	if !strings.HasSuffix(err.Error(), "DNS SANs [vcert.test.venafi.com vcert.test1.venafi.com] do not match regular expressions: [.*.vfidev.com]") {
		t.Fatalf("Got unexpected error: %s", err)
	}
}

func TestBadKeyTypeValiateRequest(t *testing.T) {
	req := new(certificate.Request)
	req.KeyType = certificate.KeyTypeECDSA

	z := getBaseZoneConfiguration()
	z.AllowedKeyConfigurations = []AllowedKeyConfiguration{{KeyType: certificate.KeyTypeRSA, KeySizes: []int{2048, 4096}}}

	err := z.ValidateCertificateRequest(req)
	if err == nil {
		t.Fatalf("Key type ECDSA should not have been ok")
	}
	if !strings.HasSuffix(err.Error(), "the requested Key Type and Size do not match any of the allowed Key Types and Sizes") {
		t.Fatalf("Got unexpected error: %s", err)
	}
}

func TestBadKeySizeValidateRequest(t *testing.T) {
	req := new(certificate.Request)
	req.KeyType = certificate.KeyTypeRSA
	req.KeyLength = 8192

	z := getBaseZoneConfiguration()
	z.AllowedKeyConfigurations = []AllowedKeyConfiguration{{KeyType: certificate.KeyTypeRSA, KeySizes: []int{2048, 4096}}}

	err := z.ValidateCertificateRequest(req)
	if err == nil {
		t.Fatalf("Key size 8192 should not have been ok")
	}
	if !strings.HasSuffix(err.Error(), "the requested Key Type and Size do not match any of the allowed Key Types and Sizes") {
		t.Fatalf("Got unexpected error: %s", err)
	}
}

func TestED25519KeyValidateRequest(t *testing.T) {
	req := new(certificate.Request)
	req.KeyType = certificate.KeyTypeED25519
	req.KeyCurve = certificate.EllipticCurveED25519

	z := getBaseZoneConfiguration()
	z.AllowedKeyConfigurations = []AllowedKeyConfiguration{
		{
			KeyType: certificate.KeyTypeED25519,
		},
	}

	err := z.ValidateCertificateRequest(req)
	if err != nil {
		t.Fatalf("Got unexpected error: %s", err)
	}
}

// newED25519CSROnlyRequest returns a request that carries only a real Ed25519 CSR, as cert-manager sends it
func newED25519CSROnlyRequest(t *testing.T) *certificate.Request {
	t.Helper()
	req := &certificate.Request{Subject: testSubject, KeyType: certificate.KeyTypeED25519, KeyCurve: certificate.EllipticCurveED25519}
	if err := req.GeneratePrivateKey(); err != nil {
		t.Fatal(err)
	}
	if err := req.GenerateCSR(); err != nil {
		t.Fatal(err)
	}
	csrOnly := &certificate.Request{}
	if err := csrOnly.SetCSR(req.GetCSR()); err != nil {
		t.Fatal(err)
	}
	return csrOnly
}

func TestED25519ValidateCertificateRequestAllCurvesPolicy(t *testing.T) {
	csrOnly := newED25519CSROnlyRequest(t)

	// a policy that says nothing about keys does not restrict the key type
	if err := mldsaTestPolicy().ValidateCertificateRequest(csrOnly); err != nil {
		t.Fatalf("Ed25519 CSR should be accepted by a policy with no key restriction: %s", err)
	}

	// the shape of a CyberArk Certificate Manager, Self-Hosted policy: ECDSA with every supported curve
	allCurves := mldsaTestPolicy(AllowedKeyConfiguration{KeyType: certificate.KeyTypeECDSA, KeyCurves: certificate.AllSupportedCurves()})
	if err := allCurves.ValidateCertificateRequest(csrOnly); err != nil {
		t.Fatalf("Ed25519 CSR should be accepted by a policy allowing all supported curves: %s", err)
	}
}

func TestED25519ValidateCertificateRequestRejectedWhenNotAllowed(t *testing.T) {
	csrOnly := newED25519CSROnlyRequest(t)
	policies := map[string]*Policy{
		"ECDSA P-256 only": mldsaTestPolicy(AllowedKeyConfiguration{KeyType: certificate.KeyTypeECDSA, KeyCurves: []certificate.EllipticCurve{certificate.EllipticCurveP256}}),
		"RSA 2048 only":    mldsaTestPolicy(AllowedKeyConfiguration{KeyType: certificate.KeyTypeRSA, KeySizes: []int{2048}}),
	}
	for name, policy := range policies {
		err := policy.ValidateCertificateRequest(csrOnly)
		if err == nil {
			t.Fatalf("%s: Ed25519 CSR should be rejected", name)
		}
		if strings.Contains(err.Error(), "invalid key in csr") {
			t.Fatalf("%s: Ed25519 CSR should be rejected as a key that is not allowed, not as an invalid key: %s", name, err)
		}
		if !strings.Contains(err.Error(), "do not match any of the allowed Key Types") {
			t.Fatalf("%s: expected a key-not-allowed error, got: %s", name, err)
		}
	}
}

func getBaseZoneConfiguration() *ZoneConfiguration {
	z := ZoneConfiguration{}
	z.Organization = "Venafi, Inc."
	z.OrganizationalUnit = []string{"Engineering", "Automated Tests"}
	z.Country = "US"
	z.Province = "Utah"
	z.Locality = "SLC"
	z.AllowedKeyConfigurations = []AllowedKeyConfiguration{{KeyType: certificate.KeyTypeRSA, KeySizes: []int{2048, 4096}}}
	z.KeyConfiguration = &AllowedKeyConfiguration{KeyType: certificate.KeyTypeRSA, KeySizes: []int{4096}}
	z.HashAlgorithm = x509.SHA512WithRSA

	z.SubjectCNRegexes = []string{".*"}
	z.SubjectORegexes = []string{".*"}
	z.SubjectOURegexes = []string{".*"}
	z.SubjectSTRegexes = []string{".*"}
	z.SubjectLRegexes = []string{".*"}
	z.SubjectCRegexes = []string{".*"}
	return &z
}

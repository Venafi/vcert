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

package tpp

import (
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/Venafi/vcert/v5/pkg/certificate"
	"github.com/Venafi/vcert/v5/pkg/policy"
)

const (
	checkPolicyCall = "POST /vedsdk/certificates/checkpolicy"
)

// policyServer stands in for CyberArk Certificate Manager, Self-Hosted. It answers the zone lookup with the given key
// pair policy, records the body of each certificate request and answers it with a successful response. Any other
// request gets an empty 200.
type policyServer struct {
	mu     sync.Mutex
	bodies []map[string]json.RawMessage
}

// lastRequestBody returns the body of the only certificate request the server received
func (s *policyServer) lastRequestBody(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.bodies) != 1 {
		t.Fatalf("expected exactly one %s, got %d", certificateRequestCall, len(s.bodies))
	}
	return s.bodies[0]
}

// newPolicyServerConnector starts a policy server for the given key pair policy and returns it with a connector that
// trusts it
func newPolicyServerConnector(t *testing.T, keyPair policy.KeyPairResponse) (*policyServer, *Connector) {
	t.Helper()
	s := &policyServer{}
	policyBody, err := json.Marshal(struct{ Policy serverPolicy }{serverPolicy{KeyPair: keyPair}})
	if err != nil {
		t.Fatal(err)
	}
	successBody, err := json.Marshal(certificateRequestResponse{CertificateDN: countingServerCertificateDN})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case checkPolicyCall:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(policyBody)
		case certificateRequestCall:
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			var body map[string]json.RawMessage
			if err := json.Unmarshal(raw, &body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			s.mu.Lock()
			s.bodies = append(s.bodies, body)
			s.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(successBody)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	t.Cleanup(server.Close)

	ca := x509.NewCertPool()
	ca.AddCert(server.Certificate())
	tpp, err := NewConnector(server.URL, countingServerZone, false, ca)
	if err != nil {
		t.Fatal(err)
	}
	return s, tpp
}

// rsaKeyPair returns a key pair policy that recommends an RSA key of the given size, with the key size locked or not
func rsaKeyPair(size int, sizeLocked bool) policy.KeyPairResponse {
	return policy.KeyPairResponse{
		KeyAlgorithm: policy.LockedAttribute{Value: "RSA"},
		KeySize:      policy.LockedIntAttribute{Value: size, Locked: sizeLocked},
	}
}

// newServiceGeneratedRSARequest returns a server-generated RSA request for the given key size (0 for none)
func newServiceGeneratedRSARequest(keyLength int) certificate.Request {
	req := newTestSubjectRequest()
	req.KeyType = certificate.KeyTypeRSA
	req.KeyLength = keyLength
	req.CsrOrigin = certificate.ServiceGeneratedCSR
	return req
}

// requestRSAKeyBitSize sends the request and returns the key bit size in the body that reached the server, and
// whether the body carried one at all
func requestRSAKeyBitSize(t *testing.T, keyPair policy.KeyPairResponse, req certificate.Request) (int, bool) {
	t.Helper()
	s, tpp := newPolicyServerConnector(t, keyPair)

	if _, err := tpp.RequestCertificate(&req); err != nil {
		t.Fatalf("expected the request to be sent, got: %v", err)
	}

	body := s.lastRequestBody(t)
	if string(body["KeyAlgorithm"]) != `"RSA"` {
		t.Errorf("expected key algorithm RSA, got %s", body["KeyAlgorithm"])
	}
	raw, ok := body["KeyBitSize"]
	if !ok {
		return 0, false
	}
	var size int
	if err := json.Unmarshal(raw, &size); err != nil {
		t.Fatalf("could not read the key bit size %s: %v", raw, err)
	}
	return size, true
}

func TestRequestCertificateKeepsExplicitRSAKeySize(t *testing.T) {
	size, ok := requestRSAKeyBitSize(t, rsaKeyPair(4096, false), newServiceGeneratedRSARequest(2048))

	if !ok || size != 2048 {
		t.Fatalf("expected key bit size 2048, got %d (present: %t)", size, ok)
	}
}

func TestRequestCertificateRaisesRSAKeySizeBelowLockedSize(t *testing.T) {
	size, ok := requestRSAKeyBitSize(t, rsaKeyPair(4096, true), newServiceGeneratedRSARequest(2048))

	if !ok || size != 4096 {
		t.Fatalf("expected key bit size 4096, got %d (present: %t)", size, ok)
	}
}

func TestRequestCertificateRaisesRSAKeySizeBelow2048(t *testing.T) {
	size, ok := requestRSAKeyBitSize(t, rsaKeyPair(2048, false), newServiceGeneratedRSARequest(1024))

	if !ok || size != 2048 {
		t.Fatalf("expected key bit size 2048, got %d (present: %t)", size, ok)
	}
}

func TestRequestCertificateRSAKeySizeFromZone(t *testing.T) {
	size, ok := requestRSAKeyBitSize(t, rsaKeyPair(3072, false), newServiceGeneratedRSARequest(0))

	if !ok || size != 3072 {
		t.Fatalf("expected key bit size 3072, got %d (present: %t)", size, ok)
	}
}

func TestRequestCertificateRSAKeySizeNotFromOtherKeyType(t *testing.T) {
	ecdsa := policy.KeyPairResponse{
		KeyAlgorithm:  policy.LockedAttribute{Value: "ECC"},
		EllipticCurve: policy.LockedAttribute{Value: "P256"},
	}

	size, ok := requestRSAKeyBitSize(t, ecdsa, newServiceGeneratedRSARequest(0))

	if ok {
		t.Fatalf("expected no key bit size, so that the server applies the folder default, got %d", size)
	}
}

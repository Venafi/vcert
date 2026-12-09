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
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/Venafi/vcert/v5/pkg/certificate"
)

const (
	countingServerZone          = `\VED\Policy\application-team-1`
	countingServerCertificateDN = `\VED\Policy\application-team-1\vcert.test.vfidev.com`
	certificateRequestCall      = "POST /vedsdk/certificates/request"
)

// countingServer stands in for CyberArk Certificate Manager, Self-Hosted and counts the requests it receives, by
// method and path. It answers a certificate request with a successful response and any other request with an empty 200.
type countingServer struct {
	mu    sync.Mutex
	calls map[string]int
}

func (s *countingServer) total() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, c := range s.calls {
		n += c
	}
	return n
}

func (s *countingServer) count(call string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[call]
}

func (s *countingServer) snapshot() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]int, len(s.calls))
	for k, v := range s.calls {
		out[k] = v
	}
	return out
}

// newCountingServerConnector starts a counting server and returns it with a connector that trusts it
func newCountingServerConnector(t *testing.T) (*countingServer, *Connector) {
	t.Helper()
	s := &countingServer{calls: map[string]int{}}
	successBody, err := json.Marshal(certificateRequestResponse{CertificateDN: countingServerCertificateDN})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		call := r.Method + " " + r.URL.Path
		s.mu.Lock()
		s.calls[call]++
		s.mu.Unlock()
		if call == certificateRequestCall {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(successBody)
			return
		}
		w.WriteHeader(http.StatusOK)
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

// assertRefusedBeforeSending checks that the Ed25519 server-generated key error was returned and nothing was sent
func assertRefusedBeforeSending(t *testing.T, s *countingServer, req *certificate.Request, requestID string, err error) {
	t.Helper()
	if !errors.Is(err, errED25519ServiceGeneratedKey) {
		t.Fatalf("expected the Ed25519 server-generated key error, got: %v", err)
	}
	if requestID != "" {
		t.Errorf("expected an empty request ID, got %q", requestID)
	}
	if req.PickupID != "" {
		t.Errorf("expected the pickup ID to stay unset, got %q", req.PickupID)
	}
	if n := s.total(); n != 0 {
		t.Errorf("expected no request to reach the server, got %d: %v", n, s.snapshot())
	}
}

// assertCertificateRequestSent checks that the request succeeded and exactly one certificate request reached the server
func assertCertificateRequestSent(t *testing.T, s *countingServer, req *certificate.Request, requestID string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("expected the request to be sent, got: %v", err)
	}
	if requestID != countingServerCertificateDN {
		t.Errorf("expected request ID %q, got %q", countingServerCertificateDN, requestID)
	}
	if req.PickupID != countingServerCertificateDN {
		t.Errorf("expected pickup ID %q, got %q", countingServerCertificateDN, req.PickupID)
	}
	if n := s.count(certificateRequestCall); n != 1 {
		t.Errorf("expected exactly one %s, got %d: %v", certificateRequestCall, n, s.snapshot())
	}
}

// setUserProvidedED25519CSR puts a CSR for a newly generated Ed25519 key on the request
func setUserProvidedED25519CSR(t *testing.T, req *certificate.Request) {
	t.Helper()
	key, err := certificate.GenerateED25519PrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: req.Subject}, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := req.SetCSR(der); err != nil {
		t.Fatal(err)
	}
}

func TestRequestCertificateED25519ServiceGeneratedRefused(t *testing.T) {
	s, tpp := newCountingServerConnector(t)
	req := newED25519Request(certificate.ServiceGeneratedCSR)

	requestID, err := tpp.RequestCertificate(&req)

	assertRefusedBeforeSending(t, s, &req, requestID, err)
}

func TestRequestCertificateED25519ServiceGeneratedRefusedWithLocation(t *testing.T) {
	s, tpp := newCountingServerConnector(t)
	req := newED25519Request(certificate.ServiceGeneratedCSR)
	req.Location = &certificate.Location{Instance: "vcert-test-instance", Workload: "vcert-test-workload", Replace: true}

	requestID, err := tpp.RequestCertificate(&req)

	// no location lookup, no dissociate and no certificate request
	assertRefusedBeforeSending(t, s, &req, requestID, err)
}

func TestRequestCertificateED25519UserProvidedCSRSent(t *testing.T) {
	tests := []struct {
		name    string
		request func() certificate.Request
	}{
		{"key type Ed25519", func() certificate.Request { return newED25519Request(certificate.UserProvidedCSR) }},
		{"key type unset", func() certificate.Request {
			req := newTestSubjectRequest()
			req.CsrOrigin = certificate.UserProvidedCSR
			return req
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, tpp := newCountingServerConnector(t)
			req := tt.request()
			setUserProvidedED25519CSR(t, &req)

			requestID, err := tpp.RequestCertificate(&req)

			assertCertificateRequestSent(t, s, &req, requestID, err)
		})
	}
}

func TestRequestCertificateED25519DefaultOriginSent(t *testing.T) {
	s, tpp := newCountingServerConnector(t)
	req := newTestSubjectRequest()
	req.KeyType = certificate.KeyTypeED25519 // CsrOrigin left at its default: the key and CSR are generated locally
	if err := req.GeneratePrivateKey(); err != nil {
		t.Fatal(err)
	}
	if err := req.GenerateCSR(); err != nil {
		t.Fatal(err)
	}

	requestID, err := tpp.RequestCertificate(&req)

	assertCertificateRequestSent(t, s, &req, requestID, err)
}

func TestRequestCertificateServiceGeneratedOtherKeyTypesSent(t *testing.T) {
	tests := []struct {
		name    string
		request func() certificate.Request
	}{
		{"RSA 2048", func() certificate.Request {
			req := newTestSubjectRequest()
			req.KeyType = certificate.KeyTypeRSA
			req.KeyLength = 2048
			req.CsrOrigin = certificate.ServiceGeneratedCSR
			return req
		}},
		{"ML-DSA-65", func() certificate.Request {
			req := newTestSubjectRequest()
			req.KeyType = certificate.KeyTypeMLDSA
			req.KeyStrength = 65
			req.CsrOrigin = certificate.ServiceGeneratedCSR
			return req
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, tpp := newCountingServerConnector(t)
			req := tt.request()

			requestID, err := tpp.RequestCertificate(&req)

			if errors.Is(err, errED25519ServiceGeneratedKey) {
				t.Fatalf("did not expect the Ed25519 server-generated key error for %s", tt.name)
			}
			// only the certificate request is counted: for RSA, the zone configuration may also be read first
			assertCertificateRequestSent(t, s, &req, requestID, err)
		})
	}
}

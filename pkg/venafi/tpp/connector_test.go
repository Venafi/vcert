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
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/ioutil"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Venafi/vcert/v5/pkg/certificate"
	"github.com/Venafi/vcert/v5/pkg/endpoint"
	"github.com/Venafi/vcert/v5/pkg/policy"
	"github.com/Venafi/vcert/v5/pkg/util"
	"github.com/Venafi/vcert/v5/pkg/verror"
	"github.com/Venafi/vcert/v5/test"
)

var ctx *test.Context

func init() {
	ctx = test.GetEnvContext()
	http.DefaultTransport.(*http.Transport).TLSClientConfig = &tls.Config{
		Renegotiation:      tls.RenegotiateFreelyAsClient,
		InsecureSkipVerify: true}

	// without a TPP the tests that need no server (such as TestGenerateRequest*) still run; the others fail
	if ctx.TPPurl == "" {
		fmt.Println("TPP_URL is not set: skipping the TPP login, the tests that need a TPP will fail. See Makefile")
		return
	}

	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		panic(err)
	}

	resp, err := tpp.GetRefreshToken(&endpoint.Authentication{
		User: ctx.TPPuser, Password: ctx.TPPPassword,
		Scope: "certificate:discover,manage,revoke;configuration:manage;ssh:manage"})
	if err != nil {
		panic(err)
	}

	ctx.TPPRefreshToken = resp.Refresh_token
	ctx.TPPaccessToken = resp.Access_token
}

func getTestConnector(url string, zone string) (c *Connector, err error) {
	c, err = NewConnector(url, zone, false, nil)
	c.client = &http.Client{}
	return c, err
}

// waitForCertReady polls RetrieveCertificate until the cert is ready, returns a
// terminal (non-pending) error, or the deadline elapses. Logs only when the TPP
// pending status changes. Fails the test on timeout.
func waitForCertReady(t *testing.T, tpp *Connector, req *certificate.Request, timeout time.Duration) (*certificate.PEMCollection, error) {
	t.Helper()
	start := time.Now()
	deadline := start.Add(timeout)
	lastStatus := ""
	polls := 0
	for {
		polls++
		pcc, err := tpp.RetrieveCertificate(req)
		perr, pending := err.(endpoint.ErrCertificatePending)
		if !pending {
			return pcc, err
		}
		if perr.Status != lastStatus {
			t.Logf("[%s poll #%d] %s TPP status: %q", time.Since(start).Truncate(time.Second), polls, req.PickupID, perr.Status)
			lastStatus = perr.Status
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s after %s (%d polls), last TPP status: %q", req.PickupID, time.Since(start), polls, lastStatus)
		}
		time.Sleep(time.Second)
	}
}

func TestNewConnectorURLSuccess(t *testing.T) {
	tests := map[string]string{
		"http":                  "http://example.com",
		"https":                 "https://example.com",
		"host_path_only":        "example.com/vedsdk/",
		"trailing_vedsdk":       "https://example.com/vedsdk",
		"trailing_vedsdk_slash": "https://example.com/vedsdk/",
		"upper_case":            "HTTPS://EXAMPLE.COM/VEDSDK/",
		"mixed_case":            "https://EXAMPLE.com/vedsdk/",
	}
	for label, urlString := range tests {
		t.Run(label, func(t *testing.T) {
			c, err := NewConnector(urlString, "", false, nil)
			if err != nil {
				t.Errorf("unexpected error: %v", err)
			}
			if c == nil {
				t.Fatal("unexpected nil connector")
			}
			u, err := url.Parse(c.baseURL)
			if err != nil {
				t.Errorf("failed to parse baseURL: %v", err)
			}
			if u.Scheme != "https" {
				t.Errorf("unexpected URL scheme: %v", u.Scheme)
			}
			if !strings.HasSuffix(u.Path, "/") {
				t.Errorf("missing trailing slash: %v", u.Path)
			}
			if strings.HasSuffix(u.Path, "vedsdk/") {
				t.Errorf("unstripped vedsdk: %v", u.Path)
			}
		})
	}
}

func TestNewConnectorURLErrors(t *testing.T) {
	tests := map[string]string{
		"empty":          "",
		"bad_scheme":     "ftp://example.com",
		"schemaless":     "//example.com",
		"trailing_other": "https://example.com/foo/",
		"nested_vedsdk":  "https://example.com/foo/vedsdk",
	}
	for label, url := range tests {
		t.Run(label, func(t *testing.T) {
			c, err := NewConnector(url, "", false, nil)
			if err == nil {
				t.Error("expected an error")
			}
			if c != nil {
				t.Error("expected nil connector")
			}
			if !errors.Is(err, verror.UserDataError) {
				t.Errorf("expected a UserDataError, got: %v", err)
			}
		})
	}
}

func TestAuthenticateAuthError(t *testing.T) {
	// An attempt to Authenticate with invalid credentials results in an
	// AuthError.
	// TODO: Test that all Authenticate errors wrap verrors.AuthError
	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, ctx.TPPurl)
	}
	err = tpp.Authenticate(&endpoint.Authentication{
		User:     "invalid-user",
		Password: "invalid-password",
	})
	if err == nil {
		t.Fatalf("expected an error")
	}
	if !errors.Is(err, verror.AuthError) {
		t.Errorf("expected AuthError, got %v", err)
	}
}

func TestRetrieveSystemVersion(t *testing.T) {
	tpp, err := getTestConnector(ctx.TPPurl, "")
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, ctx.TPPurl)
	}

	refreshToken, err := tpp.GetRefreshToken(&endpoint.Authentication{
		User: ctx.TPPuser, Password: ctx.TPPPassword,
		Scope: "certificate:discover,manage,revoke", ClientId: "vcert-sdk"})
	if err != nil {
		t.Fatalf("%s", err)
	}

	err = tpp.Authenticate(&endpoint.Authentication{AccessToken: refreshToken.Access_token})
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	serviceVersion, err := tpp.RetrieveSystemVersion()
	if err != nil {
		t.Fatalf("Failed to get Venafi system version. Error: %v", err)
	}

	if serviceVersion == "" {
		t.Fatalf("Failed to get Venafi system version. Error: %v", err)
	}

	_, err = regexp.MatchString(`^([0-9]{2})(\.[1-4]{1})(\.[0-9]{1,4})+`, serviceVersion)

	if err != nil {
		t.Fatalf("Failed due to Venafi system version's format is invalid. Error: %s", err)
	}
}

func TestRetrieveSelfIdentity(t *testing.T) {
	tpp, err := getTestConnector(ctx.TPPurl, "")
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, ctx.TPPurl)
	}

	refreshToken, err := tpp.GetRefreshToken(&endpoint.Authentication{
		User: ctx.TPPuser, Password: ctx.TPPPassword,
		Scope: "certificate:discover,manage,revoke", ClientId: "vcert-sdk"})
	if err != nil {
		t.Fatalf("%s", err)
	}

	err = tpp.Authenticate(&endpoint.Authentication{AccessToken: refreshToken.Access_token})
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	identity, err := tpp.retrieveSelfIdentity()
	if err != nil {
		t.Fatalf("Failed to get the used user. Error: %v", err)
	}

	if identity.Name == "" {
		t.Fatalf("Failed to get to get Self")
	}
}

func TestPingTPP(t *testing.T) {
	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, ctx.TPPurl)
	}
	err = tpp.Ping()
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}
}

func TestBadPingTPP(t *testing.T) {
	tpp, err := getTestConnector("http://bonjo-w10dev:333/vedsdk/", ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: http://bonjo-w10dev:333/vedsdk/", err)
	}
	err = tpp.Ping()
	if err == nil {
		t.Fatalf("err should not be nil, URL does not exist")
	}
}

func TestGetRefreshToken(t *testing.T) {
	tpp, err := getTestConnector(ctx.TPPurl, "")
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}

	refreshToken, err := tpp.GetRefreshToken(&endpoint.Authentication{
		User: ctx.TPPuser, Password: ctx.TPPPassword,
		Scope: "certificate:discover,manage,revoke", ClientId: "vcert-sdk"})
	if err != nil {
		t.Fatalf("%s", err)
	}

	err = tpp.Authenticate(&endpoint.Authentication{AccessToken: refreshToken.Access_token})
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	tpp.SetZone(ctx.TPPZone)
	_, err = tpp.ReadZoneConfiguration()
	if err != nil {
		t.Fatalf("%s", err)
	}
}

func TestGetRefreshTokenWithDefaultScope(t *testing.T) {
	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}

	refreshToken, err := tpp.GetRefreshToken(&endpoint.Authentication{
		User: ctx.TPPuser, Password: ctx.TPPPassword})
	if err != nil {
		t.Fatalf("%s", err)
	}

	if refreshToken.Scope != defaultScope {
		t.Fatalf("Scope from refresh roken %s is not as default scope %s;", refreshToken.Scope, defaultScope)
	}
	err = tpp.Authenticate(&endpoint.Authentication{AccessToken: refreshToken.Access_token})
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	tpp.SetZone(ctx.TPPZone)
	_, err = tpp.ReadZoneConfiguration()
	if err != nil {
		t.Fatalf("%s", err)
	}
}

func TestFailRefreshAccessToken(t *testing.T) {
	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}
	auth := &endpoint.Authentication{RefreshToken: "WRONGREFRESHTOKEN", ClientId: ctx.ClientID}
	err = tpp.Authenticate(auth)
	if err == nil {
		t.Fatalf("err should not be nil, er")
	}

	if !strings.Contains(err.Error(), "unexpected status code on CyberArk Certificate Manager, Self-Hosted Authorize. Status: 400") {
		t.Fatalf("error text should contain: 'unexpected status code on CyberArk Certificate Manager, Self-Hosted Authorize. Status: 400'. but it is: '%s'", err)
	}
}

func TestRefreshAccessToken(t *testing.T) {
	tpp, err := getTestConnector(ctx.TPPurl, "")
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}

	auth := &endpoint.Authentication{RefreshToken: ctx.TPPRefreshToken, ClientId: ctx.ClientID}
	err = tpp.Authenticate(auth)
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	tpp.SetZone(ctx.TPPZone)
	_, err = tpp.ReadZoneConfiguration()
	if err != nil {
		t.Fatalf("%s", err)
	}

	//Uppdate refresh token for further tests
	ctx.TPPRefreshToken = auth.RefreshToken

}

func TestRefreshAccessTokenNoClientID(t *testing.T) {
	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}
	auth := &endpoint.Authentication{RefreshToken: ctx.TPPRefreshToken}
	err = tpp.Authenticate(auth)
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	tpp.SetZone(ctx.TPPZone)
	_, err = tpp.ReadZoneConfiguration()
	if err != nil {
		t.Fatalf("%s", err)
	}

	//Update tokens for further tests
	ctx.TPPRefreshToken = auth.RefreshToken
	ctx.TPPaccessToken = tpp.accessToken

}

func TestAuthenticationAccessToken(t *testing.T) {
	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}

	err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	tpp.SetZone(ctx.TPPZone)
	_, err = tpp.ReadZoneConfiguration()
	if err != nil {
		t.Fatalf("%s", err)
	}

	err = tpp.Authenticate(&endpoint.Authentication{AccessToken: "WRONGm3XPAT5nlWxd3iA=="})
	if err == nil {
		t.Fatalf("Auth with wrong token should fail")
	}

}

func TestAuthorizeToTPP(t *testing.T) {
	t.Skip("VC-55786: legacy /vedsdk/authorize/ (username+password) endpoint removed in TPP 26.1; use OAuth instead")
	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, ctx.TPPurl)
	}
	auth := &endpoint.Authentication{User: ctx.TPPuser, Password: ctx.TPPPassword}
	err = tpp.Authenticate(auth)
	if err != nil {
		t.Fatalf("err is not nil, err: %s, %+v", err, auth)
	}
}

func TestBadAuthorizeToTPP(t *testing.T) {
	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, ctx.TPPurl)
	}
	err = tpp.Authenticate(&endpoint.Authentication{User: ctx.TPPuser, Password: "wrongPassword"})
	if err == nil {
		t.Fatalf("err should not be nil, bad password was used")
	}
}

func TestReadConfigData(t *testing.T) {
	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}

	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}
	testCases := []struct {
		zone       string
		zoneConfig endpoint.ZoneConfiguration
	}{
		{getPolicyDN(ctx.TPPZone), endpoint.ZoneConfiguration{
			Organization:          "Venafi Inc.",
			OrganizationalUnit:    []string{"Integrations"},
			Country:               "US",
			Province:              "Utah",
			Locality:              "Salt Lake",
			HashAlgorithm:         x509.SHA256WithRSA,
			KeyConfiguration:      &endpoint.AllowedKeyConfiguration{KeySizes: []int{2048}},
			CustomAttributeValues: make(map[string]string),
		}},
		{getPolicyDN(ctx.TPPZoneRestricted), endpoint.ZoneConfiguration{
			Organization:          "Venafi Inc.",
			OrganizationalUnit:    []string{"Integration"},
			Country:               "US",
			Province:              "Utah",
			Locality:              "Salt Lake",
			HashAlgorithm:         x509.SHA256WithRSA,
			KeyConfiguration:      &endpoint.AllowedKeyConfiguration{KeySizes: []int{2048}},
			CustomAttributeValues: make(map[string]string),
		}},
	}
	for _, c := range testCases {
		tpp.SetZone(c.zone)
		zoneConfig, err := tpp.ReadZoneConfiguration()
		if err != nil {
			t.Fatalf("%s", err)
		}
		zoneConfig.Policy = endpoint.Policy{}
		if err != nil {
			t.Fatalf("%s", err)
		}
		if !reflect.DeepEqual(*zoneConfig, c.zoneConfig) {
			t.Fatalf("zone config for zone %s is not as expected \nget:    %+v \nexpect: %+v", c.zone, *zoneConfig, c.zoneConfig)
		}
	}
	tpp.SetZone("Wrong Zone")
	_, err = tpp.ReadZoneConfiguration()
	if err == nil {
		t.Fatalf("err should be not nil for not existed zone")
	}
}

func TestBadReadConfigData(t *testing.T) {
	tpp, err := getTestConnector(ctx.TPPurl, "notexistedzone")
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}

	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}
	_, err = tpp.ReadZoneConfiguration()
	if err == nil {
		t.Fatalf("err should not be nil, invalid policy was used")
	}
}

func TestRequestCertificateUserPassword(t *testing.T) {
	t.Skip("VC-55786: legacy /vedsdk/authorize/ (username+password) endpoint removed in TPP 26.1; use OAuth instead")
	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}

	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{User: ctx.TPPuser, Password: ctx.TPPPassword})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}
	DoRequestCertificate(t, tpp, 0)
}

func TestRequestCertificateToken(t *testing.T) {
	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}

	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}
	DoRequestCertificate(t, tpp, 0)
}

func TestRequestCertificateTokenWithExtendedTimeout(t *testing.T) {
	t.Skip("Skipping as we cannot make TPP to hold the amount of time we want to properly test this")
	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}

	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}
	timeout, _ := time.ParseDuration("45s")
	DoRequestCertificate(t, tpp, timeout)
}

func TestRequestCertificateWithValidityHours(t *testing.T) {
	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}

	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}
	DoRequestCertificateWithValidityHours(t, tpp)
}

func TestRequestCertificateWithValidityDuration(t *testing.T) {
	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}

	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}
	DoRequestCertificateWithValidityDuration(t, tpp)
}

func TestRequestCertificateWithContactEmails(t *testing.T) {
	t.Skipf("Skipping by default because this test only works over TPP instances which have LDAP users configured")

	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("getTestConnector: %s, url: %s", err, expectedURL)
	}

	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("tpp.Authenticate: %s", err)
		}
	}

	req := &certificate.Request{
		Timeout:  time.Second * 30,
		Subject:  pkix.Name{CommonName: test.RandCN()},
		DNSNames: []string{"example.com"},
		Contacts: []string{"mael.valais@venafi.com", "richard.wall@venafi.com"},
	}

	config, err := tpp.ReadZoneConfiguration()
	if err != nil {
		t.Fatalf("tpp.ReadZoneConfiguration: %s", err)
	}

	err = tpp.GenerateRequest(config, req)
	if err != nil {
		t.Fatalf("tpp.GenerateRequest: %s", err)
	}

	t.Logf("zone: %s", getPolicyDN(ctx.TPPZone))
	req.PickupID, err = tpp.RequestCertificate(req)
	if err != nil {
		t.Fatalf("tpp.RequestCertificate: %s", err)
	}
	_, err = tpp.RetrieveCertificate(req)
	if err != nil {
		t.Fatal(err)
	}

	// Now, let's check that the contact email was set as we expected. We can't
	// use SearchCertificates because its struct doesn't have the Contacts field
	// due to being common to TPP and Cloud.
	metadata, err := tpp.RetrieveCertificateMetaData(getPolicyDN(ctx.TPPZone) + "\\" + req.Subject.CommonName)
	if err != nil {
		t.Fatal(err)
	}

	if len(metadata.Contact) != 1 {
		t.Fatalf("expected exactly one contact but got %d", len(metadata.Contact))
	}
	resp, err := tpp.browseIdentities(BrowseIdentitiesRequest{Filter: "mael.valais@venafi.com", Limit: 2, IdentityType: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Identities) != 1 {
		t.Fatalf("expected exactly one identity but got %d: %+v", len(resp.Identities), resp.Identities)
	}
	if metadata.Contact[0] != resp.Identities[0].PrefixedUniversal {
		t.Fatalf("expected contact to be %s but got %s", resp.Identities[0].PrefixedUniversal, metadata.Contact[0])
	}
}

// The mocked HTTP interactions have been recorded using TPP 22.4.
func TestResetCertificate(t *testing.T) {
	type mockCall struct {
		expectReqPath string
		expectReqBody string
		mockStatus    string // The HTTP status line, e.g. "400 Bad Request".
		mockBody      string
	}

	tests := []struct {
		name               string
		request            *certificate.Request
		mockCall           mockCall
		expCertNotFoundErr bool
		expectErr          string
	}{
		{
			name:    "happy path",
			request: &certificate.Request{Subject: pkix.Name{CommonName: "app1.example.com"}},
			mockCall: mockCall{
				"/vedsdk/certificates/reset",
				`{"CertificateDN":"\\VED\\Policy\\application-team-1\\app1.example.com"}`,
				"200 OK",
				`{"ProcessingResetCompleted":true}`,
			},
		}, {
			name:    "happy path, with FriendlyName",
			request: &certificate.Request{FriendlyName: "test"},
			mockCall: mockCall{
				"/vedsdk/certificates/reset",
				`{"CertificateDN":"\\VED\\Policy\\application-team-1\\test"}`,
				"200 OK",
				`{"ProcessingResetCompleted":true}`,
			},
		}, {
			name:    "should return an error if we cannot find the cert",
			request: &certificate.Request{Subject: pkix.Name{CommonName: "app1.example.com"}},
			mockCall: mockCall{
				"/vedsdk/certificates/reset",
				`{"CertificateDN":"\\VED\\Policy\\application-team-1\\app1.example.com"}`,
				"400 Bad request. Check the error in the response for details.",
				`{"Error":"CertificateDN error. CertificateDN: \"\\VED\\Policy\\application-team-1\\app1.example.com\" does not exist or you do not have sufficient rights to the object."}`,
			},
			expCertNotFoundErr: true,
			expectErr:          "CertificateDN error. CertificateDN: \"\\VED\\Policy\\application-team-1\\app1.example.com\" does not exist or you do not have sufficient rights to the object.",
		}, {
			name:    "should return no error if the reset was not required",
			request: &certificate.Request{Subject: pkix.Name{CommonName: "app1.example.com"}},
			mockCall: mockCall{
				"/vedsdk/certificates/reset",
				`{"CertificateDN":"\\VED\\Policy\\application-team-1\\app1.example.com"}`,
				"400 Bad request. Check the error in the response for details.",
				`{"Error":"Reset is not completed. No reset is required for the certificate."}`,
			},
		}, {
			name:    "should return an error if reset fails with an unexpected 400",
			request: &certificate.Request{Subject: pkix.Name{CommonName: "app1.example.com"}},
			mockCall: mockCall{
				"/vedsdk/certificates/reset",
				`{"CertificateDN":"\\VED\\Policy\\application-team-1\\app1.example.com"}`,
				"400 Bad request. Check the error in the response for details.",
				`{"Error":"Invalid CertificateDN format. The Certificate DN contained null or white spaces for (CertificateDN)."}`,
			},
			expectErr: "while resetting: Invalid CertificateDN format. The Certificate DN contained null or white spaces for (CertificateDN).",
		}, {
			name:    "should return an error if reset fails with an unexpected 403",
			request: &certificate.Request{Subject: pkix.Name{CommonName: "app1.example.com"}},
			mockCall: mockCall{
				"/vedsdk/certificates/reset",
				`{"CertificateDN":"\\VED\\Policy\\application-team-1\\app1.example.com"}`,
				"403 Forbidden",
				`{"error":"insufficient_scope","error_description":"Grant rejected scope 'certificate:delete'. Call POST Authorize\/OAuth with the correct scope and restriction. Update the header with the new token and retry."}`,
			},
			expectErr: "while resetting. Status: 403 Forbidden, Body: {\"error\":\"insufficient_scope\",\"error_description\":\"Grant rejected scope 'certificate:delete'. Call POST Authorize\\/OAuth with the correct scope and restriction. Update the header with the new token and retry.\"}",
		},
	}

	identicalJSON := func(t *testing.T, expect, got []byte) {
		t.Helper()
		var expectJSON, gotJSON interface{}
		err := json.Unmarshal([]byte(expect), &expectJSON)
		if err != nil {
			t.Errorf("failed to unmarshal expect JSON: %v", err)
		}
		err = json.Unmarshal(got, &gotJSON)
		if err != nil {
			t.Errorf("failed to unmarshal got JSON: %v", err)
		}
		if !reflect.DeepEqual(expectJSON, gotJSON) {
			t.Errorf("expected JSON %v but got %v", expectJSON, gotJSON)
		}
	}

	serverWith := func(t *testing.T, mockCalls []mockCall) (_ *httptest.Server, ca *x509.CertPool) {
		callCount := new(int32)
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			i := atomic.AddInt32(callCount, 1) - 1
			if i >= int32(len(mockCalls)) {
				t.Errorf("expected %d calls to %s but got %d", len(mockCalls), r.URL.Path, i+1)
				return
			}

			if mockCalls[i].expectReqPath != r.URL.Path {
				t.Errorf("expected request path %q but got %q", mockCalls[i].expectReqPath, r.URL.Path)
			}

			bytes, err := ioutil.ReadAll(r.Body)
			if err != nil {
				t.Errorf("failed to read request body: %s", err)
			}

			identicalJSON(t, []byte(mockCalls[i].expectReqBody), bytes)
			writeRespWithCustomStatus(w, mockCalls[i].mockStatus, mockCalls[i].mockBody)
		}))
		t.Cleanup(server.Close)
		t.Cleanup(func() {
			if len(mockCalls) != int(atomic.LoadInt32(callCount)) {
				t.Errorf("expected %d calls but got %d", len(mockCalls), atomic.LoadInt32(callCount))
			}
		})
		ca = x509.NewCertPool()
		ca.AddCert(server.Certificate())
		return server, ca
	}
	for _, tt := range tests {
		tt := tt // Because t.Parallel.
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			server, ca := serverWith(t, []mockCall{tt.mockCall})

			tpp, err := NewConnector(server.URL, `\VED\Policy\application-team-1`, true, ca)
			if err != nil {
				t.Fatal(err)
			}

			err = tpp.ResetCertificate(tt.request, false)
			if tt.expCertNotFoundErr {
				if err == nil || !IsCertNotFound(err) {
					t.Errorf("expected error of type %T but got %T", &ErrCertNotFound{}, err)
				}
			}
			if tt.expectErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.expectErr) {
					t.Errorf("expected error to contain %q but got %q", tt.expectErr, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

// The reason we are using a mock HTTP server rather than the live TPP server is
// because consistently triggering the 500 error in a stage different than 0
// requires putting a powershell script on the TPP VM or turning the Microsoft
// CA off, which is not something that can be done as part of the "set up" of
// the current tests we have in vcert.
//
// The HTTP response samples below are based on tests performed manually with a
// TPP 20.1 instance by inspecting the HTTP responses with curl.
func TestRetrieveCertificate(t *testing.T) {
	certData := "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tDQpNSUlGTWpDQ0JCcWdBd0lCQWdJVEx3QUFBVmVJV0tkUVFTbmRmd0FBQUFBQlZ6QU5CZ2txaGtpRzl3MEJBUXNGDQpBREJOTVJNd0VRWUtDWkltaVpQeUxHUUJHUllEWTI5dE1Sb3dHQVlLQ1pJbWlaUHlMR1FCR1JZS2RtVnVZV1pwDQpaR1Z0YnpFYU1CZ0dBMVVFQXhNUmRtVnVZV1pwWkdWdGJ5MVVVRkF0UTBFd0hoY05Nakl4TVRFME1UVXdOVFU0DQpXaGNOTWpReE1ERTNNVFUxTnpRNVdqQVhNUlV3RXdZRFZRUURFd3hpWlhoaGJYQnNaUzVqYjIwd2dnRWlNQTBHDQpDU3FHU0liM0RRRUJBUVVBQTRJQkR3QXdnZ0VLQW9JQkFRQzAwZE05RjdmNk12RlpZMzgyejQvbFZiRWNROFp2DQp1VkNTL2ovaVpmNkVwbUpjMzdubnlFeDJqSVR4eTNPdXRjMmJVUmZ2a284MmV5cHFieDhlNWNCV3pwUWs0NU5pDQpUdzlhMmFqbGhPbE11c1R2RzRLc29DUGM5K29URHRmb3NvRjRSK05rbjZZa0RFenZUb1pzME5yKy9LcTl4THVPDQpOWkM3d0M1dE5TemJRT01aVVV0NGt0WXZBQkp0dHZENlNrY0Y5ZVMySGRJWFJ3aHhPV05TZjYrcGhKZko4ZnhGDQpKSWJmaU9wMktGRVlEWGJ1L0kzeUpSdHFmY211M2FqV0MyR2NkMkNGaTJxdUJ4SDdCVXZoL1ltTm10K2F5MExJDQphK21PTXduNytZdDhKbVh6TWRIVjZZSEhZanQwR0pyRjBxRlR1bjFIeENGQnRBYU1ITzJVSmZVSEFnTUJBQUdqDQpnZ0kvTUlJQ096QVhCZ05WSFJFRUVEQU9nZ3hpWlhoaGJYQnNaUzVqYjIwd0hRWURWUjBPQkJZRUZQV3d2YmE3DQp4cTVhOWZhNWw3cFRCMlVZcjV2cE1COEdBMVVkSXdRWU1CYUFGSU4xZWxSWUdMZ2lIU2gzdnUzbEtUL1lvZlgrDQpNSUhPQmdOVkhSOEVnY1l3Z2NNd2djQ2dnYjJnZ2JxR2diZHNaR0Z3T2k4dkwwTk9QWFpsYm1GbWFXUmxiVzh0DQpWRkJRTFVOQkxFTk9QWFJ3Y0N4RFRqMURSRkFzUTA0OVVIVmliR2xqSlRJd1MyVjVKVEl3VTJWeWRtbGpaWE1zDQpRMDQ5VTJWeWRtbGpaWE1zUTA0OVEyOXVabWxuZFhKaGRHbHZiaXhFUXoxMlpXNWhabWxrWlcxdkxFUkRQV052DQpiVDlqWlhKMGFXWnBZMkYwWlZKbGRtOWpZWFJwYjI1TWFYTjBQMkpoYzJVL2IySnFaV04wUTJ4aGMzTTlZMUpNDQpSR2x6ZEhKcFluVjBhVzl1VUc5cGJuUXdnY1lHQ0NzR0FRVUZCd0VCQklHNU1JRzJNSUd6QmdnckJnRUZCUWN3DQpBb2FCcG14a1lYQTZMeTh2UTA0OWRtVnVZV1pwWkdWdGJ5MVVVRkF0UTBFc1EwNDlRVWxCTEVOT1BWQjFZbXhwDQpZeVV5TUV0bGVTVXlNRk5sY25acFkyVnpMRU5PUFZObGNuWnBZMlZ6TEVOT1BVTnZibVpwWjNWeVlYUnBiMjRzDQpSRU05ZG1WdVlXWnBaR1Z0Ynl4RVF6MWpiMjAvWTBGRFpYSjBhV1pwWTJGMFpUOWlZWE5sUDI5aWFtVmpkRU5zDQpZWE56UFdObGNuUnBabWxqWVhScGIyNUJkWFJvYjNKcGRIa3dJUVlKS3dZQkJBR0NOeFFDQkJRZUVnQlhBR1VBDQpZZ0JUQUdVQWNnQjJBR1VBY2pBT0JnTlZIUThCQWY4RUJBTUNCYUF3RXdZRFZSMGxCQXd3Q2dZSUt3WUJCUVVIDQpBd0V3RFFZSktvWklodmNOQVFFTEJRQURnZ0VCQUhCWFEwTVdUU1UzcllXTWNMVDBySE5lSVBMSXJoWDNFWGpWDQpmdzIxT1RKL09MWFBFY0lhVTQrWlNUOThpZE5oRG15VkNudmVxaXpzT0tibDdQUFR4OHZrbWUwOFpmS2R1QmNODQpsL1VwOTV2YVZYU0Y4K0k4dUNNd3pQZ3dtclVRYUhkNWl3b1hHOHpmdE5ndGcxdUNqZ2ZNVk1acUVsTmtxWk5QDQpETkpvYUp5U1VzY0ZFTE5FTENDa05IR2EyenZZaDRCMjk0UDY2RlRzdkpZanl6YnkzVTV5RW9HM0RaWmxjMzArDQpJNWZXMlI3K3djcWRvRUV4R1dHZXh0N0QzU0Rqc3RYL2ZiNUV1RG1BS0NIOFZoWmFKdUQ1Qkc3L3AvbC9PaVBxDQp0aGdpcHhXb2VzOEVITERaVWVDS0xQR2lUR3pyZWtvNXdqVWxDaFdkM0Q1MkhBWjFxTTQ9DQotLS0tLUVORCBDRVJUSUZJQ0FURS0tLS0tDQo="

	type mockResp struct {
		status string // The HTTP status line, e.g. "400 Bad Request".
		body   string
	}

	tests := []struct {
		name         string
		mockRetrieve []mockResp
		givenTimeout time.Duration
		expectErr    string
	}{
		{
			name: "should succeed if cert immediately available",
			mockRetrieve: []mockResp{
				{"200 OK", `{"CertificateData":"` + certData + `","Filename":"bexample.com.cer","Format":"base64"}`},
			},
		},
		{
			name: "should fail when 400",
			mockRetrieve: []mockResp{
				{"400 Certificate does not exist.",
					`{"Error":"Certificate \\VED\\Policy\\Test\\bexample.com does not exist."}`},
			},
			expectErr: "unable to retrieve: Unexpected status code on TPP Certificate Retrieval. Status: 400 Certificate does not exist.",
		},
		{
			name: "should fail when 401",
			mockRetrieve: []mockResp{
				// This is an example of TPP response for which the error
				// can only be found in the body.
				{"401 Unauthorized",
					`{"error": "session_error","error_description": "Invalid token format"}`},
			},
			expectErr: "unable to retrieve: Unexpected status code on TPP Certificate Retrieval. Status: 401 Unauthorized",
		},
		{
			name: "should fail when 403",
			mockRetrieve: []mockResp{
				// This is an example of TPP response for which the error can
				// only be found in the HTTP status line and not in the body.
				{"403 Failed to issue grant: User is not authorized for the requested scope",
					``},
			},
			expectErr: "unable to retrieve: Unexpected status code on TPP Certificate Retrieval. Status: 403 Failed to issue grant: User is not authorized for the requested scope",
		},
		{
			name: "should succeed if cert immediately available regardless of the timeout value",
			mockRetrieve: []mockResp{
				{"200 OK",
					`{"CertificateData":"` + certData + `","Filename":"bexample.com.cer","Format":"base64"}`},
			},
			givenTimeout: 3 * time.Second,
		},
		{
			name: "should fail when cert is still pending and timeout set to 0",
			mockRetrieve: []mockResp{
				{`202 Certificate \VED\Policy\TLS/SSL\aexample.com being processed, Status: Post CSR, Stage: 500.`,
					`{"Stage": 500, "Status": "Post CSR"}`},
			},
			expectErr: "Issuance is pending. You may try retrieving the certificate later using Pickup ID: \\VED\\Policy\\Test\\bexample.com\n\tStatus: Post CSR",
		},
		{
			name: "should succeed when cert not available immediately but the timeout is set",
			mockRetrieve: []mockResp{
				{`202 Certificate \VED\Policy\TLS/SSL\aexample.com being processed, Status: Post CSR, Stage: 500.`,
					`{"Stage": 500, "Status": "Post CSR"}`},
				{"200 OK",
					`{"CertificateData":"` + certData + `","Filename":"bexample.com.cer","Format":"base64"}`},
			},
			givenTimeout: 3 * time.Second,
		},
		{
			name: "should fail when enrollment immediately fails",
			mockRetrieve: []mockResp{
				{`500 Certificate \VED\Policy\TLS/SSL\aexample.com has encountered an error while processing, Status: Post CSR failed with error: Cannot connect to the certificate authority (CA)., Stage: 500.`,
					`{"Stage": 500, "Status": "Post CSR failed with error: Cannot connect to the certificate authority (CA)."}`},
			},
			expectErr: "unable to retrieve: Unexpected status code on TPP Certificate Retrieval. Status: 500 Certificate \\VED\\Policy\\TLS/SSL\\aexample.com has encountered an error while processing, Status: Post CSR failed with error: Cannot connect to the certificate authority (CA)., Stage: 500.",
		},
		{
			name: "should fail on msg WebSDK CertRequest",
			mockRetrieve: []mockResp{
				{`500 Certificate \VED\Policy\TLS/SSL\aexample.com has encountered an error while processing, Status: WebSDK CertRequest Module Requested Certificate, Stage: 500.`,
					`{"Stage": 500, "Status": "WebSDK CertRequest Module Requested Certificate"}`},
			},
			expectErr: "unable to retrieve: Unexpected status code on TPP Certificate Retrieval. Status: 500 Certificate \\VED\\Policy\\TLS/SSL\\aexample.com has encountered an error while processing, Status: WebSDK CertRequest Module Requested Certificate, Stage: 500.",
		},
		{
			name: "should fail on msg Click Retry",
			mockRetrieve: []mockResp{
				{`500 Certificate \VED\Policy\TLS/SSL\aexample.com has encountered an error while processing, Status: This certificate cannot be processed while it is in an error state. Fix any errors, and then click Retry., Stage: 500.`,
					`{"Stage": 500, "Status": "This certificate cannot be processed while it is in an error state. Fix any errors, and then click Retry."}`},
			},
			expectErr: "unable to retrieve: Unexpected status code on TPP Certificate Retrieval. Status: 500 Certificate \\VED\\Policy\\TLS/SSL\\aexample.com has encountered an error while processing, Status: This certificate cannot be processed while it is in an error state. Fix any errors, and then click Retry., Stage: 500.",
		},
		{
			name: "should fail when there is a 500 after waiting for the cert",
			mockRetrieve: []mockResp{
				{`202 Certificate \VED\Policy\TLS/SSL\aexample.com being processed, Status: Post CSR, Stage: 500.`,
					`{"Stage": 500, "Status": "Post CSR"}`},
				{`500 Certificate \VED\Policy\TLS/SSL\aexample.com has encountered an error while processing, Status: Post CSR failed with error: Cannot connect to the certificate authority (CA), Stage: 500.`,
					`{"Stage": 500, "Status": "Post CSR failed with error: Cannot connect to the certificate authority (CA)."}`},
			},
			givenTimeout: 3 * time.Second,
			expectErr:    "unable to retrieve: Unexpected status code on TPP Certificate Retrieval. Status: 500 Certificate \\VED\\Policy\\TLS/SSL\\aexample.com has encountered an error while processing, Status: Post CSR failed with error: Cannot connect to the certificate authority (CA), Stage: 500.",
		},
		{
			name: "should fail when timeout too small while waiting for the cert",
			mockRetrieve: []mockResp{
				{`202 Certificate \VED\Policy\TLS/SSL\aexample.com being processed, Status: Post CSR, Stage: 500.`,
					`{"Stage": 500, "Status": "Post CSR"}`},
			},
			givenTimeout: 1 * time.Millisecond,
			expectErr:    "Operation timed out. You may try retrieving the certificate later using Pickup ID: \\VED\\Policy\\Test\\bexample.com",
		},
	}

	serverWith := func(mockRetrieve []mockResp) (_ *httptest.Server, retrieveCount *int32) {
		retrieveCount = new(int32)
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/vedsdk/certificates/retrieve":
				index := atomic.AddInt32(retrieveCount, 1) - 1
				if index >= int32(len(mockRetrieve)) {
					t.Fatalf("/retrieve: expected no more than %d calls, but got %d", len(mockRetrieve), index)
				}

				req := certificateRetrieveRequest{}
				_ = json.NewDecoder(r.Body).Decode(&req)
				if req.CertificateDN != `\VED\Policy\Test\bexample.com` {
					t.Fatalf("/retrieve: expected CertificateDN to be '%s' but got '%s'", `\VED\Policy\Test\bexample.com`, req.CertificateDN)
				}

				writeRespWithCustomStatus(w,
					mockRetrieve[index].status,
					mockRetrieve[index].body,
				)
			default:
				t.Fatalf("mock http server: unimplemented path %s", r.URL.Path)
			}
		}))
		t.Cleanup(server.Close)
		return server, retrieveCount
	}
	for _, tt := range tests {
		tt := tt // Because t.Parallel.
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			server, retrieveCount := serverWith(tt.mockRetrieve)
			trusted := x509.NewCertPool()
			trusted.AddCert(server.Certificate())

			tpp, err := NewConnector(server.URL, `\VED\Policy\Test`, true, trusted)
			if err != nil {
				t.Fatalf("unexpected err, err: %q, url: %s", err, expectedURL)
			}

			_, err = tpp.RetrieveCertificate(&certificate.Request{PickupID: `\VED\Policy\Test\bexample.com`, Timeout: tt.givenTimeout})
			if atomic.LoadInt32(retrieveCount) != int32(len(tt.mockRetrieve)) {
				t.Fatalf("tpp.RetrieveCertificate: expected %d calls to /certificates/retrieve, but got %d", len(tt.mockRetrieve), atomic.LoadInt32(retrieveCount))
			}
			if tt.expectErr != "" {
				if err == nil || err.Error() != tt.expectErr {
					t.Fatalf("tpp.RetrieveCertificate: expected err to be %q but got %q", tt.expectErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("tpp.RetrieveCertificate: no error was expected, but got %q", err)
			}
		})
	}
}

// Instead of returning standard statuses such as "400 Bad Request", TPP returns
// HTTP status lines that contain ad-hoc messages, and we need to reproduce this
// same behavior. But Go doesn't support custom HTTP status text, the only way
// to reproduce these HTTP status lines is to hijack the TCP stream and write
// the HTTP/1.1 response manually. Instead of calling w.WriteHeader or w.Write,
// we instead call MockWrite.
//
// Why do we need to care about the HTTP status line, you ask? Because TPP
// sometimes returns the error message in the HTTP status line and not in the
// response body.
//
// Some error messages only appear in the HTTP status line, such as this one:
//
//	HTTP/1.1 403 Failed to issue grant: User is not authorized for the requested scope
//	(no body)
//
// Other error messages only appear in the body but not in the HTTP status line,
// such as:
//
//	HTTP/1.1 401 Unauthorized
//	{"error": "session_error","error_description": "Invalid token format"}
//
// In most cases, the error message appear both in the HTTP status line and in
// the body. For example:
//
//	HTTP/1.1 400 Certificate does not exist.
//	{"Error":"Certificate \\VED\\Policy\\Test\\bexample.com does not exist."}
func writeRespWithCustomStatus(w http.ResponseWriter, status, body string) {
	hj := w.(http.Hijacker)
	conn, bufrw, _ := hj.Hijack()
	defer conn.Close()
	bufrw.WriteString("HTTP/1.1 " + status + "\r\n")
	bufrw.WriteString("Content-Type: application/json\r\n")
	bufrw.WriteString("\r\n")
	bufrw.Write([]byte(body))
	bufrw.Flush()
}

func DoRequestCertificateWithValidityHours(t *testing.T, tpp *Connector) {
	config, err := tpp.ReadZoneConfiguration()
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	cn := test.RandCN()
	req := &certificate.Request{Timeout: time.Second * 30}
	req.Subject.CommonName = cn
	req.Subject.Organization = []string{"Venafi, Inc."}
	req.Subject.OrganizationalUnit = []string{"Automated Tests"}
	req.Subject.Locality = []string{"Las Vegas"}
	req.Subject.Province = []string{"Nevada"}
	req.Subject.Country = []string{"US"}
	u := url.URL{Scheme: "https", Host: "example.com", Path: "/test"}
	req.URIs = []*url.URL{&u}
	req.FriendlyName = cn
	req.CustomFields = []certificate.CustomField{
		{Name: "custom", Value: "2019-10-10"},
	}

	nrHours := 144
	req.ValidityHours = nrHours
	req.IssuerHint = util.IssuerHintMicrosoft

	err = tpp.GenerateRequest(config, req)
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	t.Logf("getPolicyDN(ctx.TPPZone) = %s", getPolicyDN(ctx.TPPZone))
	req.PickupID, err = tpp.RequestCertificate(req)
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}
	certCollections, err := tpp.RetrieveCertificate(req)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := pem.Decode([]byte(certCollections.Certificate))
	cert, err := x509.ParseCertificate(p.Bytes)
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	certValidUntil := cert.NotAfter.Format("2006-01-02")

	//need to convert local date on utc, since the certificate' NotAfter value we got on previous step, is on utc
	//so for comparing them we need to have both dates on utc.
	loc, _ := time.LoadLocation("UTC")
	expectedValidDate := time.Now().Add(time.Duration(nrHours) * time.Hour).In(loc).Format("2006-01-02")

	if expectedValidDate != certValidUntil {
		t.Fatalf("Expiration date is different than expected, expected: %s, but got %s: ", expectedValidDate, certValidUntil)
	}

}

func DoRequestCertificateWithValidityDuration(t *testing.T, tpp *Connector) {
	config, err := tpp.ReadZoneConfiguration()
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	cn := test.RandCN()
	req := &certificate.Request{Timeout: time.Second * 30}
	req.Subject.CommonName = cn
	req.Subject.Organization = []string{"Venafi, Inc."}
	req.Subject.OrganizationalUnit = []string{"Automated Tests"}
	req.Subject.Locality = []string{"Las Vegas"}
	req.Subject.Province = []string{"Nevada"}
	req.Subject.Country = []string{"US"}
	u := url.URL{Scheme: "https", Host: "example.com", Path: "/test"}
	req.URIs = []*url.URL{&u}
	req.FriendlyName = cn
	req.CustomFields = []certificate.CustomField{
		{Name: "custom", Value: "2019-10-10"},
	}

	validDuration := 144 * time.Hour
	req.ValidityDuration = &validDuration
	req.IssuerHint = util.IssuerHintMicrosoft

	err = tpp.GenerateRequest(config, req)
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	t.Logf("getPolicyDN(ctx.TPPZone) = %s", getPolicyDN(ctx.TPPZone))
	req.PickupID, err = tpp.RequestCertificate(req)
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}
	certCollections, err := tpp.RetrieveCertificate(req)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := pem.Decode([]byte(certCollections.Certificate))
	cert, err := x509.ParseCertificate(p.Bytes)
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	certValidUntil := cert.NotAfter.Format("2006-01-02")

	//need to convert local date on utc, since the certificate' NotAfter value we got on previous step, is on utc
	//so for comparing them we need to have both dates on utc.
	loc, _ := time.LoadLocation("UTC")
	expectedValidDate := time.Now().Add(validDuration).In(loc).Format("2006-01-02")

	if expectedValidDate != certValidUntil {
		t.Fatalf("Expiration date is different than expected, expected: %s, but got %s: ", expectedValidDate, certValidUntil)
	}

}

func DoRequestCertificate(t *testing.T, tpp *Connector, timeout time.Duration) {
	config, err := tpp.ReadZoneConfiguration()
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	cn := test.RandCN()
	req := &certificate.Request{Timeout: time.Second * 30}
	req.Subject.CommonName = cn
	req.Subject.Organization = []string{"Venafi, Inc."}
	req.Subject.OrganizationalUnit = []string{"Automated Tests"}
	req.Subject.Locality = []string{"Las Vegas"}
	req.Subject.Province = []string{"Nevada"}
	req.Subject.Country = []string{"US"}
	u := url.URL{Scheme: "https", Host: "example.com", Path: "/test"}
	req.URIs = []*url.URL{&u}
	req.FriendlyName = cn
	req.CustomFields = []certificate.CustomField{
		{Name: "custom", Value: "2019-10-10"},
	}
	if timeout != 0 {
		req.Timeout = timeout
	}
	err = tpp.GenerateRequest(config, req)
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	t.Logf("getPolicyDN(ctx.TPPZone) = %s", getPolicyDN(ctx.TPPZone))
	req.PickupID, err = tpp.RequestCertificate(req)
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}
	certCollections, err := tpp.RetrieveCertificate(req)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := pem.Decode([]byte(certCollections.Certificate))
	cert, err := x509.ParseCertificate(p.Bytes)
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}
	if cert.Subject.CommonName != cn {
		t.Fatalf("mismatched common names: %v and %v", cn, cert.Subject.CommonName)
	}
	if cert.URIs[0].String() != u.String() {
		t.Fatalf("mismatched URIs: %v and %v", u.String(), cert.URIs[0].String())
	}
}

func DoRevokeAndDisableCertificate(t *testing.T, tpp *Connector) (req *certificate.Request) {
	config, err := tpp.ReadZoneConfiguration()
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	req = &certificate.Request{}
	req.Subject.CommonName = test.RandCN()
	req.Subject.Organization = []string{"Venafi, Inc."}
	req.Subject.OrganizationalUnit = []string{"Automated Tests"}
	req.Subject.Locality = []string{"Las Vegas"}
	req.Subject.Province = []string{"Nevada"}
	req.Subject.Country = []string{"US"}
	// req.FriendlyName = fmt.Sprintf("vcert integration test - %d", time.Now().Unix())
	err = tpp.GenerateRequest(config, req)
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	certDN, err := tpp.RequestCertificate(req)
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	t.Logf("waiting for %s to be ready", certDN)

	req.PickupID = certDN
	req.ChainOption = certificate.ChainOptionIgnore
	_, err = waitForCertReady(t, tpp, req, 60*time.Second)
	if err != nil {
		t.Fatalf("Error should not be nil, certificate has not been issued.")
	}

	t.Logf("Start revocation for %s", certDN)
	revReq := &certificate.RevocationRequest{CertificateDN: certDN, Disable: true}
	_, err = tpp.RevokeCertificate(revReq)
	if err != nil {
		t.Fatalf("%s", err)
	}

	t.Logf("Verifying the Certificate is Disabled")
	guid, err := tpp.configDNToGuid(certDN)
	if err != nil {
		t.Fatalf("%s", err)
	}
	if guid == "" {
		t.Fatalf("Certificate with DN %s doesn't exists", certDN)
	}
	details, err := tpp.searchCertificateDetails(guid)
	if err != nil {
		t.Fatalf("%s", err)
	}

	if details.Disabled {
		t.Logf("The certificate is disabled")
	} else {
		t.Fatalf("The certificate was not disable")
	}

	return req
}

func TestRequestCertificateServiceGenerated(t *testing.T) {
	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}

	err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	config, err := tpp.ReadZoneConfiguration()
	if err != nil {
		t.Fatal("failed to read zone configuration")
	}

	cn := test.RandCN()
	req := &certificate.Request{}
	req.Subject.CommonName = cn

	req.KeyLength = 2048
	req.Subject.Organization = []string{"Venafi, Inc."}
	req.Subject.OrganizationalUnit = []string{"Automated Tests"}
	req.Subject.Locality = []string{"Las Vegas"}
	req.Subject.Province = []string{"Nevada"}
	req.Subject.Country = []string{"US"}
	req.FriendlyName = cn

	req.CsrOrigin = certificate.ServiceGeneratedCSR
	req.FetchPrivateKey = true
	req.KeyPassword = os.Getenv(util.ENV_DUMMY_PASS)
	config.UpdateCertificateRequest(req)

	pickupId, err := tpp.RequestCertificate(req)
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}
	req.PickupID = pickupId
	req.ChainOption = certificate.ChainOptionIgnore

	t.Log(pickupId)

	pcc, err := waitForCertReady(t, tpp, req, 60*time.Second)
	if err != nil {
		t.Fatalf("%s, request was %+v", err, req)
	}
	if pcc.PrivateKey == "" {
		t.Fatalf("Private key was not returned by endpoint")
	}
	t.Logf("%+v", pcc)
}

func TestRetrieveNonIssuedCertificate(t *testing.T) {
	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}

	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}
	config, err := tpp.ReadZoneConfiguration()
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	req := &certificate.Request{}
	req.Subject.CommonName = "vcert.test.vfidev.com"
	req.Subject.Organization = []string{"Venafi, Inc."}
	req.Subject.OrganizationalUnit = []string{"Automated Tests"}
	req.Subject.Locality = []string{"Las Vegas"}
	req.Subject.Province = []string{"Nevada"}
	req.Subject.Country = []string{"US"}
	req.FriendlyName = fmt.Sprintf("vcert integration test - %d", time.Now().Unix())
	err = tpp.GenerateRequest(config, req)
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	requestID, err := tpp.RequestCertificate(req)
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	req.PickupID = requestID
	req.ChainOption = certificate.ChainOptionIgnore
	_, err = tpp.RetrieveCertificate(req)
	if err == nil {
		t.Fatalf("Error should not be nil, certificate has not been issued.")
	}
}

func TestRevokeCertificate(t *testing.T) {

	cn := test.RandSpecificCN("www-1.venqa.venafi.com")

	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}

	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}
	config, err := tpp.ReadZoneConfiguration()
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	req := &certificate.Request{}
	req.Subject.CommonName = cn
	req.Subject.Organization = []string{"Venafi, Inc."}
	req.Subject.OrganizationalUnit = []string{"Automated Tests"}
	req.Subject.Locality = []string{"Las Vegas"}
	req.Subject.Province = []string{"Nevada"}
	req.Subject.Country = []string{"US"}
	// req.FriendlyName = fmt.Sprintf("vcert integration test - %d", time.Now().Unix())
	err = tpp.GenerateRequest(config, req)
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	certDN, err := tpp.RequestCertificate(req)
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}
	req.PickupID = certDN
	req.ChainOption = certificate.ChainOptionIgnore

	t.Logf("waiting for %s to be ready", certDN)

	_, err = waitForCertReady(t, tpp, req, 60*time.Second)
	if err != nil {
		t.Fatalf("Error should not be nil, certificate has not been issued. err: %s", err)
	}

	t.Logf("Start revocation for %s", certDN)
	revReq := &certificate.RevocationRequest{CertificateDN: certDN, Disable: false}
	_, err = tpp.RevokeCertificate(revReq)
	if err != nil {
		t.Fatalf("%s", err)
	}
}

func TestRevokeNonIssuedCertificate(t *testing.T) {

	cn := "does-not-exist.venqa.venafi.com"

	certDN := fmt.Sprintf(`\VED\Policy\%s\%s`, ctx.TPPZone, cn)

	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}

	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}

	revReq := &certificate.RevocationRequest{CertificateDN: certDN, Disable: false}
	_, err = tpp.RevokeCertificate(revReq)
	if err == nil {
		t.Fatalf("It should NOT revoke certificate at %s which doesn't exist", certDN)
	}
}

func TestReEnrollRevokedAndDisabledCertificate(t *testing.T) {

	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}

	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}

	req := DoRevokeAndDisableCertificate(t, tpp)

	t.Logf("Trying to re-enable the certificate")
	_, err = tpp.RequestCertificate(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("The certificate was re-enabled successfully")
}

func TestRevokeAndDisableCertificate(t *testing.T) {

	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}

	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}

	DoRevokeAndDisableCertificate(t, tpp)
}

func TestRetireCertificate(t *testing.T) {

	// Unique CN per run: a fixed CN reuses the same TPP object DN across runs, so
	// RetrieveCertificate can return a previously-issued cert (bound to an older key)
	// and fail CheckCertificate with "unmatched key modulus". See VC-55460.
	cn := test.RandSpecificCN("www-retire1.venqa.venafi.com")

	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}

	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}
	config, err := tpp.ReadZoneConfiguration()
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	req := &certificate.Request{}
	req.Subject.CommonName = cn
	req.Subject.Organization = []string{"Venafi, Inc."}
	req.Subject.OrganizationalUnit = []string{"Automated Tests"}
	req.Subject.Locality = []string{"Las Vegas"}
	req.Subject.Province = []string{"Nevada"}
	req.Subject.Country = []string{"US"}
	err = tpp.GenerateRequest(config, req)
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	certDN, err := tpp.RequestCertificate(req)
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}
	req.PickupID = certDN
	req.ChainOption = certificate.ChainOptionIgnore

	t.Logf("waiting for %s to be ready", certDN)

	_, err = waitForCertReady(t, tpp, req, 60*time.Second)
	if err != nil {
		t.Fatalf("Error should not be nil, certificate has not been issued. err: %s", err)
	}

	t.Logf("Start retire for %s", certDN)
	retireReq := &certificate.RetireRequest{CertificateDN: certDN}
	err = tpp.RetireCertificate(retireReq)
	if err != nil {
		t.Fatalf("%s", err)
	}
}

func TestRetireWithThumbprintCertificate(t *testing.T) {

	// Unique CN per run to avoid stale-object "unmatched key modulus" (see VC-55460).
	cn := test.RandSpecificCN("www-retireThumprint.venqa.venafi.com")

	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}

	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}
	config, err := tpp.ReadZoneConfiguration()
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	req := &certificate.Request{}
	req.Subject.CommonName = cn
	req.Subject.Organization = []string{"Venafi, Inc."}
	req.Subject.OrganizationalUnit = []string{"Automated Tests"}
	req.Subject.Locality = []string{"Las Vegas"}
	req.Subject.Province = []string{"Nevada"}
	req.Subject.Country = []string{"US"}
	err = tpp.GenerateRequest(config, req)
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	certDN, err := tpp.RequestCertificate(req)
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}
	req.PickupID = certDN
	req.ChainOption = certificate.ChainOptionIgnore

	t.Logf("waiting for %s to be ready", certDN)

	pcc, err := waitForCertReady(t, tpp, req, 60*time.Second)
	if err != nil {
		t.Fatalf("Error should not be nil, certificate has not been issued. err: %s", err)
	}
	p, _ := pem.Decode([]byte(pcc.Certificate))
	cert, err := x509.ParseCertificate(p.Bytes)
	thumbprint := sha1.Sum(cert.Raw)
	hexThumbprint := hex.EncodeToString((thumbprint[:]))

	t.Logf("Start retire for %s", certDN)
	retireReq := &certificate.RetireRequest{Thumbprint: hexThumbprint}
	err = tpp.RetireCertificate(retireReq)
	if err != nil {
		t.Fatalf("%s", err)
	}
}

func TestRetireNonIssuedCertificate(t *testing.T) {

	cn := "does-not-exist.venqa.venafi.com"

	certDN := fmt.Sprintf(`\VED\Policy\%s\%s`, ctx.TPPZone, cn)

	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}

	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}

	t.Logf("Start retire for %s", certDN)
	retireReq := &certificate.RetireRequest{CertificateDN: certDN}
	err = tpp.RetireCertificate(retireReq)
	if err == nil {
		t.Fatalf("It should NOT retire certificate at %s which doesn't exist", certDN)
	}
}

func TestRetireCertificateTwice(t *testing.T) {

	// Unique CN per run to avoid stale-object "unmatched key modulus" (see VC-55460).
	cn := test.RandSpecificCN("www-retire2.venqa.venafi.com")

	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}

	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}
	config, err := tpp.ReadZoneConfiguration()
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	req := &certificate.Request{}
	req.Subject.CommonName = cn
	req.Subject.Organization = []string{"Venafi, Inc."}
	req.Subject.OrganizationalUnit = []string{"Automated Tests"}
	req.Subject.Locality = []string{"Las Vegas"}
	req.Subject.Province = []string{"Nevada"}
	req.Subject.Country = []string{"US"}
	err = tpp.GenerateRequest(config, req)
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	certDN, err := tpp.RequestCertificate(req)
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}
	req.PickupID = certDN
	req.ChainOption = certificate.ChainOptionIgnore

	t.Logf("waiting for %s to be ready", certDN)

	_, err = waitForCertReady(t, tpp, req, 60*time.Second)
	if err != nil {
		t.Fatalf("Error should not be nil, certificate has not been issued. err: %s", err)
	}

	t.Logf("Start retire for %s", certDN)
	retireReq := &certificate.RetireRequest{CertificateDN: certDN}
	err = tpp.RetireCertificate(retireReq)
	if err != nil {
		t.Fatalf("%s", err)
	}

	t.Logf("Start retire for second time same cert with DN: %s", certDN)
	retireReqSecond := &certificate.RetireRequest{CertificateDN: certDN}
	err = tpp.RetireCertificate(retireReqSecond)
	if err != nil {
		t.Fatalf("%s", err)
	}
}

func TestRenewCertificate(t *testing.T) {

	cn := test.RandCN()

	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}

	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}
	config, err := tpp.ReadZoneConfiguration()
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	req := &certificate.Request{}
	req.Subject.CommonName = cn
	req.Subject.Organization = []string{"Venafi, Inc."}
	req.Subject.OrganizationalUnit = []string{"Automated Tests"}
	req.Subject.Locality = []string{"Las Vegas"}
	req.Subject.Province = []string{"Nevada"}
	req.Subject.Country = []string{"US"}
	req.CsrOrigin = certificate.ServiceGeneratedCSR
	err = tpp.GenerateRequest(config, req)
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	certDN, err := tpp.RequestCertificate(req)
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	oldCert := func(certDN string) *x509.Certificate {
		req := &certificate.Request{}
		req.PickupID = certDN
		pcc, err := waitForCertReady(t, tpp, req, 60*time.Second)
		if err != nil {
			t.Fatalf("certificate has not been issued: %s", err)
		}

		p, _ := pem.Decode([]byte(pcc.Certificate))
		oldCert, err := x509.ParseCertificate(p.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return oldCert
	}(certDN)

	t.Logf("retrieved certificate, Serial is %s", oldCert.SerialNumber)

	renewByCertificateDN := &certificate.RenewalRequest{CertificateDN: certDN}
	reqId1, err := tpp.RenewCertificate(renewByCertificateDN)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("requested renewal for %s, will pickup by %s", certDN, reqId1)

	newCert := func(certDN string) *x509.Certificate {
		req := &certificate.Request{}
		req.PickupID = certDN
		pcc, err := waitForCertReady(t, tpp, req, 60*time.Second)
		if err != nil {
			t.Fatalf("certificate has not been issued: %s", err)
		}

		p, _ := pem.Decode([]byte(pcc.Certificate))
		oldCert, err := x509.ParseCertificate(p.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return oldCert
	}(reqId1)

	t.Logf("retrieved certificate, Serial is %s", newCert.SerialNumber)

	if newCert.SerialNumber == oldCert.SerialNumber {
		t.Fatal("old and new certificates' serial numbers should not be equal")
	}
}

func TestRenewCertRestoringValues(t *testing.T) {
	cn := test.RandCN()
	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZoneECDSA)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}

	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}

	req := &certificate.Request{}
	req.Subject.CommonName = cn
	req.Subject.Organization = []string{"Venafi, Inc."}
	req.Subject.OrganizationalUnit = []string{"Automated Tests"}
	req.Subject.Locality = []string{"Las Vegas"}
	req.Subject.Province = []string{"Nevada"}
	req.Subject.Country = []string{"US"}
	req.KeyType = certificate.KeyTypeECDSA
	req.KeyCurve = certificate.EllipticCurveP521
	req.CsrOrigin = certificate.ServiceGeneratedCSR
	err = tpp.GenerateRequest(&endpoint.ZoneConfiguration{}, req)
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	_, err = tpp.RequestCertificate(req)
	if err != nil {
		t.Fatal(err)
	}

	req.FetchPrivateKey = true
	req.KeyPassword = os.Getenv("TPP_PASSWORD")

	req.Timeout = time.Second * 30 // explicitly setting this value here
	// to make sure we only wait for certificate issuance for 30 seconds because
	// setting it before the RequestCertificate function, will override
	// workToDoTimeout to only wait to 30 seconds

	pcc, err := tpp.RetrieveCertificate(req)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := pem.Decode([]byte(pcc.Certificate))
	oldCert, err := x509.ParseCertificate(p.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	oldKey, ok := oldCert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatal("bad key type")
	}
	if oldKey.Curve.Params().Name != "P-521" {
		t.Fatalf("bad curve %v", oldKey.Curve.Params().Name)
	}
	renewReq := certificate.RenewalRequest{
		CertificateDN: req.PickupID,
	}
	pickupID, err := tpp.RenewCertificate(&renewReq)
	if err != nil {
		t.Fatal(err)
	}
	req = &certificate.Request{PickupID: pickupID, Timeout: 30 * time.Second}
	pcc, err = tpp.RetrieveCertificate(req)
	if err != nil {
		t.Fatal(err)
	}
	p, _ = pem.Decode([]byte(pcc.Certificate))
	newCert, err := x509.ParseCertificate(p.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	newKey, ok := newCert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatal("bad key type")
	}
	if newKey.Curve.Params().Name != "P-521" {
		t.Fatalf("bad curve %v", newKey.Curve.Params().Name)
	}
	//todo: uncomment after renew refactoring
	//if string(oldKey.X.Bytes()) == string(newKey.X.Bytes()) || string(oldKey.Y.Bytes()) == string(newKey.Y.Bytes()) {
	//	t.Fatal("key reuse")
	//}
}

const crt = `-----BEGIN CERTIFICATE-----
MIIDdjCCAl6gAwIBAgIRAPqSZQ04IjWgO2rwIDRcOY8wDQYJKoZIhvcNAQENBQAw
gYAxCzAJBgNVBAYTAlVTMQ0wCwYDVQQIDARVdGFoMRcwFQYDVQQHDA5TYWx0IExh
a2UgQ2l0eTEPMA0GA1UECgwGVmVuYWZpMRswGQYDVQQLDBJOT1QgRk9SIFBST0RV
Q1RJT04xGzAZBgNVBAMMElZDZXJ0IFRlc3QgTW9kZSBDQTAeFw0xODA5MTIxMzUw
MzNaFw0xODEyMTExMzUwMzNaMCQxIjAgBgNVBAMTGWltcG9ydC52ZW5hZmkuZXhh
bXBsZS5jb20wggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQChjQk0jSE5
ktVdH8bAM0QCpGs1rOOVMmRkMc7d4hQ6bTlFlIypMq9t+1O2Z8i4fiKDS7vSBmBo
WBgN9e0fbAnKEvBIcNLBS4lmwzRDxDCrNV3Dr5s+yJtUw9V2XBwiXbtW7qs5+c0O
y7a2S/5HudXUlAuXf7SF4MboMMpHRg+UkyA4j0peir8PtmlJjlYBt3lZdaeLlD6F
EIlIVQFZ6ulUF/kULhxhTUl2yNUUzJ/bqJlhFU6pkL+GoW1lnaZ8FYXwA1EKYyRk
DYL581eqvIBJY9tCNWbOdU1r+5wR4OOKe/WWWhcDC6nL/M8ZYhfQg1nHoD58A8Dk
H4AAt8A3EZpdAgMBAAGjRjBEMBMGA1UdJQQMMAoGCCsGAQUFBwMBMAwGA1UdEwEB
/wQCMAAwHwYDVR0jBBgwFoAUzqRFDvLX0mz4AjPb45tLGavm8AcwDQYJKoZIhvcN
AQENBQADggEBABa4wqh+A63O5PHrdUCBSmQs9ve/oIXj561VBmqXkTHLrtKtbtcA
yvsMi8RD8BibBAsUCljkCmLoQD/XeQFtsPlMAxisSMYhChh58008CIYDR8Nf/qoe
YfzdMB/3VWCqTn9KGF8aMKeQvbFvuqmbtdCv//eYe6mNe2fa/x6PSdGMi4BPmjUC
PmBT4p1iwMtu8LnL4UM4awjmmExR4X4rafcyGEbf0D/CRfhDLSwxvrrVcWd6TMMY
HPZ/pw//+UrVLgEEsyM2zwf+LokbszPBvPAtHMJtr7Pnq2MQtEEkLfPqOWG3ol1H
t+4v2LIW1q4GkwOUjPqgyIaJC5jj5pH9/g8=
-----END CERTIFICATE-----`

const pk = `-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEAoY0JNI0hOZLVXR/GwDNEAqRrNazjlTJkZDHO3eIUOm05RZSM
qTKvbftTtmfIuH4ig0u70gZgaFgYDfXtH2wJyhLwSHDSwUuJZsM0Q8QwqzVdw6+b
PsibVMPVdlwcIl27Vu6rOfnNDsu2tkv+R7nV1JQLl3+0heDG6DDKR0YPlJMgOI9K
Xoq/D7ZpSY5WAbd5WXWni5Q+hRCJSFUBWerpVBf5FC4cYU1JdsjVFMyf26iZYRVO
qZC/hqFtZZ2mfBWF8ANRCmMkZA2C+fNXqryASWPbQjVmznVNa/ucEeDjinv1lloX
Awupy/zPGWIX0INZx6A+fAPA5B+AALfANxGaXQIDAQABAoIBAE7of6WOhbsEcHkz
CzZYFBEiVEd8chEu8wBJn9ybD/xV21KUM3x1iGC1EPeYi98ppRvygwQcHzz4Qo+X
HsJpWAK+62TGzvqhNbTfBglPq+IEiA8MGE07WTu3B+3vIcLbe6UDoNkJndJrSIyU
Y9iO+dYClgLi2r9FwoIpSrQzkWqlB3edle4Nq1WABtWTOSDYysz1gk0KrLmQQfXP
CPiwkL0SjB+sfbOiVX0B2liV2oxJ5VZWNo/250wFcvrcYrgTNtEVNMXtpN0tnRMH
NPwnY+B9WGu/NVhtvOcOTPHq9xQhbmBCS1axikizCaIqEOyegdeDJ4ASJnVybfCA
KzjoCpUCgYEAwOmeEvzSP8hCKtLPU8QDBA1y+mEvZMwBY4qr3hfqv3qa0QmFvxkk
7Ubmy2oFOoUnVgnhRzAf/bajbkz4ScUgd2JrUdIEhNNVwDn/llnS/UHBlZY++BtW
mvyon9ObXgPNPoHcJqzrqARu8PPJQEsZ+xjxM/gyif3prn6Uct6R8B8CgYEA1mHd
Astwht39z16FoX9rQRGgx64Z0nesfTjl+4mkypz6ukkcfU1GjobqEG3k666+OJk1
SRs8s20Pahrh21LO5x/QtvChhZ+nIedqlhBlNH9uUJI9ChbUN0luetiSPT8F5aqg
gZMY13K5icAQ+98EcNwl7ZhVPq0BvLlbqTWi9gMCgYEAjtVqoQxob6lKtIJZ19+t
i/aZRyFmAe+6p4UpM8vpl9SjhFrUmGV5neV9ROc+79FfCqlOD3NmfGgaIbUDsTsv
irVoWLBzgBUpzKYkw6HGQpXJS4RvIyy6tw6Tm6MFylpuQPXNlyU5ZrHBos4eGGiC
2BPjo2MFqH5D41r9dv+sdmkCgYEAtSJYx3y2pe04/xYhGFP9fivzyeMrRC4DWoZR
oxcoWl0KZ41QefppzBDoAVuo2Q17AX1JjWxq/DsAlCkEffhYguXZxkhIYQuE/lt2
LjbKG/IzdfYphrXFNrVfmIIWBZOTWvqwxOpRSfBQHbhfYUCMkwMfNMHJ/LvWxOtk
K/L6rpsCgYB6p9RU2kXexAh9kUpbGqVeJBoIh6ArXHgepESE/7dPw26D0DM0mef0
X1MasxN3JF7ZsSGfcCLXnICSJHuNTy9WztqF3hUbQwYd9vmZxtzAo5/fK4DVAaXS
ZtIVl/CH/az0xqLKWIlmWOip9SfUVlZdgege+PlQtRqoFVOsH8+MEg==
-----END RSA PRIVATE KEY-----`

func TestImportCertificate(t *testing.T) {

	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}
	err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	importReq := &certificate.ImportRequest{
		// PolicyDN should be like "\\VED\\Policy\\devops\\vcert", or empty (c.zone is used then)
		PolicyDN:        getPolicyDN(ctx.TPPZone),
		ObjectName:      "import12348.venafi.example.com",
		CertificateData: crt,
		PrivateKeyData:  pk,
		Reconcile:       false,
	}

	pp(importReq)

	importResp, err := tpp.ImportCertificate(importReq)
	if err != nil {
		t.Fatalf("failed to import certificate: %s", err)
	}

	pp(importResp)
}

func TestReadPolicyConfiguration(t *testing.T) {
	t.Skip("VC-55799: hardcoded expected values drift when TPP zone policy lock flags change (e.g. after 26.1 upgrade); needs rewrite to check invariants instead of exact snapshots")
	//todo: add more zones tests
	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}

	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}
	cases := []struct {
		zone   string
		policy endpoint.Policy
	}{
		{
			ctx.TPPZone, // todo: replace with env variable
			endpoint.Policy{
				[]string{".*"},
				[]string{".*"},
				[]string{".*"},
				[]string{".*"},
				[]string{".*"},
				[]string{".*"},
				[]endpoint.AllowedKeyConfiguration{
					{certificate.KeyTypeRSA, certificate.AllSupportedKeySizes(), nil},
					{certificate.KeyTypeECDSA, nil, certificate.AllSupportedCurves()},
				},
				[]string{".*"},
				[]string{".*"},
				[]string{".*"},
				[]string{".*"},
				[]string{".*"},
				true,
				true,
			},
		},
		{
			ctx.TPPZoneRestricted,
			endpoint.Policy{
				[]string{`^([\p{L}\p{N}-*]+\.)*vfide\.org$`, `^([\p{L}\p{N}-*]+\.)*vfidev\.com$`, `^([\p{L}\p{N}-*]+\.)*vfidev\.net$`},
				[]string{`^Venafi Inc\.$`},
				[]string{"^Integration$"},
				[]string{"^Utah$"},
				[]string{"^Salt Lake$"},
				[]string{"^US$"},
				[]endpoint.AllowedKeyConfiguration{{certificate.KeyTypeRSA, []int{2048, 3072, 4096, 8192}, nil}},
				[]string{`^([\p{L}\p{N}-*]+\.)*vfide\.org$`, `^([\p{L}\p{N}-*]+\.)*vfidev\.com$`, `^([\p{L}\p{N}-*]+\.)*vfidev\.net$`},
				[]string{".*"},
				[]string{".*"},
				[]string{".*"},
				[]string{".*"},
				true,
				true,
			},
		},
		{
			ctx.TPPZoneECDSA,
			endpoint.Policy{
				[]string{".*"},
				[]string{".*"},
				[]string{".*"},
				[]string{".*"},
				[]string{".*"},
				[]string{".*"},
				[]endpoint.AllowedKeyConfiguration{
					{certificate.KeyTypeECDSA, nil, []certificate.EllipticCurve{certificate.EllipticCurveP521}},
				},
				[]string{".*"},
				[]string{".*"},
				[]string{".*"},
				[]string{".*"},
				[]string{".*"},
				true,
				true,
			},
		},
	}
	for _, c := range cases {
		tpp.SetZone(c.zone)
		policy, err := tpp.ReadPolicyConfiguration()
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(*policy, c.policy) {
			t.Fatalf("policy for zone %s is not as expected \nget:    %+v \nexpect: %+v", c.zone, *policy, c.policy)
		}
	}
}
func pp(a interface{}) {
	b, err := json.MarshalIndent(a, "", "    ")
	if err != nil {
		fmt.Println("error:", err)
	}
	fmt.Println(string(b))
}

func Test_EnrollDoesntChange(t *testing.T) {
	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}

	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}
	config, err := tpp.ReadZoneConfiguration()
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	cn := test.RandCN()
	req := &certificate.Request{}
	req.Subject.CommonName = cn
	req.Subject.Organization = []string{"Venafi, Inc."}
	req.Subject.OrganizationalUnit = []string{"Automated Tests"}
	req.Subject.Locality = []string{"Las Vegas"}
	req.Subject.Province = []string{"Nevada"}
	req.Subject.Country = []string{"US"}

	req.PrivateKey = pemRSADecode([]byte(pk))

	req.FriendlyName = cn
	err = tpp.GenerateRequest(config, req)
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	t.Logf("getPolicyDN(ctx.TPPZone) = %s", getPolicyDN(ctx.TPPZone))
	_, err = tpp.RequestCertificate(req)
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}
	privKey, ok := req.PrivateKey.(*rsa.PrivateKey)
	fmt.Println(privKey.D.Bytes())
	if !ok || privKey.D.Cmp(pemRSADecode([]byte(pk)).D) != 0 {
		t.Fatal("key before and key after requesting don`t match")
	}
}

func pemRSADecode(priv []byte) *rsa.PrivateKey {
	privPem, _ := pem.Decode(priv)

	parsedKey, err := x509.ParsePKCS1PrivateKey(privPem.Bytes)
	if err != nil {
		panic(err)
	}
	return parsedKey
}

func TestNormalizeURL(t *testing.T) {
	url := "http://localhost/vedsdk/"
	modifiedURL, err := normalizeURL(url)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, url)
	}
	if !strings.EqualFold(modifiedURL, expectedURL) {
		t.Fatalf("Base URL did not match expected value. Expected: %s Actual: %s", expectedURL, modifiedURL)
	}

	url = "http://localhost"
	modifiedURL = ""
	modifiedURL, err = normalizeURL(url)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, url)
	}
	if !strings.EqualFold(modifiedURL, expectedURL) {
		t.Fatalf("Base URL did not match expected value. Expected: %s Actual: %s", expectedURL, modifiedURL)
	}

	url = "http://localhost/vedsdk"
	modifiedURL = ""
	modifiedURL, err = normalizeURL(url)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, url)
	}
	if !strings.EqualFold(modifiedURL, expectedURL) {
		t.Fatalf("Base URL did not match expected value. Expected: %s Actual: %s", expectedURL, modifiedURL)
	}

	url = "localhost/vedsdk"
	modifiedURL = ""
	modifiedURL, err = normalizeURL(url)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, url)
	}
	if !strings.EqualFold(modifiedURL, expectedURL) {
		t.Fatalf("Base URL did not match expected value. Expected: %s Actual: %s", expectedURL, modifiedURL)
	}

	url = "ftp://wrongurlformat.com"
	modifiedURL = ""
	modifiedURL, err = normalizeURL(url)
	if err == nil {
		t.Fatalf("err was not expected to be nil. url: %s", url)
	}
	if strings.EqualFold(modifiedURL, expectedURL) {
		t.Fatalf("Base URL should not match expected value. Expected: %s Actual: %s", expectedURL, modifiedURL)
	}

	// URLs routed through an API gateway or reverse proxy (e.g. Gravitee) add
	// one or more path segments in front of the mandatory trailing "vedsdk/".
	expectedGatewayURL := "https://gateway.company.com/some/prefix/"

	url = "https://gateway.company.com/some/prefix/vedsdk/"
	modifiedURL = ""
	modifiedURL, err = normalizeURL(url)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, url)
	}
	if modifiedURL != expectedGatewayURL {
		t.Fatalf("Base URL did not match expected value. Expected: %s Actual: %s", expectedGatewayURL, modifiedURL)
	}

	url = "https://gateway.company.com/some/prefix/vedsdk"
	modifiedURL = ""
	modifiedURL, err = normalizeURL(url)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, url)
	}
	if modifiedURL != expectedGatewayURL {
		t.Fatalf("Base URL did not match expected value. Expected: %s Actual: %s", expectedGatewayURL, modifiedURL)
	}

	// The host is lower-cased but the gateway path keeps its case: gateway routes are case-sensitive.
	url = "https://Gateway.Company.com/Some/Prefix/VedSDK/"
	modifiedURL = ""
	modifiedURL, err = normalizeURL(url)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, url)
	}
	expectedMixedCaseGatewayURL := "https://gateway.company.com/Some/Prefix/"
	if modifiedURL != expectedMixedCaseGatewayURL {
		t.Fatalf("Base URL did not match expected value. Expected: %s Actual: %s", expectedMixedCaseGatewayURL, modifiedURL)
	}

	expectedGatewayURLWithPort := "https://gateway.company.com:8443/some/prefix/"

	url = "https://gateway.company.com:8443/some/prefix/vedsdk/"
	modifiedURL = ""
	modifiedURL, err = normalizeURL(url)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, url)
	}
	if modifiedURL != expectedGatewayURLWithPort {
		t.Fatalf("Base URL did not match expected value. Expected: %s Actual: %s", expectedGatewayURLWithPort, modifiedURL)
	}

	// Regression check: an earlier version of the gateway-path regex allowed
	// a colon anywhere in the path, which let a malformed scheme such as
	// "ftp://" be swallowed as part of a fake host+path and incorrectly
	// accepted (this used to normalize to
	// "https://ftp://wrongurlformat.com/vedsdk/" and pass validation).
	url = "ftp://wrongurlformat.com/vedsdk/"
	modifiedURL = ""
	modifiedURL, err = normalizeURL(url)
	if err == nil {
		t.Fatalf("err was not expected to be nil. url: %s", url)
	}

	// An empty path segment (a double slash) must also still be rejected.
	url = "https://gateway.company.com//vedsdk/"
	modifiedURL = ""
	modifiedURL, err = normalizeURL(url)
	if err == nil {
		t.Fatalf("err was not expected to be nil. url: %s", url)
	}
}

func Test_GetCertificateList(t *testing.T) {
	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}
	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}
	for _, count := range []int{10, 100, 101, 153, 200, 300} {
		timeStarted := time.Now()
		l, err := tpp.ListCertificates(endpoint.Filter{Limit: &count})
		if err != nil {
			t.Fatal(err)
		}
		set := make(map[string]struct{})
		for _, c := range l {
			set[c.Thumbprint] = struct{}{}
			if c.ValidTo.Before(timeStarted) {
				t.Errorf("cert %s is expired: %v", c.Thumbprint, c.ValidTo)
			}
		}
		if len(set) != count {
			t.Errorf("mismatched certificates number: wait %d, got %d for zone %s", count, len(set), ctx.TPPZone)
		}
	}
}

func Test_GetCertificateListFull(t *testing.T) {
	const certPem = `-----BEGIN CERTIFICATE-----
MIICZjCCAcegAwIBAgIIe1Dq0CjsAx8wCgYIKoZIzj0EAwQwEjEQMA4GA1UEAxMH
VGVzdCBDQTAeFw0xOTExMjAxNDU3MDBaFw0xOTExMjYxNDUwMDBaMHoxCzAJBgNV
BAYTAlVTMQ0wCwYDVQQIEwRVdGFoMRIwEAYDVQQHEwlTYWx0IExha2UxFDASBgNV
BAoTC1ZlYW5maSBJbmMuMRQwEgYDVQQLEwtJbnRlZ3JhdGlvbjEcMBoGA1UEAxMT
ZXhwaXJlZDEudmZpZGV2LmNvbTCBmzAQBgcqhkjOPQIBBgUrgQQAIwOBhgAEAWNR
bh7m40QpJAMV9DQMFQA6ZwIwQpBZp470b4pWt5Ih+64oLHMgwDTOkjv701hCYWK0
BdxNXYCpEGvnA3BahHprAaQHsDWxHygKJdtNeGW8ein7hN1CdMtm72aFp5DHI82U
jDWQHczRatUpOEdzjB+9JwYtI1BIFTVA8xvpRrQwEqwio1wwWjAMBgNVHRMBAf8E
AjAAMB0GA1UdDgQWBBSgTpxmCxUnyqB/xpXevPcQklFtxDALBgNVHQ8EBAMCBeAw
HgYDVR0RBBcwFYITZXhwaXJlZDEudmZpZGV2LmNvbTAKBggqhkjOPQQDBAOBjAAw
gYgCQgFrpA/sLEzrWumVicNJGLHFK2FhhMxOxOeC1Fk3HTJDiMfxHMe1QBP++wLp
vOjeQhOnqrPdQINzUCKMSuqxqFGbQAJCAZs3Be1Pz6eeKHNLzr7mYQ2/pWSjfun4
45nAry0Rb308mXI49fEprVJDQ0zyb3gM8Z8OA0wDyaQ+pcwloQkvOAM2
-----END CERTIFICATE-----
`
	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZoneRestricted)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}
	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}
	importReq := certificate.ImportRequest{CertificateData: certPem}
	_, err = tpp.ImportCertificate(&importReq)
	if err != nil {
		t.Fatal(err)
	}
	validList, err := tpp.ListCertificates(endpoint.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	fullList, err := tpp.ListCertificates(endpoint.Filter{WithExpired: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(validList) >= len(fullList) {
		t.Fatalf("valid certificates numbe (%v) should be less than all certificates number (%v)", len(validList), len(fullList))
	}
	req := certificate.Request{Subject: pkix.Name{CommonName: fmt.Sprintf("test%d%d.vfidev.com", time.Now().Unix(), time.Now().Nanosecond())}, KeyType: certificate.KeyTypeRSA, KeyLength: 2048}

	err = tpp.GenerateRequest(nil, &req)
	if err != nil {
		t.Fatal(err)
	}

	req.PickupID, err = tpp.RequestCertificate(&req)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second * 10) //todo: remove after fix bug VEN-54714
	validList2, err := tpp.ListCertificates(endpoint.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	fullList2, err := tpp.ListCertificates(endpoint.Filter{WithExpired: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(fullList)+1 != len(fullList2) {
		t.Fatal("list should be longer")
	}

	if len(validList)+1 != len(validList2) {
		t.Fatal("list should be longer")
	}

}

func TestEnrollWithLocation(t *testing.T) {
	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}

	tpp.verbose = true

	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}

	cn := test.RandCN()
	zoneConfig, err := tpp.ReadZoneConfiguration()
	if err != nil {
		t.Fatal(err)
	}

	workload := fmt.Sprintf("workload-%v", time.Now().Unix())

	req := certificate.Request{}
	req.Subject.CommonName = cn
	req.Location = &certificate.Location{
		Instance:   "instance",
		Workload:   workload,
		TLSAddress: "example.com:443",
	}

	err = tpp.GenerateRequest(zoneConfig, &req)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tpp.RequestCertificate(&req)
	if err != nil {
		t.Fatal(err)
	}
	req = certificate.Request{}
	req.Subject.CommonName = cn
	req.Location = &certificate.Location{
		Instance:   "instance",
		Workload:   workload,
		TLSAddress: "example.com:443",
	}

	err = tpp.GenerateRequest(zoneConfig, &req)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tpp.RequestCertificate(&req)
	if err == nil {
		t.Fatal("Should fail with devices conflict")
	}
	req = certificate.Request{}
	req.Subject.CommonName = cn
	req.Location = &certificate.Location{
		Instance:   "instance",
		Workload:   workload,
		TLSAddress: "example.com:443",
		Replace:    true,
	}

	err = tpp.GenerateRequest(zoneConfig, &req)
	if err != nil {
		t.Fatal(err)
	}

	_, err = tpp.RequestCertificate(&req)
	if err != nil {
		t.Fatal(err)
	}

	//request same certificate with different workload but without replace
	req.Location = &certificate.Location{
		Instance:   "instance",
		Workload:   workload + "-1",
		TLSAddress: "example.com:443",
		Replace:    false,
	}

	err = tpp.GenerateRequest(zoneConfig, &req)
	if err != nil {
		t.Fatal(err)
	}

	_, err = tpp.RequestCertificate(&req)
	if err != nil {
		t.Fatal(err)
	}

	//request same certificate with same workload and without replace
	req.Location = &certificate.Location{
		Instance:   "instance",
		Workload:   workload + "-1",
		TLSAddress: "example.com:443",
		Replace:    false,
	}

	err = tpp.GenerateRequest(zoneConfig, &req)
	if err != nil {
		t.Fatal(err)
	}

	_, err = tpp.RequestCertificate(&req)
	if err == nil {
		t.Fatal("There should be a error if we're trying to set same device twice in location")
	}
	expected_message := "vcert error: your data contains problems: instance"
	if !strings.Contains(err.Error(), expected_message) {
		t.Fatalf("We should exit with error message '%s' if we're trying to set same device twice in location. But we vcert exited with error: %s", expected_message, err)
	}

	//TODO: test that only instance from parameters is dissociated
	//TODO: test app info with different kind of strings ???
	//TODO: Check origin using config/read post request example:
	//{
	//   "ObjectDN":"\\VED\\Policy\\devops\\vcert\\1582237636-pgqlx.venafi.example.com",
	//   "AttributeName":"Origin"
	//}
}

func TestPrepareRequest(t *testing.T) {
	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}
	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}
	cn := test.RandCN()

	t.Run("SansProvidedForUserProvidedCSR", func(t *testing.T) {
		req := certificate.Request{
			Subject: pkix.Name{
				CommonName: cn,
			},
			KeyLength:   2048,
			DNSNames:    []string{"www." + cn},
			IPAddresses: []net.IP{[]byte{192, 168, 1, 1}},
			OmitSANs:    false,
			CsrOrigin:   certificate.UserProvidedCSR,
			Timeout:     30 * time.Second,
		}

		tppReq, err := tpp.prepareRequest(&req, tpp.zone)
		assert.NoError(t, err)
		assert.NotEmpty(t, tppReq.SubjectAltNames, "the subjectAltNames should not be empty")
		assert.Len(t, tppReq.SubjectAltNames, 2)
		assert.Contains(t, tppReq.SubjectAltNames, sanItem{2, "www." + cn})
		assert.Contains(t, tppReq.SubjectAltNames, sanItem{7, "192.168.1.1"})
	})

	t.Run("SansProvidedForUserProvidedCSR - ignored", func(t *testing.T) {
		req := certificate.Request{
			Subject: pkix.Name{
				CommonName: cn,
			},
			KeyLength: 2048,
			DNSNames:  []string{"www." + cn, cn},
			OmitSANs:  true,
			CsrOrigin: certificate.UserProvidedCSR,
			Timeout:   30 * time.Second,
		}

		tppReq, err := tpp.prepareRequest(&req, tpp.zone)

		assert.NoError(t, err)
		assert.Empty(t, tppReq.SubjectAltNames, "the subjectAltNames should be empty")
	})
}

func TestOmitSans(t *testing.T) {
	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}
	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}
	zone, err := tpp.ReadZoneConfiguration()
	if err != nil {
		t.Fatal(err)
	}
	cn := test.RandCN()

	req := certificate.Request{
		Subject: pkix.Name{
			CommonName: cn,
		},
		KeyLength: 2048,
		DNSNames:  []string{"www." + cn, cn},
		OmitSANs:  true,
		CsrOrigin: certificate.ServiceGeneratedCSR,
		Timeout:   30 * time.Second,
	}

	tppReq, err := tpp.prepareRequest(&req, tpp.zone)
	if err != nil {
		t.Fatal(err)
	}
	if len(tppReq.SubjectAltNames) > 0 {
		t.Fatal("certificate should have 0 SANs")
	}

	req = certificate.Request{
		Subject: pkix.Name{
			CommonName: cn,
		},
		KeyLength: 2048,
		DNSNames:  []string{"www." + cn, cn},
		OmitSANs:  true,
		CsrOrigin: certificate.LocalGeneratedCSR,
		Timeout:   30 * time.Second,
	}
	err = tpp.GenerateRequest(zone, &req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(req.GetCSR())
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(csr.DNSNames) > 0 {
		t.Fatal("certificate should have 0 SANs")
	}
	_, err = tpp.RequestCertificate(&req)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tpp.RetrieveCertificate(&req)
	if err != nil {
		t.Fatal(err)
	}
}

func TestSetPolicy(t *testing.T) {
	policyName := os.Getenv("TPP_PM_ROOT") + "\\" + test.RandTppPolicyName()
	ctx.CloudZone = policyName

	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}

	tpp.verbose = true

	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}

	ps := test.GetTppPolicySpecification()
	users := []string{"osstestuser"}
	ps.Users = users

	_, err = tpp.SetPolicy(policyName, ps)

	if err != nil {
		t.Fatalf("%s", err)
	}

	ps, err = tpp.GetPolicy(policyName)

	if err != nil {
		t.Fatalf("%s", err)
	}
	usersEquals := test.StringArraysContainsSameValues(ps.Users, users)
	if !usersEquals {
		t.Fatalf("The users are different, expected %+q but got %+q", users, ps.Users)
	}
}

func TestGetPolicy(t *testing.T) {
	t.Skip() //this is just for development purpose

	policyName := os.Getenv("TPP_POLICY_MANAGEMENT_SAMPLE")

	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}

	tpp.verbose = true

	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}

	specifiedPS := test.GetTppPolicySpecification()

	ps, err := tpp.GetPolicy(policyName)

	if err != nil {
		t.Fatalf("%s", err)
	}

	//validate each attribute
	//validate subject attributes

	if ps == nil {
		t.Fatalf("specified Policy wasn't found")
	}

	if ps.Policy.Domains != nil && specifiedPS.Policy.Domains != nil {
		valid := test.IsArrayStringEqual(specifiedPS.Policy.Domains, ps.Policy.Domains)
		if !valid {
			t.Fatalf("specified domains are different")
		}
	}

	//validate cert authority id.
	if specifiedPS.Policy.CertificateAuthority != nil && *(specifiedPS.Policy.CertificateAuthority) != "" {
		if ps.Policy.CertificateAuthority == nil || *(ps.Policy.CertificateAuthority) == "" {
			t.Fatalf("venafi policy doesn't have a certificate authority")
		}
		if *(ps.Policy.CertificateAuthority) != *(specifiedPS.Policy.CertificateAuthority) {
			t.Fatalf("certificate authority value doesn't match, get: %s but expected: %s", *(ps.Policy.CertificateAuthority), *(specifiedPS.Policy.CertificateAuthority))
		}
	}

	if specifiedPS.Policy.Subject.Orgs != nil {

		if ps.Policy.Subject.Orgs == nil {
			t.Fatalf("specified policy orgs are not specified")
		}

		valid := test.IsArrayStringEqual(specifiedPS.Policy.Subject.Orgs, ps.Policy.Subject.Orgs)
		if !valid {
			t.Fatalf("specified policy orgs are different")
		}

	}

	if specifiedPS.Policy.Subject.OrgUnits != nil {

		if ps.Policy.Subject.OrgUnits == nil {
			t.Fatalf("specified policy orgs units are not specified")
		}

		valid := test.IsArrayStringEqual(specifiedPS.Policy.Subject.OrgUnits, ps.Policy.Subject.OrgUnits)
		if !valid {
			t.Fatalf("specified policy orgs units are different")
		}

	}

	if specifiedPS.Policy.Subject.Localities != nil {

		if ps.Policy.Subject.Localities == nil {
			t.Fatalf("specified policy localities are not specified")
		}

		valid := test.IsArrayStringEqual(specifiedPS.Policy.Subject.Localities, ps.Policy.Subject.Localities)
		if !valid {
			t.Fatalf("specified policy localities are different")
		}

	}

	if specifiedPS.Policy.Subject.States != nil {

		if ps.Policy.Subject.States == nil {
			t.Fatalf("specified policy states are not specified")
		}

		valid := test.IsArrayStringEqual(specifiedPS.Policy.Subject.States, ps.Policy.Subject.States)
		if !valid {
			t.Fatalf("specified policy states are different")
		}

	}

	if specifiedPS.Policy.Subject.Countries != nil {

		if ps.Policy.Subject.Countries == nil {
			t.Fatalf("specified policy countries are not specified")
		}

		valid := test.IsArrayStringEqual(specifiedPS.Policy.Subject.Countries, ps.Policy.Subject.Countries)
		if !valid {
			t.Fatalf("specified policy countries are different")
		}

	}

	//validate key pair values.

	if specifiedPS.Policy.KeyPair.KeyTypes != nil {

		if ps.Policy.KeyPair.KeyTypes == nil {
			t.Fatalf("specified policy key types are not specified")
		}

		valid := test.IsArrayStringEqual(specifiedPS.Policy.KeyPair.KeyTypes, ps.Policy.KeyPair.KeyTypes)
		if !valid {
			t.Fatalf("specified policy key types are different")
		}

	}

	if specifiedPS.Policy.KeyPair.RsaKeySizes != nil {

		if ps.Policy.KeyPair.RsaKeySizes == nil {
			t.Fatalf("specified policy rsa key sizes are not specified")
		}

		valid := test.IsArrayIntEqual(specifiedPS.Policy.KeyPair.RsaKeySizes, ps.Policy.KeyPair.RsaKeySizes)
		if !valid {
			t.Fatalf("specified policy rsa key sizes are different")
		}

	}

	if specifiedPS.Policy.KeyPair.ReuseAllowed != nil {

		if ps.Policy.KeyPair.ReuseAllowed == nil {
			t.Fatalf("specified policy rsa key sizes are not specified")
		}

		if *(ps.Policy.KeyPair.ReuseAllowed) != *(specifiedPS.Policy.KeyPair.ReuseAllowed) {
			t.Fatalf("specified policy rsa key sizes are different")
		}

	}

}

func TestSetEmptyPolicy(t *testing.T) {
	policyName := os.Getenv("TPP_PM_ROOT") + "\\" + test.RandTppPolicyName()
	ctx.CloudZone = policyName

	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	specification := policy.PolicySpecification{}

	tpp.verbose = true

	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}

	_, err = tpp.SetPolicy(policyName, &specification)

	if err != nil {
		t.Fatalf("%s", err)
	}

}

func TestSetDefaultPolicyValuesAndValidate(t *testing.T) {

	specification := test.GetTppPolicySpecification()

	specification.Policy = nil
	ec := "P384"
	serGenerated := true
	specification.Default.KeyPair.EllipticCurve = &ec
	specification.Default.KeyPair.ServiceGenerated = &serGenerated
	policyName := os.Getenv("TPP_PM_ROOT") + "\\" + test.RandTppPolicyName()
	ctx.CloudZone = policyName

	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)

	tpp.verbose = true

	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}

	_, err = tpp.SetPolicy(policyName, specification)

	if err != nil {
		t.Fatalf("%s", err)
	}

	//get the created policy
	ps, err := tpp.GetPolicy(policyName)

	if err != nil {
		t.Fatalf("%s", err)
	}

	if ps.Default == nil {
		t.Fatalf("policy's defaults are nil")
	}
	localDefault := specification.Default
	remoteDefault := ps.Default

	if *(localDefault.AutoInstalled) != *(remoteDefault.AutoInstalled) {
		t.Fatalf("policy's defaults are nil")
	}
	if remoteDefault.Subject == nil {
		t.Fatalf("policy's default subject is nil")
	}
	if *(remoteDefault.Subject.Locality) != *(localDefault.Subject.Locality) {
		t.Fatalf("policy's default locality is different expected: %s but get %s", *(localDefault.Subject.Locality), *(remoteDefault.Subject.Locality))
	}

	if *(remoteDefault.Subject.Country) != *(localDefault.Subject.Country) {
		t.Fatalf("policy's default country is different expected: %s but get %s", *(localDefault.Subject.Country), *(remoteDefault.Subject.Country))
	}

	if *(remoteDefault.Subject.State) != *(localDefault.Subject.State) {
		t.Fatalf("policy's default state is different expected: %s but get %s", *(localDefault.Subject.State), *(remoteDefault.Subject.State))
	}

	if *(remoteDefault.Subject.Org) != *(localDefault.Subject.Org) {
		t.Fatalf("policy's default org is different expected: %s but get %s", *(localDefault.Subject.Org), *(remoteDefault.Subject.Org))
	}

	valid := test.IsArrayStringEqual(remoteDefault.Subject.OrgUnits, localDefault.Subject.OrgUnits)
	if !valid {
		t.Fatalf("policy's default orgUnits are different")
	}

	if remoteDefault.KeyPair == nil {
		t.Fatalf("policy's default keyPair is nil")
	}

	if *(remoteDefault.KeyPair.KeyType) != *(localDefault.KeyPair.KeyType) {
		t.Fatalf("policy's default keyType is different expected: %s but get %s", *(localDefault.KeyPair.KeyType), *(remoteDefault.KeyPair.KeyType))
	}

	if remoteDefault.KeyPair.EllipticCurve != nil && localDefault.KeyPair.EllipticCurve != nil && *(remoteDefault.KeyPair.EllipticCurve) != *(localDefault.KeyPair.EllipticCurve) {
		t.Fatalf("policy's default ellipticCurve is different expected: %s but get %s", *(localDefault.KeyPair.EllipticCurve), *(remoteDefault.KeyPair.EllipticCurve))
	}

	if *(remoteDefault.KeyPair.ServiceGenerated) != *(localDefault.KeyPair.ServiceGenerated) {
		t.Fatalf("policy's default serviceGenerated is different expected: %s but get %s", strconv.FormatBool(*(localDefault.KeyPair.ServiceGenerated)), strconv.FormatBool(*(remoteDefault.KeyPair.ServiceGenerated)))
	}

	if *(remoteDefault.KeyPair.RsaKeySize) != *(localDefault.KeyPair.RsaKeySize) {
		t.Fatalf("policy's default RsaKeySize is different expected: %s but get %s", strconv.Itoa(*(localDefault.KeyPair.RsaKeySize)), strconv.Itoa(*(remoteDefault.KeyPair.RsaKeySize)))
	}

}

func TestSetPolicyValuesAndValidate(t *testing.T) {
	t.Skip("VC-55800: write-then-read roundtrip loses KeyAlgorithm lock in TPP 26.1; likely triggered by contradictory locked EllipticCurve write when KeyAlgorithm=RSA in the test fixture")
	specification := test.GetTppPolicySpecification()

	specification.Default = nil

	policyName := os.Getenv("TPP_PM_ROOT") + "\\" + test.RandTppPolicyName()
	ctx.CloudZone = policyName

	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)

	tpp.verbose = true

	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}

	_, err = tpp.SetPolicy(policyName, specification)

	if err != nil {
		t.Fatalf("%s", err)
	}

	//get the created policy
	ps, err := tpp.GetPolicy(policyName)

	if err != nil {
		t.Fatalf("%s", err)
	}

	if ps.Policy == nil {
		t.Fatalf("policy is nil")
	}
	localPolicy := specification.Policy
	remotePolicy := ps.Policy

	if *(localPolicy.AutoInstalled) != *(remotePolicy.AutoInstalled) {
		t.Fatalf("policy are nil")
	}
	if remotePolicy.Subject == nil {
		t.Fatalf("policy's subject is nil")
	}

	valid := test.IsArrayStringEqual(remotePolicy.Subject.Localities, localPolicy.Subject.Localities)
	if !valid {
		t.Fatalf("policy's localities are different expected: %+q but get  %+q ", localPolicy.Subject.Localities, remotePolicy.Subject.Localities)
	}

	valid = test.IsArrayStringEqual(remotePolicy.Subject.Countries, localPolicy.Subject.Countries)
	if !valid {
		t.Fatalf("policy's countries are different expected: %+q but get  %+q", localPolicy.Subject.Countries, remotePolicy.Subject.Countries)
	}

	valid = test.IsArrayStringEqual(remotePolicy.Subject.States, localPolicy.Subject.States)
	if !valid {
		t.Fatalf("policy's states are different expected: %+q but get  %+q", localPolicy.Subject.States, remotePolicy.Subject.States)
	}

	valid = test.IsArrayStringEqual(remotePolicy.Subject.Orgs, localPolicy.Subject.Orgs)
	if !valid {
		t.Fatalf("policy's org are different expected: %+q but get  %+q", localPolicy.Subject.Orgs, remotePolicy.Subject.Orgs)
	}

	valid = test.IsArrayStringEqual(remotePolicy.Subject.OrgUnits, localPolicy.Subject.OrgUnits)
	if !valid {
		t.Fatalf("policy's org units are different expected: %+q but get  %+q", localPolicy.Subject.OrgUnits, remotePolicy.Subject.OrgUnits)
	}

	if remotePolicy.KeyPair == nil {
		t.Fatalf("policy's keyPair is nil")
	}

	valid = test.IsArrayStringEqual(remotePolicy.KeyPair.KeyTypes, localPolicy.KeyPair.KeyTypes)
	if !valid {
		t.Fatalf("policy's keyTypes are different expected: %+q but get  %+q", localPolicy.KeyPair.KeyTypes, remotePolicy.KeyPair.KeyTypes)
	}

	if *(remotePolicy.KeyPair.ServiceGenerated) != *(localPolicy.KeyPair.ServiceGenerated) {
		t.Fatalf("policy's serviceGenerated is different expected: %s but get %s", strconv.FormatBool(*(localPolicy.KeyPair.ServiceGenerated)), strconv.FormatBool(*(remotePolicy.KeyPair.ServiceGenerated)))
	}

	valid = test.IsArrayIntEqual(remotePolicy.KeyPair.RsaKeySizes, localPolicy.KeyPair.RsaKeySizes)
	if !valid {
		t.Fatalf("policy's RsaKeySizes are different expected:  %v but get  %v", localPolicy.KeyPair.RsaKeySizes, remotePolicy.KeyPair.RsaKeySizes)
	}

}

func TestCreateSshCertServiceGeneratedKP(t *testing.T) {

	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	duration := 4

	tpp.verbose = true

	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}

	var req = &certificate.SshCertRequest{}

	req.KeyId = test.RandSshKeyId()
	req.ValidityPeriod = fmt.Sprint(duration, "h")
	req.Template = os.Getenv("TPP_SSH_CA")
	req.SourceAddresses = []string{"test.com"}

	respData, err := tpp.RequestSSHCertificate(req)

	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	retReq := &certificate.SshCertRequest{
		PickupID:                  respData.DN,
		IncludeCertificateDetails: true,
		Timeout:                   time.Duration(10) * time.Second,
	}

	resp, err := tpp.RetrieveSSHCertificate(retReq)

	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	if resp.PrivateKeyData == "" {
		t.Error("Private key data is empty")
	}

	if resp.PublicKeyData == "" {
		t.Error("Public key data is empty")
	}

	if resp.CertificateData == "" {
		t.Error("Certificate key data is empty")
	}

	validFrom := util.ConvertSecondsToTime(resp.CertificateDetails.ValidFrom)
	validTo := util.ConvertSecondsToTime(resp.CertificateDetails.ValidTo)

	durationFromCert := validTo.Sub(validFrom)

	hours := durationFromCert.Hours()
	intHours := int(hours)
	if intHours != duration {
		t.Errorf("certificate duration is different, expected: %v but got %v", duration, intHours)
	}
}

func TestCreateSshCertLocalGeneratedKP(t *testing.T) {

	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)

	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	duration := 4

	tpp.verbose = true

	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}

	var req = &certificate.SshCertRequest{}
	req.KeyId = test.RandSshKeyId()

	priv, pub, err := util.GenerateSshKeyPair(3072, "", req.KeyId)

	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	if priv == nil {
		t.Fatalf("generated private key is nil")
	}

	if pub == nil {
		t.Fatalf("generated public key is nil")
	}

	req.ValidityPeriod = fmt.Sprint(duration, "h")
	req.Template = os.Getenv("TPP_SSH_CA")
	req.SourceAddresses = []string{"test.com"}

	sPubKey := string(pub)

	req.PublicKeyData = sPubKey

	respData, err := tpp.RequestSSHCertificate(req)

	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	retReq := &certificate.SshCertRequest{
		PickupID:                  respData.DN,
		IncludeCertificateDetails: true,
		Timeout:                   time.Duration(10) * time.Second,
	}

	resp, err := tpp.RetrieveSSHCertificate(retReq)

	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	if resp.PrivateKeyData != "" {
		t.Error("Private key data is not empty")
	}

	if resp.PublicKeyData == "" {
		t.Error("Public key data is empty")
	}

	if resp.PublicKeyData != req.PublicKeyData {
		t.Error("expected public key data is different")
	}

	if resp.CertificateData == "" {
		t.Error("Certificate key data is empty")
	}

	validFrom := util.ConvertSecondsToTime(resp.CertificateDetails.ValidFrom)
	validTo := util.ConvertSecondsToTime(resp.CertificateDetails.ValidTo)

	durationFromCert := validTo.Sub(validFrom)

	hours := durationFromCert.Hours()
	intHours := int(hours)
	if intHours != duration {
		t.Errorf("certificate duration is different, expected: %v but got %v", duration, intHours)
	}
}

func TestCreateSshCertProvidedPubKey(t *testing.T) {
	t.Skip("skipping this test since a fresh generated ssh public key is required")

	var fileContent []byte

	absPath, err := filepath.Abs("../../../test-files/open-source-ssh-cert-test.pub")

	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	fileContent, err = ioutil.ReadFile(absPath)
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	content := string(fileContent)

	if content == "" {
		t.Fatal("public key is empty")
	}

	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)

	duration := 4

	tpp.verbose = true

	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}

	var req = &certificate.SshCertRequest{}

	req.KeyId = test.RandSshKeyId()
	req.ValidityPeriod = fmt.Sprint(duration, "h")
	req.Template = os.Getenv("TPP_SSH_CA")
	req.PublicKeyData = content
	req.SourceAddresses = []string{"test.com"}

	respData, err := tpp.RequestSSHCertificate(req)

	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	retReq := &certificate.SshCertRequest{
		PickupID:                  respData.DN,
		IncludeCertificateDetails: true,
		Timeout:                   time.Duration(10) * time.Second,
	}

	resp, err := tpp.RetrieveSSHCertificate(retReq)

	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	if resp.CertificateData == "" {
		t.Error("Certificate key data is empty")
	}

	validFrom := util.ConvertSecondsToTime(resp.CertificateDetails.ValidFrom)
	validTo := util.ConvertSecondsToTime(resp.CertificateDetails.ValidTo)

	durationFromCert := validTo.Sub(validFrom)

	hours := durationFromCert.Hours()
	intHours := int(hours)
	if intHours != duration {
		t.Errorf("certificate duration is different, expected: %v but got %v", duration, intHours)
	}
}

func TestSshGetConfig(t *testing.T) {

	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)

	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	tpp.verbose = true

	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}

	var req = &certificate.SshCaTemplateRequest{}
	req.Template = os.Getenv("TPP_SSH_CA")

	data, err := tpp.RetrieveSshConfig(req)

	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	if data.CaPublicKey == "" {
		t.Fatalf("CA public key is empty")
	}

	if len(data.Principals) == 0 {
		t.Fatalf("principals are empty  ")
	}

}

func TestGetCertificateMetaData(t *testing.T) {
	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}

	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}
	config, err := tpp.ReadZoneConfiguration()
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	cn := test.RandCN()
	req := &certificate.Request{}
	req.Subject.CommonName = cn
	req.Subject.Organization = []string{"Venafi, Inc."}
	req.Subject.OrganizationalUnit = []string{"Automated Tests"}
	req.Subject.Locality = []string{"Las Vegas"}
	req.Subject.Province = []string{"Nevada"}
	req.Subject.Country = []string{"US"}

	err = tpp.GenerateRequest(config, req)
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	t.Logf("getPolicyDN(ctx.TPPZone) = %s", getPolicyDN(ctx.TPPZone))
	dn, err := tpp.RequestCertificate(req)
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	metaData, err := tpp.RetrieveCertificateMetaData(dn)

	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}

	if metaData == nil {
		t.Fatal("meta data is nil")
	}
}

// TODO: Expand unit tests to cover more cases
func TestSearchValidCertificate(t *testing.T) {
	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}

	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}

	cn := "one.vfidev.com"
	sans := &certificate.Sans{DNS: []string{cn, "two.vfidev.com"}}
	// should find certificate with 2030 expiration date
	zone := "Open Source\\vcert\\Search Certificate"
	// should not find any certificate
	// zone := "Open Source\\vcert\\Search Certificate\\Subpolicy"

	// use time.Duration instead of integer
	day := 24 * time.Hour
	certMinTimeLeft := 3 * day

	certificate, err := tpp.SearchCertificate(zone, cn, sans, certMinTimeLeft)
	if err != nil {
		t.Fatalf("%v", err)
	}

	if certificate == nil {
		t.Fatal("Should have found a certificate")
	}

	fmt.Printf("%v\n", util.GetJsonAsString(*certificate))
}

func TestWriteLog(t *testing.T) {
	tpp, err := getTestConnector(ctx.TPPurl, ctx.TPPZone)
	if err != nil {
		t.Fatalf("err is not nil, err: %s url: %s", err, expectedURL)
	}

	if tpp.apiKey == "" {
		err = tpp.Authenticate(&endpoint.Authentication{AccessToken: ctx.TPPaccessToken})
		if err != nil {
			t.Fatalf("err is not nil, err: %s", err)
		}
	}

	hostname, err := os.Hostname()
	if err != nil {
		hostname = "unknown"
	}

	logReq := endpoint.LogRequest{
		LogID:     "26808595",
		Text1:     hostname,
		Component: getPolicyDN(ctx.TPPZone),
	}

	err = tpp.WriteLog(&logReq)
	if err != nil {
		t.Fatalf("err is not nil, err: %s", err)
	}
}

func Test_getIdentity(t *testing.T) {
	tests := []struct {
		name string

		givenFilter  string
		mockReturns  []IdentityEntry
		wantFullName string
		wantErr      string
	}{
		{
			name:        "no identities",
			givenFilter: "jsmith",
			mockReturns: []IdentityEntry{},
			wantErr:     "no identity found for 'jsmith'",
		}, {
			name:        "exact username found",
			givenFilter: "foo",
			mockReturns: []IdentityEntry{{
				FullName:          "\\VED\\Identity\\foo",
				Name:              "foo",
				Prefix:            "local",
				PrefixedName:      "local:foo",
				PrefixedUniversal: "local:{e1c6ceb2-b494-59e4-a31b-1c387488365d}",
				Type:              1,
				Universal:         "{e1c6ceb2-b494-59e4-a31b-1c387488365d}",
			}},
			wantFullName: "\\VED\\Identity\\foo",
		}, {
			name:        "mismatch with a longer username",
			givenFilter: "foo",
			mockReturns: []IdentityEntry{{
				FullName:          "\\VED\\Identity\\foobar",
				Name:              "foobar", // "longer" username.
				Prefix:            "local",
				PrefixedName:      "local:foobar",
				PrefixedUniversal: "local:{c1f0ac9a-c9da-55a7-963a-fd6445af8307}",
				Type:              1,
				Universal:         "{c1f0ac9a-c9da-55a7-963a-fd6445af8307}",
			}},
			wantErr: "it was not possible to find the user foo",
		}, {
			name: "finds the first exact username match: exact match in 2nd position",
			// In this example, we reproduce the case where the AD has
			// `jsmithson`, and there is a local `jsmith` (the AD identity
			// provider was given permission to access the local identities).
			// The response comes from a real-world TPP instance.
			givenFilter: "jsmith",
			mockReturns: []IdentityEntry{{
				FullName:          "CN=jsmithson,CN=Users,DC=domain,DC=local",
				Name:              "jsmithson",
				Prefix:            "LDAP+AD",
				PrefixedName:      "LDAP+AD:jsmithson",
				PrefixedUniversal: "LDAP+AD:6ef23fe2-0728-4930-87a8-e1513d7087e4",
				Type:              1,
				Universal:         "6ef23fe2-0728-4930-87a8-e1513d7087e4",
			}, {
				// This is the identity that is expected to be returned.
				FullName:          "\\VED\\Identity\\jsmith",
				Name:              "jsmith",
				Prefix:            "local",
				PrefixedName:      "local:jsmith",
				PrefixedUniversal: "local:{46cdaf34-0d13-4f8f-8c75-4c8df24783d7}",
				Type:              1,
				Universal:         "{46cdaf34-0d13-4f8f-8c75-4c8df24783d7}",
			}},
			wantFullName: "\\VED\\Identity\\jsmith",
		}, {
			name: "finds the first exact username match: exact match in 1st position",
			// Same, except that the correct match is first.
			givenFilter: "jsmith",
			mockReturns: []IdentityEntry{{
				// This is the identity that is expected to be returned.
				FullName:          "CN=jsmith,CN=Users,DC=domain,DC=local",
				Name:              "jsmith",
				Prefix:            "LDAP+AD",
				PrefixedName:      "LDAP+AD:jsmith",
				PrefixedUniversal: "LDAP+AD:7ce696fa-593f-5b1f-af55-cdeb6a4fec04",
				Type:              1,
				Universal:         "7ce696fa-593f-5b1f-af55-cdeb6a4fec04",
			}, {
				FullName:          "\\VED\\Identity\\jsmithson",
				Name:              "jsmithson",
				Prefix:            "local",
				PrefixedName:      "local:jsmithson",
				PrefixedUniversal: "local:{a787a2fe-91f7-5715-80ff-cb3922fdb188}",
				Type:              1,
				Universal:         "{a787a2fe-91f7-5715-80ff-cb3922fdb188}",
			}},
			wantFullName: "CN=jsmith,CN=Users,DC=domain,DC=local",
		}, {
			name: "finds the first exact username match: exact match in 3rd position",
			// Same, but with the maximum number of identities that can be
			// returned with Limit=2. There are 4 items are returned the limit
			// applies to each identity provider separately. This response comes
			// from a real-world TPP instance.
			givenFilter: "jsmith",
			mockReturns: []IdentityEntry{{
				FullName:          "CN=jsmithers,CN=Users,DC=domain,DC=local",
				Name:              "jsmithers",
				Prefix:            "LDAP+AD",
				PrefixedName:      "LDAP+AD:jsmithers",
				PrefixedUniversal: "LDAP+AD:6ef23fe2-0728-4930-87a8-e1513d7087e4",
				Type:              1,
				Universal:         "6ef23fe2-0728-4930-87a8-e1513d7087e4",
			}, {
				FullName:          "CN=jsmithson,CN=Users,DC=domain,DC=local",
				Name:              "jsmithson",
				Prefix:            "LDAP+AD",
				PrefixedName:      "LDAP+AD:jsmithson",
				PrefixedUniversal: "LDAP+AD:6ef23fe2-0728-4930-87a8-e1513d7087e4",
				Type:              1,
				Universal:         "6ef23fe2-0728-4930-87a8-e1513d7087e4",
			}, {
				// This is the identity that is expected to be returned.
				FullName:          "\\VED\\Identity\\jsmith",
				Name:              "jsmith",
				Prefix:            "local",
				PrefixedName:      "local:jsmith",
				PrefixedUniversal: "local:{46cdaf34-0d13-4f8f-8c75-4c8df24783d7}",
				Type:              1,
				Universal:         "{46cdaf34-0d13-4f8f-8c75-4c8df24783d7}",
			}, {
				FullName:          "\\VED\\Identity\\jsmithson",
				Name:              "jsmithson",
				Prefix:            "local",
				PrefixedName:      "local:jsmithson",
				PrefixedUniversal: "local:{a89b8519-6fd7-4f88-9de8-3013f87c4fd7}",
				Type:              1,
				Universal:         "{a89b8519-6fd7-4f88-9de8-3013f87c4fd7}",
			}},
			wantFullName: "\\VED\\Identity\\jsmith",
		}, {
			name:        "email not found",
			givenFilter: "jsmithson@venafi.com",
			mockReturns: []IdentityEntry{},
			wantErr:     "no identity found for 'jsmithson@venafi.com'",
		}, {
			name:        "email exists once",
			givenFilter: "jsmithson@venafi.com",
			mockReturns: []IdentityEntry{{
				FullName:          "CN=jsmithson,CN=Users,DC=domain,DC=local",
				Name:              "jsmithson",
				Prefix:            "LDAP+AD",
				PrefixedName:      "LDAP+AD:jsmithson",
				PrefixedUniversal: "LDAP+AD:6ef23fe2-0728-4930-87a8-e1513d7087e4",
				Type:              1,
				Universal:         "6ef23fe2-0728-4930-87a8-e1513d7087e4",
			}},
			wantFullName: "CN=jsmithson,CN=Users,DC=domain,DC=local",
		}, {
			name:        "email exists in multiple identities, returns first found",
			givenFilter: "jsmithson@venafi.com",
			mockReturns: []IdentityEntry{{
				FullName:          "CN=jsmithson,CN=Users,DC=domain,DC=local",
				Name:              "jsmithson",
				Prefix:            "LDAP+AD",
				PrefixedName:      "LDAP+AD:jsmithson",
				PrefixedUniversal: "LDAP+AD:6ef23fe2-0728-4930-87a8-e1513d7087e4",
				Type:              1,
				Universal:         "6ef23fe2-0728-4930-87a8-e1513d7087e4",
			}, {
				FullName:          "CN=jsmithson-admin,CN=Users,DC=domain,DC=local",
				Name:              "jsmithson-admin",
				Prefix:            "LDAP+AD",
				PrefixedName:      "LDAP+AD:jsmithson-admin",
				PrefixedUniversal: "LDAP+AD:73696245-c1f6-5ef7-bf13-90144c2bc06c",
				Type:              1,
				Universal:         "73696245-c1f6-5ef7-bf13-90144c2bc06c",
			}},
			wantFullName: "CN=jsmithson,CN=Users,DC=domain,DC=local",
		},
	}

	serverWith := func(t *testing.T, mockReturns []IdentityEntry) (_ *httptest.Server, ca *x509.CertPool) {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			require.Equal(t, "/vedsdk/Identity/Browse", r.URL.Path)
			bytes, err := io.ReadAll(r.Body)
			require.NoError(t, err)
			req := BrowseIdentitiesRequest{}
			err = json.Unmarshal(bytes, &req)
			require.NoError(t, err)
			bytes, err = json.Marshal(BrowseIdentitiesResponse{Identities: mockReturns})
			require.NoError(t, err)
			w.Write(bytes)
		}))
		t.Cleanup(server.Close)
		ca = x509.NewCertPool()
		ca.AddCert(server.Certificate())
		return server, ca
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {

			server, ca := serverWith(t, tt.mockReturns)
			tpp, err := NewConnector(server.URL, `\VED\Policy\Test`, true, ca)
			require.NoError(t, err)

			got, gotErr := tpp.getIdentity(tt.givenFilter)
			if tt.wantErr != "" {
				require.EqualError(t, gotErr, tt.wantErr)
				return
			}

			require.NoError(t, gotErr)
			require.Equal(t, tt.wantFullName, got.FullName)
		})
	}
}

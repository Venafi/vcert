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
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNormalizeURLGatewayPaths(t *testing.T) {
	valid := []struct{ in, want string }{
		{"https://cmsh.company.com/vedsdk/", "https://cmsh.company.com/"},
		{"cmsh.company.com", "https://cmsh.company.com/"},
		{"http://CMSH.Company.com/VedSDK", "https://cmsh.company.com/"},
		{"https://gw.example.com/CMSH/Prod/vedsdk/", "https://gw.example.com/CMSH/Prod/"},
		{"https://GW.example.com/CMSH/Prod/VedSDK", "https://gw.example.com/CMSH/Prod/"},
		{"https://gw.example.com:8443/Mixed_Case-1.2/vedsdk/", "https://gw.example.com:8443/Mixed_Case-1.2/"},
		{"gw.example.com/Prefix", "https://gw.example.com/Prefix/"},
	}
	for _, tc := range valid {
		got, err := normalizeURL(tc.in)
		require.NoError(t, err, tc.in)
		assert.Equal(t, tc.want, got, tc.in) // exact comparison: path case must survive
	}

	invalid := []string{
		"ftp://wrongurlformat.com/vedsdk/",
		"https://gw.example.com//vedsdk/",
		"https://gw.example.com/a//b/vedsdk/",
		"https://gw.example.com/a b/vedsdk/",
		"https://gw.example.com/a?x=1/vedsdk/",
		"https://:8443/vedsdk/",
		"",
	}
	for _, in := range invalid {
		_, err := normalizeURL(in)
		assert.Error(t, err, in)
	}
}

func TestSetCustomHeaders(t *testing.T) {
	tests := []struct {
		name    string
		headers map[string]string
		wantErr string
	}{
		{name: "nil is allowed", headers: nil},
		{name: "gateway key", headers: map[string]string{"X-API-Key-Contoso": "abc"}},
		{name: "value with comma and colon", headers: map[string]string{"Accept": "a, b", "X-Url": "https://x:1"}},
		{name: "authorization", headers: map[string]string{"authorization": "x"}, wantErr: "managed by vcert"},
		{name: "api key", headers: map[string]string{"X-VENAFI-API-KEY": "x"}, wantErr: "managed by vcert"},
		{name: "content type", headers: map[string]string{"Content-Type": "text/plain"}, wantErr: "managed by vcert"},
		{name: "user agent", headers: map[string]string{"User-Agent": "x"}, wantErr: "Config.UserAgent"},
		{name: "host", headers: map[string]string{"Host": "other"}, wantErr: "managed by vcert"},
		{name: "duplicate differing in case", headers: map[string]string{"X-A": "1", "x-a": "2"}, wantErr: "more than once"},
		{name: "empty name", headers: map[string]string{"": "1"}, wantErr: "invalid custom header name"},
		{name: "space in name", headers: map[string]string{"X A": "1"}, wantErr: "invalid custom header name"},
		{name: "newline in value", headers: map[string]string{"X-A": "1\r\nX-B: 2"}, wantErr: "control characters"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := &Connector{}
			err := c.SetCustomHeaders(tc.headers)
			if tc.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErr)
				assert.Nil(t, c.customHeaders, "nothing must be stored on error")
				return
			}
			assert.NoError(t, err)
		})
	}
}

// The configured headers must reach the server on every request, next to (not instead of) the
// connector's own headers, and the gateway path prefix must be preserved exactly.
func TestCustomHeadersReachRequests(t *testing.T) {
	var mu sync.Mutex
	var seen []*http.Request
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c, err := NewConnector(srv.URL+"/CMSH/Prod/vedsdk/", "", false, nil)
	require.NoError(t, err)
	c.client = srv.Client()
	c.accessToken = "the-token"
	require.NoError(t, c.SetCustomHeaders(map[string]string{
		"x-api-key-contoso": "key,with,commas",
		"Accept":            "application/json, text/plain",
	}))

	for _, method := range []string{"GET", "POST"} {
		_, _, _, err = c.request(method, urlResourceAuthorizeVerify, map[string]string{"a": "b"})
		require.NoError(t, err)
	}

	require.Len(t, seen, 2)
	for _, r := range seen {
		assert.Equal(t, "/CMSH/Prod/"+string(urlResourceAuthorizeVerify), r.URL.Path)
		assert.Equal(t, "key,with,commas", r.Header.Get("X-Api-Key-Contoso"))
		assert.Equal(t, "application/json, text/plain", r.Header.Get("Accept"))
		assert.Equal(t, "Bearer the-token", r.Header.Get("Authorization"))
		assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
	}
}

func TestNoCustomHeadersByDefault(t *testing.T) {
	var got http.Header
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c, err := NewConnector(srv.URL+"/vedsdk/", "", false, nil)
	require.NoError(t, err)
	c.client = srv.Client()
	_, _, _, err = c.request("GET", urlResourceAuthorizeVerify, nil)
	require.NoError(t, err)
	assert.Empty(t, got.Get("X-Api-Key-Contoso"))
}

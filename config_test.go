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

package vcert

import (
	"github.com/Venafi/vcert/v5/pkg/endpoint"
	"io/ioutil"
	"os"
	"testing"
)

const validTestModeConfig = `
test_mode = true`

const invalidTestModeConfig = `
test_mode = false`

const validTPPConfigDeprecated = `# all fine here
tpp_url = https://ha-tpp1.example.com:5008/vedsdk
tpp_user = admin
tpp_password = xxx
tpp_zone = devops\vcert`

const validTPPConfig = `# all fine here
url = https://ha-tpp1.example.com:5008/vedsdk
access_token = ns1dofUPmsdxTLQS2hM1gQ==
tpp_zone = devops\vcert`

const emptyConfig = ``

const invalidTPPConfig = `# cloud zone cannot be used in TPP section
url = https://ha-tpp1.example.com:5008/vedsdk
access_token = ns1dofUPmsdxTLQS2hM1gQ==
tpp_zone = devops\vcert
cloud_zone = Default`

const invalidTPPConfig2 = `# missing password
url = https://ha-tpp1.example.com:5008/vedsdk
tpp_user = admin
#tpp_password = xxx
tpp_zone = devops\vcert`

const invalidTPPConfig3 = `# trust bundle cannot be loaded
url = https://ha-tpp1.example.com:5008/vedsdk
access_token = ns1dofUPmsdxTLQS2hM1gQ==
tpp_zone = devops\vcert
trust_bundle = ~/.vcert/file.does-not-exist`

const validCloudConfig = `
url = https://api.dev12.qa.venafi.io/v1
cloud_apikey = xxxxxxxx-b256-4c43-a4d4-15372ce2d548
cloud_zone = Default`

const validCloudConfig2 = `
cloud_apikey = xxxxxxxx-b256-4c43-a4d4-15372ce2d548`

const invalidCloudConfig = `# tpp user is illegal
url = https://api.dev12.qa.venafi.io/v1
cloud_apikey = xxxxxxxx-b256-4c43-a4d4-15372ce2d548
tpp_user = admin
cloud_zone = Default`

const validNgtsConfig1 = `
url = https://xyz.api.sase.paloaltonetworks.com/ngts
ngts_token_url = https://xyz.test.appsvc.paloaltonetworks.com/auth/v1/test2/access_token
ngts_scope = tsg_id:0123456789
ngts_client_id = test_client_id
ngts_client_secret = 1234d146-0ccc-11b2-001b-a111aa11a11a
ngts_zone = vcert
`

const validNgtsConfig2 = `
url = https://xyz.api.sase.paloaltonetworks.com/ngts
ngts_access_token = test_access_token
ngts_zone = vcert
`

const validNgtsConfigWithWorkspace = `
url = https://xyz.api.sase.paloaltonetworks.com/ngts
ngts_access_token = test_access_token
ngts_zone = vcert
workspace = 1234567890
`

// unknown key in an NGTS section
const invalidNgtsConfigUnknownKey = `
url = https://xyz.api.sase.paloaltonetworks.com/ngts
ngts_access_token = test_access_token
ngts_zone = vcert
ngts_not_a_real_key = nope
`

// the workspace key is platform-neutral by name, but only platforms that
// actually support workspaces accept it
const invalidTPPConfigWithWorkspace = `
url = https://ha-tpp1.example.com:5008/vedsdk
access_token = ns1dofUPmsdxTLQS2hM1gQ==
tpp_zone = devops\vcert
workspace = 1234567890
`

// no token url
const invalidNgtsConfig = `
url = https://xyz.api.sase.paloaltonetworks.com/ngts
ngts_scope = tsg_id:0123456789
ngts_client_id = test_client_id
ngts_client_secret = 1234d146-0ccc-11b2-001b-a111aa11a11a
ngts_zone = vcert
`

// no access token and client id
const invalidNgtsConfig2 = `
url = https://xyz.api.sase.paloaltonetworks.com/ngts
ngts_scope = tsg_id:0123456789
ngts_client_secret = 1234d146-0ccc-11b2-001b-a111aa11a11a
ngts_zone = vcert
`

// no access token and client secret
const invalidNgtsConfig3 = `
url = https://xyz.api.sase.paloaltonetworks.com/ngts
ngts_scope = tsg_id:0123456789
ngts_client_id = test_client_id
ngts_zone = vcert
`

func TestLoadFromFile(t *testing.T) {
	var cases = []struct {
		valid   bool
		content string
	}{
		{true, validTestModeConfig},
		{true, validTPPConfig},
		{true, validTPPConfigDeprecated},
		{true, validCloudConfig},
		{true, validCloudConfig},
		{true, validCloudConfig2},
		{false, emptyConfig},
		{false, invalidTestModeConfig},
		{false, invalidTPPConfig},
		{false, invalidTPPConfig2},
		{false, invalidTPPConfig3},
		{false, invalidCloudConfig},
		{true, validNgtsConfig1},
		{true, validNgtsConfig2},
		{false, invalidNgtsConfig},
		{false, invalidNgtsConfig2},
		{false, invalidNgtsConfig3},
		{true, validNgtsConfigWithWorkspace},
		{false, invalidNgtsConfigUnknownKey},
		{false, invalidTPPConfigWithWorkspace},
	}
	for _, test_case := range cases {
		tmpfile, err := ioutil.TempFile("", "")
		if err != nil {
			t.Fatal(err)
		}
		defer os.Remove(tmpfile.Name())

		err = ioutil.WriteFile(tmpfile.Name(), []byte(test_case.content), 0644)
		if err != nil {
			t.Fatal(err)
		}

		_, err = LoadConfigFromFile(tmpfile.Name(), "")
		if test_case.valid {
			if err != nil {
				t.Logf("config: %s", test_case.content)
				t.Fatal(err)
			}
		} else {
			if err == nil {
				t.Fatalf("it should fail to load config: \n%s", test_case.content)
			}
		}
	}
}

func TestLoadNgtsWorkspaceFromFile(t *testing.T) {
	tmpfile, err := os.CreateTemp("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmpfile.Name())

	if err = os.WriteFile(tmpfile.Name(), []byte(validNgtsConfigWithWorkspace), 0600); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadConfigFromFile(tmpfile.Name(), "")
	if err != nil {
		t.Fatal(err)
	}

	if cfg.Workspace != "1234567890" {
		t.Fatalf("expected workspace to be %q, got %q", "1234567890", cfg.Workspace)
	}
}

func loadConfigFromString(t *testing.T, content string) (Config, error) {
	t.Helper()
	tmpfile, err := os.CreateTemp("", "*.ini")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmpfile.Name())
	if err = os.WriteFile(tmpfile.Name(), []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return LoadConfigFromFile(tmpfile.Name(), "")
}

func TestLoadTPPCustomHeadersFromFile(t *testing.T) {
	cfg, err := loadConfigFromString(t, `
url = https://gw.example.com/CMSH/Prod/vedsdk/
access_token = tok
header_X-API-Key-Contoso = abc,def
header_X-Url = https://host:8443/x?a=b
header_X-Quoted = "quoted, value"
header_X-Backtick = `+"`back;tick # hash`"+`
header_X_Underscore = u
`)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"X-API-Key-Contoso": "abc,def", // commas are kept
		"X-Url":             "https://host:8443/x?a=b",
		"X-Quoted":          "quoted, value",    // surrounding double quotes are stripped
		"X-Backtick":        "back;tick # hash", // only backticks protect ; and #
		"X_Underscore":      "u",
	}
	if len(cfg.CustomHeaders) != len(want) {
		t.Fatalf("expected %v, got %v", want, cfg.CustomHeaders)
	}
	for k, v := range want {
		if cfg.CustomHeaders[k] != v {
			t.Errorf("header %q: expected %q, got %q", k, v, cfg.CustomHeaders[k])
		}
	}
	if cfg.ConnectorType != endpoint.ConnectorTypeTPP {
		t.Errorf("expected TPP connector, got %v", cfg.ConnectorType)
	}
}

func TestLoadTPPWithoutCustomHeadersFromFile(t *testing.T) {
	cfg, err := loadConfigFromString(t, "url = https://tpp.example.com\naccess_token = tok\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CustomHeaders != nil {
		t.Fatalf("expected no custom headers, got %v", cfg.CustomHeaders)
	}
}

// An unquoted ; or # starts an INI comment (standard INI behaviour), so the value is cut there.
// Double quotes do not help; only backticks do (see TestLoadTPPCustomHeadersFromFile). This test documents
// why the docs tell users to wrap such values in backticks.
func TestLoadTPPCustomHeaderUnquotedCommentChars(t *testing.T) {
	cfg, err := loadConfigFromString(t, "url = https://tpp.example.com\naccess_token = tok\nheader_X-A = abc;def\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CustomHeaders["X-A"] != "abc" {
		t.Fatalf("expected the unquoted value to be cut at the comment character, got %q", cfg.CustomHeaders["X-A"])
	}
}

func TestLoadCustomHeadersFromFileInvalid(t *testing.T) {
	cases := map[string]string{
		"empty header name":       "url = https://tpp.example.com\naccess_token = tok\nheader_ = x\n",
		"cloud section":           "cloud_apikey = key\nheader_X-A = x\n",
		"firefly section":         "url = https://ff.example.com\noauth_access_token = t\nheader_X-A = x\n",
		"ngts section":            "url = https://ngts.example.com\nngts_access_token = t\nheader_X-A = x\n",
		"header-like but unknown": "url = https://tpp.example.com\naccess_token = tok\nheaders = x\n",
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := loadConfigFromString(t, content); err == nil {
				t.Fatalf("expected an error for:\n%s", content)
			}
		})
	}
}

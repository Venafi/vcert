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

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli/v2"

	"github.com/Venafi/vcert/v5"
)

func TestParseCustomHeaders(t *testing.T) {
	got, err := parseCustomHeaders([]string{
		"X-API-Key-Contoso: abc",
		"  Accept :  a, b  ",
		"X-Url: https://host:8443/x",
		"X-Empty:",
	})
	require.NoError(t, err)
	assert.Equal(t, map[string]string{
		"X-API-Key-Contoso": "abc",
		"Accept":            "a, b",
		"X-Url":             "https://host:8443/x", // only the first colon separates name and value
		"X-Empty":           "",
	}, got)

	for _, bad := range [][]string{
		{"no-colon"},
		{": value"},
		{"   : value"},
		{"X-A: 1", "x-a: 2"}, // same header twice, differing in case
	} {
		_, err := parseCustomHeaders(bad)
		assert.Error(t, err, "%q", bad)
	}
}

// --header values must reach the program intact: a comma is a legitimate part of a header value
// (e.g. "Accept: a, b" or a key containing a comma) and must not split it into two values.
func TestHeaderFlagDoesNotSplitOnCommas(t *testing.T) {
	flags = commandFlags{}
	app := &cli.App{
		Flags:  []cli.Flag{flagCustomHeader},
		Action: func(*cli.Context) error { return nil },
	}
	err := app.Run([]string{"vcert", "--header", "Accept: a, b", "--header", "X-API-Key-Contoso: k1,k2,k3"})
	require.NoError(t, err)
	assert.Equal(t, []string{"Accept: a, b", "X-API-Key-Contoso: k1,k2,k3"}, []string(flags.customHeaders))
}

func TestBuildConfigCustomHeaders(t *testing.T) {
	flags = commandFlags{}
	var cfg vcert.Config
	var cfgErr error
	app := &cli.App{
		Commands: []*cli.Command{{
			Name:  "getcred",
			Flags: []cli.Flag{flagUrl, flagToken, flagCustomHeader},
			Action: func(c *cli.Context) error {
				cfg, cfgErr = buildConfig(c, &flags)
				return nil
			},
		}},
	}

	err := app.Run([]string{"vcert", "getcred", "-u", "https://gw.example.com/CMSH/Prod/vedsdk/", "-t", "tok",
		"--header", "X-API-Key-Contoso: k1,k2", "--header", "Accept: a, b"})
	require.NoError(t, err)
	require.NoError(t, cfgErr)
	assert.Equal(t, map[string]string{"X-API-Key-Contoso": "k1,k2", "Accept": "a, b"}, cfg.CustomHeaders)

	flags = commandFlags{}
	err = app.Run([]string{"vcert", "getcred", "-u", "https://gw.example.com/vedsdk/", "-t", "tok", "--header", "not-a-header"})
	require.NoError(t, err)
	require.Error(t, cfgErr)
	assert.Contains(t, cfgErr.Error(), "invalid --header value")
}

func TestMergeCustomHeaders(t *testing.T) {
	assert.Equal(t, map[string]string{"A": "1"}, mergeCustomHeaders(nil, map[string]string{"A": "1"}))
	assert.Equal(t, map[string]string{"A": "1"}, mergeCustomHeaders(map[string]string{"A": "1"}, nil))

	base := map[string]string{"X-Keep": "k", "X-Key": "from-file", "X-Other": "o"}
	merged := mergeCustomHeaders(base, map[string]string{"x-key": "from-cli", "X-New": "n"})
	assert.Equal(t, map[string]string{
		"X-Keep":  "k",
		"x-key":   "from-cli", // replaces "X-Key" instead of duplicating it
		"X-Other": "o",
		"X-New":   "n",
	}, merged)
	assert.Equal(t, "from-file", base["X-Key"], "the base map must not be modified")
}

func TestBuildConfigCustomHeadersFromConfigFile(t *testing.T) {
	ini := filepath.Join(t.TempDir(), "vcert.ini")
	require.NoError(t, os.WriteFile(ini, []byte(
		"url = https://gw.example.com/CMSH/Prod/vedsdk/\n"+
			"access_token = tok\n"+
			"header_X-API-Key-Contoso = from-file\n"+
			"header_X-From-File = f\n"), 0600))

	run := func(extra ...string) (vcert.Config, error) {
		flags = commandFlags{}
		var cfg vcert.Config
		var cfgErr error
		app := &cli.App{Commands: []*cli.Command{{
			Name:  "getcred",
			Flags: []cli.Flag{flagConfig, flagProfile, flagUrl, flagToken, flagCustomHeader},
			Action: func(c *cli.Context) error {
				cfg, cfgErr = buildConfig(c, &flags)
				return nil
			},
		}}}
		require.NoError(t, app.Run(append([]string{"vcert", "getcred", "--config", ini}, extra...)))
		return cfg, cfgErr
	}

	// file only
	cfg, err := run()
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"X-API-Key-Contoso": "from-file", "X-From-File": "f"}, cfg.CustomHeaders)

	// --header overrides the same header from the file (case-insensitively) and adds new ones
	cfg, err = run("--header", "x-api-key-contoso: from-cli", "--header", "X-New: n")
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"x-api-key-contoso": "from-cli", "X-From-File": "f", "X-New": "n"}, cfg.CustomHeaders)
}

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
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Venafi/vcert/v5/pkg/endpoint"
	"github.com/Venafi/vcert/v5/pkg/verror"
)

func TestNewClientCustomHeaders(t *testing.T) {
	headers := map[string]string{"X-API-Key-Contoso": "abcdefghi"}

	t.Run("accepted by TPP", func(t *testing.T) {
		cfg := &Config{ConnectorType: endpoint.ConnectorTypeTPP, BaseUrl: "https://gw.example.com/CMSH/Prod/vedsdk/", CustomHeaders: headers}
		_, err := cfg.NewClient(false)
		assert.NoError(t, err)
	})

	t.Run("reserved header rejected by TPP", func(t *testing.T) {
		cfg := &Config{ConnectorType: endpoint.ConnectorTypeTPP, BaseUrl: "https://gw.example.com/vedsdk/", CustomHeaders: map[string]string{"Authorization": "x"}}
		_, err := cfg.NewClient(false)
		require.Error(t, err)
		assert.True(t, errors.Is(err, verror.UserDataError))
		assert.Contains(t, err.Error(), "managed by vcert")
	})

	for _, ct := range []endpoint.ConnectorType{
		endpoint.ConnectorTypeCloud,
		endpoint.ConnectorTypeFirefly,
		endpoint.ConnectorTypeNGTS,
		endpoint.ConnectorTypeFake,
	} {
		t.Run("rejected by "+ct.String(), func(t *testing.T) {
			cfg := &Config{ConnectorType: ct, BaseUrl: "https://example.com", CustomHeaders: headers}
			_, err := cfg.NewClient(false)
			require.Error(t, err)
			assert.True(t, errors.Is(err, verror.UserDataError))
			assert.Contains(t, err.Error(), "CustomHeaders is not supported")
		})
	}

	t.Run("not set is a no-op for other connectors", func(t *testing.T) {
		cfg := &Config{ConnectorType: endpoint.ConnectorTypeFake}
		_, err := cfg.NewClient(false)
		assert.NoError(t, err)
	})
}

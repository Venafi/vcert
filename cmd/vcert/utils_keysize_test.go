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
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/Venafi/vcert/v5/pkg/certificate"
	"github.com/Venafi/vcert/v5/pkg/endpoint"
)

func TestSetDefaultRSAKeySize(t *testing.T) {
	rsaZone := func(size int) *endpoint.ZoneConfiguration {
		return &endpoint.ZoneConfiguration{
			KeyConfiguration: &endpoint.AllowedKeyConfiguration{KeyType: certificate.KeyTypeRSA, KeySizes: []int{size}},
		}
	}
	ecdsaZone := &endpoint.ZoneConfiguration{
		KeyConfiguration: &endpoint.AllowedKeyConfiguration{
			KeyType:   certificate.KeyTypeECDSA,
			KeyCurves: []certificate.EllipticCurve{certificate.EllipticCurveP256},
		},
	}
	tpp := endpoint.ConnectorTypeTPP

	tests := []struct {
		name      string
		req       certificate.Request
		zone      *endpoint.ZoneConfiguration
		connector endpoint.ConnectorType
		want      certificate.Request
	}{
		{
			name:      "no size, zone recommends RSA 3072",
			req:       certificate.Request{KeyType: certificate.KeyTypeRSA, CsrOrigin: certificate.LocalGeneratedCSR},
			zone:      rsaZone(3072),
			connector: tpp,
			want:      certificate.Request{KeyType: certificate.KeyTypeRSA, KeyLength: 3072},
		},
		{
			name:      "no size, zone recommends RSA 1024",
			req:       certificate.Request{KeyType: certificate.KeyTypeRSA, CsrOrigin: certificate.ServiceGeneratedCSR},
			zone:      rsaZone(1024),
			connector: tpp,
			want:      certificate.Request{KeyType: certificate.KeyTypeRSA, KeyLength: 2048},
		},
		{
			name:      "no size, zone recommends an ECDSA key",
			req:       certificate.Request{KeyType: certificate.KeyTypeRSA, CsrOrigin: certificate.ServiceGeneratedCSR},
			zone:      ecdsaZone,
			connector: tpp,
			want:      certificate.Request{KeyType: certificate.KeyTypeRSA, KeyLength: 2048},
		},
		{
			name:      "no size, zone recommends no key",
			req:       certificate.Request{KeyType: certificate.KeyTypeRSA, CsrOrigin: certificate.LocalGeneratedCSR},
			zone:      &endpoint.ZoneConfiguration{},
			connector: tpp,
			want:      certificate.Request{KeyType: certificate.KeyTypeRSA, KeyLength: 2048},
		},
		{
			name:      "no size, no zone configuration",
			req:       certificate.Request{KeyType: certificate.KeyTypeRSA, CsrOrigin: certificate.ServiceGeneratedCSR},
			zone:      nil,
			connector: tpp,
			want:      certificate.Request{KeyType: certificate.KeyTypeRSA, KeyLength: 2048},
		},
		{
			name:      "explicit size below the zone's recommendation is kept",
			req:       certificate.Request{KeyType: certificate.KeyTypeRSA, CsrOrigin: certificate.LocalGeneratedCSR, KeyLength: 2048},
			zone:      rsaZone(4096),
			connector: tpp,
			want:      certificate.Request{KeyType: certificate.KeyTypeRSA, KeyLength: 2048},
		},
		{
			name:      "user-provided CSR is left alone",
			req:       certificate.Request{KeyType: certificate.KeyTypeRSA, CsrOrigin: certificate.UserProvidedCSR},
			zone:      rsaZone(3072),
			connector: tpp,
			want:      certificate.Request{KeyType: certificate.KeyTypeRSA},
		},
		{
			name:      "ML-DSA request is left alone",
			req:       certificate.Request{KeyType: certificate.KeyTypeMLDSA, CsrOrigin: certificate.LocalGeneratedCSR, KeyStrength: 65},
			zone:      rsaZone(3072),
			connector: tpp,
			want:      certificate.Request{KeyType: certificate.KeyTypeMLDSA, KeyStrength: 65},
		},
		{
			name:      "server-generated key on Self-Hosted gets the zone's recommendation",
			req:       certificate.Request{KeyType: certificate.KeyTypeRSA, CsrOrigin: certificate.ServiceGeneratedCSR},
			zone:      rsaZone(3072),
			connector: endpoint.ConnectorTypeTPP,
			want:      certificate.Request{KeyType: certificate.KeyTypeRSA, KeyLength: 3072},
		},
		{
			name:      "server-generated key on CM SaaS is left without a size",
			req:       certificate.Request{KeyType: certificate.KeyTypeRSA, CsrOrigin: certificate.ServiceGeneratedCSR},
			zone:      rsaZone(3072),
			connector: endpoint.ConnectorTypeCloud,
			want:      certificate.Request{KeyType: certificate.KeyTypeRSA},
		},
		{
			name:      "server-generated key on NGTS is left without a size",
			req:       certificate.Request{KeyType: certificate.KeyTypeRSA, CsrOrigin: certificate.ServiceGeneratedCSR},
			zone:      rsaZone(3072),
			connector: endpoint.ConnectorTypeNGTS,
			want:      certificate.Request{KeyType: certificate.KeyTypeRSA},
		},
		{
			name:      "key vcert generates on CM SaaS gets the zone's recommendation",
			req:       certificate.Request{KeyType: certificate.KeyTypeRSA, CsrOrigin: certificate.LocalGeneratedCSR},
			zone:      rsaZone(3072),
			connector: endpoint.ConnectorTypeCloud,
			want:      certificate.Request{KeyType: certificate.KeyTypeRSA, KeyLength: 3072},
		},
		{
			name:      "key vcert generates on NGTS gets the zone's recommendation",
			req:       certificate.Request{KeyType: certificate.KeyTypeRSA, CsrOrigin: certificate.LocalGeneratedCSR},
			zone:      rsaZone(3072),
			connector: endpoint.ConnectorTypeNGTS,
			want:      certificate.Request{KeyType: certificate.KeyTypeRSA, KeyLength: 3072},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := tt.req

			setDefaultRSAKeySize(&req, tt.zone, tt.connector)

			require.Equal(t, tt.want.KeyLength, req.KeyLength)
			require.Equal(t, tt.want.KeyStrength, req.KeyStrength)
			require.Equal(t, tt.want.KeyType, req.KeyType)
		})
	}
}

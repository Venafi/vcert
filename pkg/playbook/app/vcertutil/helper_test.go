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

package vcertutil

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/Venafi/vcert/v5/pkg/certificate"
	"github.com/Venafi/vcert/v5/pkg/endpoint"
	"github.com/Venafi/vcert/v5/pkg/playbook/app/domain"
)

func TestSetKeyTypeRSAKeySize(t *testing.T) {
	tests := []struct {
		name    string
		request domain.PlaybookRequest
		want    int
	}{
		{"RSA with no keySize", domain.PlaybookRequest{KeyType: certificate.KeyTypeRSA}, 0},
		{"RSA with keySize 3072", domain.PlaybookRequest{KeyType: certificate.KeyTypeRSA, KeyLength: 3072}, 3072},
		{"unrecognised key type with no keySize", domain.PlaybookRequest{KeyType: certificate.KeyType(-1)}, DefaultRSALength},
		{"unrecognised key type ignores keySize", domain.PlaybookRequest{KeyType: certificate.KeyType(-1), KeyLength: 1024}, DefaultRSALength},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vcertRequest := &certificate.Request{}

			setKeyType(tt.request, vcertRequest)

			require.Equal(t, certificate.KeyTypeRSA, vcertRequest.KeyType)
			require.Equal(t, tt.want, vcertRequest.KeyLength)
		})
	}
}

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
	local := func(keyLength int) certificate.Request {
		return certificate.Request{KeyType: certificate.KeyTypeRSA, CsrOrigin: certificate.LocalGeneratedCSR, KeyLength: keyLength}
	}
	service := certificate.Request{KeyType: certificate.KeyTypeRSA, CsrOrigin: certificate.ServiceGeneratedCSR}
	tpp := endpoint.ConnectorTypeTPP

	tests := []struct {
		name         string
		req          certificate.Request
		zone         *endpoint.ZoneConfiguration
		connector    endpoint.ConnectorType
		wantLength   int
		wantStrength int
	}{
		{"no size, zone recommends RSA 3072", local(0), rsaZone(3072), tpp, 3072, 0},
		{"no size, zone recommends RSA 1024", service, rsaZone(1024), tpp, DefaultRSALength, 0},
		{"no size, zone recommends an ECDSA key", service, ecdsaZone, tpp, DefaultRSALength, 0},
		{"no size, zone recommends no key", local(0), &endpoint.ZoneConfiguration{}, tpp, DefaultRSALength, 0},
		{"no size, no zone configuration", service, nil, tpp, DefaultRSALength, 0},
		{"explicit size below the zone's recommendation is kept", local(2048), rsaZone(4096), tpp, 2048, 0},
		{"user-provided CSR is left alone", certificate.Request{KeyType: certificate.KeyTypeRSA, CsrOrigin: certificate.UserProvidedCSR}, rsaZone(3072), tpp, 0, 0},
		{"ML-DSA request is left alone", certificate.Request{KeyType: certificate.KeyTypeMLDSA, CsrOrigin: certificate.LocalGeneratedCSR, KeyStrength: 65}, rsaZone(3072), tpp, 0, 65},
		{"server-generated key on Self-Hosted gets the zone's recommendation", service, rsaZone(3072), endpoint.ConnectorTypeTPP, 3072, 0},
		{"server-generated key on CM SaaS is left without a size", service, rsaZone(3072), endpoint.ConnectorTypeCloud, 0, 0},
		{"server-generated key on NGTS is left without a size", service, rsaZone(3072), endpoint.ConnectorTypeNGTS, 0, 0},
		{"key vcert generates on CM SaaS gets the zone's recommendation", local(0), rsaZone(3072), endpoint.ConnectorTypeCloud, 3072, 0},
		{"key vcert generates on NGTS gets the zone's recommendation", local(0), rsaZone(3072), endpoint.ConnectorTypeNGTS, 3072, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := tt.req

			setDefaultRSAKeySize(&req, tt.zone, tt.connector)

			require.Equal(t, tt.wantLength, req.KeyLength)
			require.Equal(t, tt.wantStrength, req.KeyStrength)
		})
	}
}

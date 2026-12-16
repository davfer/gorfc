package rfc9944

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestDevice_JSONRoundTripAndSanitize(t *testing.T) {
	active := true
	dev := Device{
		Schemas:     []string{SchemaDevice},
		ID:          "e9e30dba-f08f-4109-8486-d5c6a3316111",
		DisplayName: "BLE Heart Monitor",
		Active:      &active,
		BLE: &BLEExtension{
			DeviceMacAddress: "2C:54:91:88:C9:E2",
			IsRandom:         true,
			IRK:              "super-secret-irk",
			Mobility:         true,
			VersionSupport:   []string{"5.4"},
			PairingMethods:   []string{SchemaPairingPassKey, SchemaPairingOOB, SchemaPairingJustWorks},
			PairingPassKey:   &PairingPassKey{Key: 123456},
			PairingOOB:       &PairingOOB{Key: "oob-secret", RandomNumber: 238796813516896},
			PairingJustWorks: &PairingJustWorks{},
		},
		DPP: &DPPExtension{
			DPPVersion:          2,
			BootstrapKey:        "MDkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDIgADURzxmttZoIRIPWGoQMV00XHWCAQIhXruVWOz0NjlkIA=",
			DeviceMacAddress:    "2C:54:91:88:C9:F2",
			BootstrappingMethod: []string{"QR"},
			ClassChannel:        []string{"81/1", "115/36"},
		},
		FDO: &FDOExtension{
			FDOVoucher: "-----BEGIN FDO VOUCHER-----...",
		},
		Zigbee: &ZigbeeExtension{
			DeviceEUI64Address: "50:32:5F:FF:FE:E7:67:28",
			VersionSupport:     []string{"3.0"},
		},
		EndpointAppsExt: &EndpointAppsExtension{
			DeviceControlEnterpriseEndpoint: "https://example.com/device_control/",
			Applications: []ApplicationRef{
				{Value: "e9e30dba-f08f-4109-8486-d5c6a3316212", Ref: "https://example.com/v2/EndpointApps/e9e30dba-f08f-4109-8486-d5c6a3316212"},
			},
		},
	}

	if err := dev.Validate(); err != nil {
		t.Fatalf("expected valid device, got %v", err)
	}

	// Sanitize must strip write-only/returned:never secrets (IRK, BootstrapKey, FDOVoucher)
	sanitized := dev.Sanitize()
	if sanitized.BLE.IRK != "" || sanitized.DPP.BootstrapKey != "" || sanitized.FDO.FDOVoucher != "" {
		t.Fatalf("Sanitize failed to strip write-only secrets: ble=%q dpp=%q fdo=%q", sanitized.BLE.IRK, sanitized.DPP.BootstrapKey, sanitized.FDO.FDOVoucher)
	}
	// Original must remain unchanged
	if dev.BLE.IRK == "" || dev.DPP.BootstrapKey == "" || dev.FDO.FDOVoucher == "" {
		t.Fatal("Sanitize must not mutate original Device extensions")
	}

	b, err := json.Marshal(sanitized)
	if err != nil {
		t.Fatalf("marshal Device: %v", err)
	}
	if !strings.Contains(string(b), `"key":null`) {
		t.Fatalf("expected pairingJustWorks {\"key\":null} in JSON, got %s", string(b))
	}
	if strings.Contains(string(b), "super-secret-irk") || strings.Contains(string(b), "BEGIN FDO VOUCHER") {
		t.Fatalf("sanitized JSON leaked write-only secret: %s", string(b))
	}

	var decoded Device
	if err := json.Unmarshal(b, &decoded); err != nil {
		t.Fatalf("unmarshal Device: %v", err)
	}
	if !decoded.HasSchema(SchemaDevice) || !decoded.HasSchema(SchemaBLE) || !decoded.HasSchema(SchemaDPP) || !decoded.HasSchema(SchemaZigbee) {
		t.Fatalf("missing expected schemas on decoded device: %v", decoded.Schemas)
	}
	if decoded.BLE == nil || decoded.BLE.PairingPassKey == nil || decoded.BLE.PairingPassKey.Key != 123456 {
		t.Fatalf("unexpected decoded BLE extension: %+v", decoded.BLE)
	}
	if decoded.BLE.PairingOOB == nil || decoded.BLE.PairingOOB.RandomNumber != 238796813516896 {
		t.Fatalf("unexpected decoded BLE OOB: %+v", decoded.BLE.PairingOOB)
	}
	if decoded.BLE.PairingJustWorks == nil {
		t.Fatal("expected decoded PairingJustWorks to be non-nil")
	}
	if decoded.Zigbee == nil || decoded.Zigbee.DeviceEUI64Address != "50:32:5F:FF:FE:E7:67:28" {
		t.Fatalf("unexpected decoded Zigbee: %+v", decoded.Zigbee)
	}
}

func TestValidationRules(t *testing.T) {
	// Missing active
	if err := (Device{}).Validate(); !errors.Is(err, ErrMissingActive) {
		t.Fatalf("expected ErrMissingActive, got %v", err)
	}

	// BLE separateBroadcastAddress + IRK conflict (RFC 9944 Section 7.1.1)
	bleConflict := BLEExtension{
		DeviceMacAddress:         "2C:54:91:88:C9:E2",
		SeparateBroadcastAddress: []string{"AA:BB:88:77:22:11"},
		IRK:                      "some-irk",
		VersionSupport:           []string{"5.4"},
		PairingMethods:           []string{SchemaPairingNull},
	}
	if err := bleConflict.Validate(); !errors.Is(err, ErrIRKWithSeparateBroadcastAddr) {
		t.Fatalf("expected ErrIRKWithSeparateBroadcastAddr, got %v", err)
	}

	// Invalid MAC & EUI-64
	if IsValidMACAddress("2C-54-91-88-C9-E2") || !IsValidMACAddress("2C:54:91:88:C9:E2") {
		t.Fatal("unexpected IsValidMACAddress result")
	}
	if IsValidEUI64Address("2C:54:91:88:C9:E2") || !IsValidEUI64Address("50:32:5F:FF:FE:E7:67:28") {
		t.Fatal("unexpected IsValidEUI64Address result")
	}
	if !IsValidPassKey(123456) || IsValidPassKey(1000000) || IsValidPassKey(-1) {
		t.Fatal("unexpected IsValidPassKey result")
	}
	if !IsValidPassKeyString("012345") || IsValidPassKeyString("12345") {
		t.Fatal("unexpected IsValidPassKeyString result")
	}

	// EndpointApp validation
	validApp := EndpointApp{
		Schemas:         []string{SchemaEndpointApp},
		ApplicationType: AppTypeDeviceControl,
		ApplicationName: "Control App 1",
		CertificateInfo: &CertificateInfo{SubjectName: "www.example.com"},
	}
	if err := validApp.Validate(); err != nil {
		t.Fatalf("expected valid EndpointApp, got %v", err)
	}
	badApp := validApp
	badApp.ApplicationType = "unknownType"
	if err := badApp.Validate(); !errors.Is(err, ErrInvalidApplicationType) {
		t.Fatalf("expected ErrInvalidApplicationType, got %v", err)
	}
	longTokApp := validApp
	longTokApp.ClientToken = strings.Repeat("a", MaxClientTokenLength+1)
	if err := longTokApp.Validate(); !errors.Is(err, ErrClientTokenTooLong) {
		t.Fatalf("expected ErrClientTokenTooLong, got %v", err)
	}
}

func TestDeviceUnmarshalNullExtensionsIgnored(t *testing.T) {
	raw := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Device"],"active":true,"urn:ietf:params:scim:schemas:extension:ble:2.0:Device":null,"urn:example:ext:null":null}`
	var d Device
	if err := json.Unmarshal([]byte(raw), &d); err != nil {
		t.Fatalf("unmarshal device with null extension: %v", err)
	}
	if d.BLE != nil {
		t.Fatalf("expected nil BLE for JSON null, got %+v", d.BLE)
	}
	if len(d.Extensions) != 0 {
		t.Fatalf("expected empty Extensions for JSON null, got %+v", d.Extensions)
	}
}

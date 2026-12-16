// Package rfc9944 implements SCIM Device and EndpointApp Schema Extensions (BLE,
// Wi-Fi Easy Connect DPP, Ethernet MAB, FDO, Zigbee, EndpointAppsExt), secret
// sanitization, and validators per RFC 9944.
package rfc9944

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/davfer/gorfc/rfc7643"
)

func isJSONNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

// SCIM Device & EndpointApp Schema URIs registered in IANA SCIM Schema URIs Registries.
// Reference: RFC 9944, Sections 3, 6, 7 & 9
const (
	// SchemaDevice is the Core Device Schema URI.
	// Reference: RFC 9944, Section 3 & Section 9.1
	SchemaDevice = "urn:ietf:params:scim:schemas:core:2.0:Device"

	// SchemaEndpointApp is the Endpoint Application Schema URI.
	// Reference: RFC 9944, Section 6 & Section 9.1
	SchemaEndpointApp = "urn:ietf:params:scim:schemas:core:2.0:EndpointApp"

	// SchemaBLE is the Bluetooth Low Energy (BLE) Device Extension Schema URI.
	// Reference: RFC 9944, Section 7.1 & Section 9.2
	SchemaBLE = "urn:ietf:params:scim:schemas:extension:ble:2.0:Device"

	// SchemaPairingNull is the BLE Null Pairing Method Extension Schema URI.
	// Reference: RFC 9944, Section 7.1.3 & Section 9.2
	SchemaPairingNull = "urn:ietf:params:scim:schemas:extension:pairingNull:2.0:Device"

	// SchemaPairingJustWorks is the BLE Just Works Pairing Method Extension Schema URI.
	// Reference: RFC 9944, Section 7.1.3 & Section 9.2
	SchemaPairingJustWorks = "urn:ietf:params:scim:schemas:extension:pairingJustWorks:2.0:Device"

	// SchemaPairingPassKey is the BLE Passkey Pairing Method Extension Schema URI.
	// Reference: RFC 9944, Section 7.1.3 & Section 9.2
	SchemaPairingPassKey = "urn:ietf:params:scim:schemas:extension:pairingPassKey:2.0:Device"

	// SchemaPairingOOB is the BLE Out-of-Band (OOB) Pairing Method Extension Schema URI.
	// Reference: RFC 9944, Section 7.1.3 & Section 9.2
	SchemaPairingOOB = "urn:ietf:params:scim:schemas:extension:pairingOOB:2.0:Device"

	// SchemaDPP is the Wi-Fi Easy Connect (Device Provisioning Protocol) Extension Schema URI.
	// Reference: RFC 9944, Section 7.2 & Section 9.2
	SchemaDPP = "urn:ietf:params:scim:schemas:extension:dpp:2.0:Device"

	// SchemaEthernetMAB is the Ethernet MAC Authenticated Bypass (MAB) Extension Schema URI.
	// Reference: RFC 9944, Section 7.3 & Section 9.2
	SchemaEthernetMAB = "urn:ietf:params:scim:schemas:extension:ethernet-mab:2.0:Device"

	// SchemaFDO is the FIDO Device Onboard (FDO) Extension Schema URI.
	// Reference: RFC 9944, Section 7.4 & Section 9.2
	SchemaFDO = "urn:ietf:params:scim:schemas:extension:fido-device-onboard:2.0:Device"

	// SchemaZigbee is the Zigbee Extension Schema URI.
	// Reference: RFC 9944, Section 7.5 & Section 9.2
	SchemaZigbee = "urn:ietf:params:scim:schemas:extension:zigbee:2.0:Device"

	// SchemaEndpointAppsExt is the Application Endpoint Extension Schema URI.
	// Reference: RFC 9944, Section 7.6 & Section 9.2
	SchemaEndpointAppsExt = "urn:ietf:params:scim:schemas:extension:endpointAppsExt:2.0:Device"
)

// Resource Types, Endpoints, and EndpointApp Constants.
// Reference: RFC 9944, Sections 2, 4, 5 & 6.2
const (
	ResourceTypeDevice      = "Device"
	ResourceTypeEndpointApp = "EndpointApp"

	EndpointDevices      = "/Devices"
	EndpointEndpointApps = "/EndpointApps"

	// AppTypeDeviceControl indicates an application that sends commands to control devices.
	// Reference: RFC 9944, Section 6.2
	AppTypeDeviceControl = "deviceControl"

	// AppTypeTelemetry indicates an application that receives telemetry data from devices.
	// Reference: RFC 9944, Section 6.2
	AppTypeTelemetry = "telemetry"

	// MaxClientTokenLength is the maximum length of EndpointApp.ClientToken in characters.
	// Reference: RFC 9944, Section 6.2
	MaxClientTokenLength = 500
)

// PairingNull represents the BLE pairingNull nested extension ("urn:ietf:params:scim:schemas:extension:pairingNull:2.0:Device").
// It has no attributes.
// Reference: RFC 9944, Section 7.1.3
type PairingNull struct{}

// PairingJustWorks represents the BLE pairingJustWorks nested extension
// ("urn:ietf:params:scim:schemas:extension:pairingJustWorks:2.0:Device").
// Per RFC 9944 Section 7.1.3, the "key" attribute is required, immutable, and always serialized as JSON null.
// Reference: RFC 9944, Section 7.1.3
type PairingJustWorks struct{}

// MarshalJSON always serializes PairingJustWorks as `{"key":null}` per RFC 9944 Section 7.1.3.
func (PairingJustWorks) MarshalJSON() ([]byte, error) {
	return []byte(`{"key":null}`), nil
}

// PairingPassKey represents the BLE pairingPassKey nested extension
// ("urn:ietf:params:scim:schemas:extension:pairingPassKey:2.0:Device").
// Reference: RFC 9944, Section 7.1.3
type PairingPassKey struct {
	Key int `json:"key"` // REQUIRED, 6-digit passkey
}

// PairingOOB represents the BLE pairingOOB nested extension
// ("urn:ietf:params:scim:schemas:extension:pairingOOB:2.0:Device").
// Reference: RFC 9944, Section 7.1.3
type PairingOOB struct {
	Key                string `json:"key"`                          // REQUIRED
	RandomNumber       int64  `json:"randomNumber"`                 // REQUIRED
	ConfirmationNumber *int64 `json:"confirmationNumber,omitempty"` // OPTIONAL
}

// BLEExtension represents the SCIM Bluetooth Low Energy (BLE) Device Extension
// ("urn:ietf:params:scim:schemas:extension:ble:2.0:Device").
// Reference: RFC 9944, Section 7.1
type BLEExtension struct {
	DeviceMacAddress         string                     `json:"deviceMacAddress"`                   // REQUIRED
	IsRandom                 bool                       `json:"isRandom,omitempty"`                 // OPTIONAL (default false)
	SeparateBroadcastAddress []string                   `json:"separateBroadcastAddress,omitempty"` // OPTIONAL; MUST NOT be set when IRK is provided
	IRK                      string                     `json:"irk,omitempty"`                      // OPTIONAL; writeOnly, returned: never
	Mobility                 bool                       `json:"mobility,omitempty"`                 // OPTIONAL
	VersionSupport           []string                   `json:"versionSupport"`                     // REQUIRED
	PairingMethods           []string                   `json:"pairingMethods"`                     // REQUIRED
	PairingNull              *PairingNull               `json:"-"`
	PairingJustWorks         *PairingJustWorks          `json:"-"`
	PairingPassKey           *PairingPassKey            `json:"-"`
	PairingOOB               *PairingOOB                `json:"-"`
	ExtraPairingExtensions   map[string]json.RawMessage `json:"-"`
}

// Sanitize returns a copy of BLEExtension with write-only/never-returned secret fields (irk) stripped.
// Reference: RFC 9944, Section 7.1.1, Table 3
func (b BLEExtension) Sanitize() BLEExtension {
	b.IRK = ""
	return b
}

type bleExtensionAlias BLEExtension

// MarshalJSON serializes BLEExtension along with any nested pairing method extensions keyed by URN.
// Reference: RFC 9944, Section 7.1.3, Figures 5–7
func (b BLEExtension) MarshalJSON() ([]byte, error) {
	base, err := json.Marshal(bleExtensionAlias(b))
	if err != nil {
		return nil, err
	}
	if b.PairingNull == nil && b.PairingJustWorks == nil && b.PairingPassKey == nil && b.PairingOOB == nil && len(b.ExtraPairingExtensions) == 0 {
		return base, nil
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(base, &raw); err != nil {
		return nil, err
	}
	for k, v := range b.ExtraPairingExtensions {
		raw[k] = v
	}
	if b.PairingNull != nil {
		raw[SchemaPairingNull] = json.RawMessage(`{}`)
	}
	if b.PairingJustWorks != nil {
		jwBytes, err := json.Marshal(*b.PairingJustWorks)
		if err != nil {
			return nil, err
		}
		raw[SchemaPairingJustWorks] = jwBytes
	}
	if b.PairingPassKey != nil {
		pkBytes, err := json.Marshal(b.PairingPassKey)
		if err != nil {
			return nil, err
		}
		raw[SchemaPairingPassKey] = pkBytes
	}
	if b.PairingOOB != nil {
		oobBytes, err := json.Marshal(b.PairingOOB)
		if err != nil {
			return nil, err
		}
		raw[SchemaPairingOOB] = oobBytes
	}
	return json.Marshal(raw)
}

// UnmarshalJSON parses BLEExtension and any nested URN-keyed pairing method extensions.
func (b *BLEExtension) UnmarshalJSON(data []byte) error {
	var alias bleExtensionAlias
	if err := json.Unmarshal(data, &alias); err != nil {
		return err
	}
	*b = BLEExtension(alias)

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	for k, v := range raw {
		if isJSONNull(v) {
			continue
		}
		switch {
		case strings.EqualFold(k, SchemaPairingNull):
			b.PairingNull = &PairingNull{}
		case strings.EqualFold(k, SchemaPairingJustWorks):
			b.PairingJustWorks = &PairingJustWorks{}
		case strings.EqualFold(k, SchemaPairingPassKey):
			var pk PairingPassKey
			if err := json.Unmarshal(v, &pk); err != nil {
				return err
			}
			b.PairingPassKey = &pk
		case strings.EqualFold(k, SchemaPairingOOB):
			var oob PairingOOB
			if err := json.Unmarshal(v, &oob); err != nil {
				return err
			}
			b.PairingOOB = &oob
		case strings.HasPrefix(strings.ToLower(k), "urn:"):
			if b.ExtraPairingExtensions == nil {
				b.ExtraPairingExtensions = make(map[string]json.RawMessage)
			}
			b.ExtraPairingExtensions[k] = v
		}
	}
	return nil
}

// DPPExtension represents the Wi-Fi Easy Connect (DPP) Device Extension
// ("urn:ietf:params:scim:schemas:extension:dpp:2.0:Device").
// Reference: RFC 9944, Section 7.2
type DPPExtension struct {
	DPPVersion          int      `json:"dppVersion"`                    // REQUIRED
	BootstrapKey        string   `json:"bootstrapKey,omitempty"`        // REQUIRED on create; writeOnly, returned: never
	DeviceMacAddress    string   `json:"deviceMacAddress,omitempty"`    // OPTIONAL
	SerialNumber        string   `json:"serialNumber,omitempty"`        // OPTIONAL
	BootstrappingMethod []string `json:"bootstrappingMethod,omitempty"` // OPTIONAL (e.g., ["QR", "NFC"])
	ClassChannel        []string `json:"classChannel,omitempty"`        // OPTIONAL (e.g., ["81/1", "115/36"])
}

// Sanitize returns a copy of DPPExtension with write-only/never-returned fields (bootstrapKey) stripped.
// Reference: RFC 9944, Section 7.2.1, Table 4
func (d DPPExtension) Sanitize() DPPExtension {
	d.BootstrapKey = ""
	return d
}

// EthernetMABExtension represents the Ethernet MAC Authenticated Bypass (MAB) Device Extension
// ("urn:ietf:params:scim:schemas:extension:ethernet-mab:2.0:Device").
// Reference: RFC 9944, Section 7.3
type EthernetMABExtension struct {
	DeviceMacAddress string `json:"deviceMacAddress"` // REQUIRED
}

// FDOExtension represents the FIDO Device Onboard (FDO) Device Extension
// ("urn:ietf:params:scim:schemas:extension:fido-device-onboard:2.0:Device").
// Reference: RFC 9944, Section 7.4
type FDOExtension struct {
	FDOVoucher string `json:"fdoVoucher,omitempty"` // REQUIRED on create; writeOnly, returned: never
}

// Sanitize returns a copy of FDOExtension with write-only/never-returned fields (fdoVoucher) stripped.
// Reference: RFC 9944, Section 7.4.1, Table 6
func (f FDOExtension) Sanitize() FDOExtension {
	f.FDOVoucher = ""
	return f
}

// ZigbeeExtension represents the Zigbee Device Extension
// ("urn:ietf:params:scim:schemas:extension:zigbee:2.0:Device").
// Reference: RFC 9944, Section 7.5
type ZigbeeExtension struct {
	DeviceEUI64Address string   `json:"deviceEui64Address"` // REQUIRED (64-bit EUI-64)
	VersionSupport     []string `json:"versionSupport"`     // REQUIRED (e.g., ["3.0"])
}

// ApplicationRef links a Device to an authorized EndpointApp resource.
// Reference: RFC 9944, Section 7.6.2
type ApplicationRef struct {
	Value string `json:"value"`          // REQUIRED (UUID of EndpointApp)
	Ref   string `json:"$ref,omitempty"` // REQUIRED in responses (reference URI to EndpointApp)
}

// EndpointAppsExtension represents the Application Endpoint Extension
// ("urn:ietf:params:scim:schemas:extension:endpointAppsExt:2.0:Device").
// Reference: RFC 9944, Section 7.6
type EndpointAppsExtension struct {
	DeviceControlEnterpriseEndpoint string           `json:"deviceControlEnterpriseEndpoint,omitempty"` // REQUIRED (readOnly)
	TelemetryEnterpriseEndpoint     string           `json:"telemetryEnterpriseEndpoint,omitempty"`     // OPTIONAL (readOnly)
	Applications                    []ApplicationRef `json:"applications"`                              // REQUIRED
}

// Device represents a SCIM Core Device Resource ("urn:ietf:params:scim:schemas:core:2.0:Device")
// with optional RFC 9944 onboarding/bootstrapping extensions serialized at top-level URN keys.
// Reference: RFC 9944, Sections 2, 3 & 7
type Device struct {
	Schemas         []string                   `json:"schemas"`
	ID              string                     `json:"id,omitempty"`
	ExternalID      string                     `json:"externalId,omitempty"`
	Meta            *rfc7643.Meta              `json:"meta,omitempty"`
	DisplayName     string                     `json:"displayName,omitempty"`
	Active          *bool                      `json:"active"` // REQUIRED (RFC 9944, Section 3.1)
	MudURL          string                     `json:"mudUrl,omitempty"`
	Groups          []rfc7643.GroupRef         `json:"groups,omitempty"`
	BLE             *BLEExtension              `json:"-"`
	DPP             *DPPExtension              `json:"-"`
	EthernetMAB     *EthernetMABExtension      `json:"-"`
	FDO             *FDOExtension              `json:"-"`
	Zigbee          *ZigbeeExtension           `json:"-"`
	EndpointAppsExt *EndpointAppsExtension     `json:"-"`
	Extensions      map[string]json.RawMessage `json:"-"`
}

// Sanitize returns a copy of Device with all write-only / returned:never fields stripped
// (BLE irk, DPP bootstrapKey, FDO fdoVoucher) for safe serialization in API responses.
// Reference: RFC 9944, Sections 7.1.1, 7.2.1 & 7.4.1
func (d Device) Sanitize() Device {
	if d.BLE != nil {
		clean := d.BLE.Sanitize()
		d.BLE = &clean
	}
	if d.DPP != nil {
		clean := d.DPP.Sanitize()
		d.DPP = &clean
	}
	if d.FDO != nil {
		clean := d.FDO.Sanitize()
		d.FDO = &clean
	}
	return d
}

// HasSchema reports whether the Device declares the given schema URI.
func (d Device) HasSchema(schemaURI string) bool {
	return rfc7643.Resource{Schemas: d.Schemas}.HasSchema(schemaURI)
}

type deviceAlias Device

// MarshalJSON serializes Device along with its RFC 9944 extensions keyed by their schema URNs.
func (d Device) MarshalJSON() ([]byte, error) {
	dCopy := d
	schemas := append([]string(nil), dCopy.Schemas...)
	if len(schemas) == 0 {
		schemas = []string{SchemaDevice}
	}
	addSchema := func(uri string) {
		for _, s := range schemas {
			if strings.EqualFold(s, uri) {
				return
			}
		}
		schemas = append(schemas, uri)
	}
	if dCopy.BLE != nil {
		addSchema(SchemaBLE)
	}
	if dCopy.DPP != nil {
		addSchema(SchemaDPP)
	}
	if dCopy.EthernetMAB != nil {
		addSchema(SchemaEthernetMAB)
	}
	if dCopy.FDO != nil {
		addSchema(SchemaFDO)
	}
	if dCopy.Zigbee != nil {
		addSchema(SchemaZigbee)
	}
	if dCopy.EndpointAppsExt != nil {
		addSchema(SchemaEndpointAppsExt)
	}
	for extURI := range dCopy.Extensions {
		addSchema(extURI)
	}
	dCopy.Schemas = schemas

	baseBytes, err := json.Marshal(deviceAlias(dCopy))
	if err != nil {
		return nil, err
	}
	if dCopy.BLE == nil && dCopy.DPP == nil && dCopy.EthernetMAB == nil && dCopy.FDO == nil && dCopy.Zigbee == nil && dCopy.EndpointAppsExt == nil && len(dCopy.Extensions) == 0 {
		return baseBytes, nil
	}

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(baseBytes, &raw); err != nil {
		return nil, err
	}
	for k, v := range dCopy.Extensions {
		raw[k] = v
	}
	marshalExt := func(uri string, val any) error {
		b, err := json.Marshal(val)
		if err != nil {
			return err
		}
		raw[uri] = b
		return nil
	}
	if dCopy.BLE != nil {
		if err := marshalExt(SchemaBLE, dCopy.BLE); err != nil {
			return nil, err
		}
	}
	if dCopy.DPP != nil {
		if err := marshalExt(SchemaDPP, dCopy.DPP); err != nil {
			return nil, err
		}
	}
	if dCopy.EthernetMAB != nil {
		if err := marshalExt(SchemaEthernetMAB, dCopy.EthernetMAB); err != nil {
			return nil, err
		}
	}
	if dCopy.FDO != nil {
		if err := marshalExt(SchemaFDO, dCopy.FDO); err != nil {
			return nil, err
		}
	}
	if dCopy.Zigbee != nil {
		if err := marshalExt(SchemaZigbee, dCopy.Zigbee); err != nil {
			return nil, err
		}
	}
	if dCopy.EndpointAppsExt != nil {
		if err := marshalExt(SchemaEndpointAppsExt, dCopy.EndpointAppsExt); err != nil {
			return nil, err
		}
	}
	return json.Marshal(raw)
}

// UnmarshalJSON parses a Device JSON document along with all RFC 9944 extensions and custom URN extensions.
func (d *Device) UnmarshalJSON(data []byte) error {
	var alias deviceAlias
	if err := json.Unmarshal(data, &alias); err != nil {
		return err
	}
	*d = Device(alias)

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	for k, v := range raw {
		if isJSONNull(v) {
			continue
		}
		switch {
		case strings.EqualFold(k, SchemaBLE):
			var ext BLEExtension
			if err := json.Unmarshal(v, &ext); err != nil {
				return err
			}
			d.BLE = &ext
		case strings.EqualFold(k, SchemaDPP):
			var ext DPPExtension
			if err := json.Unmarshal(v, &ext); err != nil {
				return err
			}
			d.DPP = &ext
		case strings.EqualFold(k, SchemaEthernetMAB):
			var ext EthernetMABExtension
			if err := json.Unmarshal(v, &ext); err != nil {
				return err
			}
			d.EthernetMAB = &ext
		case strings.EqualFold(k, SchemaFDO):
			var ext FDOExtension
			if err := json.Unmarshal(v, &ext); err != nil {
				return err
			}
			d.FDO = &ext
		case strings.EqualFold(k, SchemaZigbee):
			var ext ZigbeeExtension
			if err := json.Unmarshal(v, &ext); err != nil {
				return err
			}
			d.Zigbee = &ext
		case strings.EqualFold(k, SchemaEndpointAppsExt):
			var ext EndpointAppsExtension
			if err := json.Unmarshal(v, &ext); err != nil {
				return err
			}
			d.EndpointAppsExt = &ext
		case strings.HasPrefix(strings.ToLower(k), "urn:"):
			if d.Extensions == nil {
				d.Extensions = make(map[string]json.RawMessage)
			}
			d.Extensions[k] = v
		}
	}
	return nil
}

// CertificateInfo holds X.509 trust anchor and subject identity details for an EndpointApp.
// Reference: RFC 9944, Section 6.3.1
type CertificateInfo struct {
	RootCA      string `json:"rootCA,omitempty"` // OPTIONAL base64-encoded trust anchor
	SubjectName string `json:"subjectName"`      // REQUIRED DN or dnsName
}

// EndpointApp represents a SCIM EndpointApp Resource ("urn:ietf:params:scim:schemas:core:2.0:EndpointApp")
// authorizing a client application for device control or telemetry.
// Reference: RFC 9944, Sections 5 & 6
type EndpointApp struct {
	Schemas         []string           `json:"schemas"`
	ID              string             `json:"id,omitempty"`
	ExternalID      string             `json:"externalId,omitempty"`
	Meta            *rfc7643.Meta      `json:"meta,omitempty"`
	ApplicationType string             `json:"applicationType"`           // REQUIRED ("deviceControl" or "telemetry")
	ApplicationName string             `json:"applicationName"`           // REQUIRED
	ClientToken     string             `json:"clientToken,omitempty"`     // readOnly, up to 500 chars
	CertificateInfo *CertificateInfo   `json:"certificateInfo,omitempty"` // OPTIONAL
	Groups          []rfc7643.GroupRef `json:"groups,omitempty"`          // readOnly
}

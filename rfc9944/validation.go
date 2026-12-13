package rfc9944

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var (
	macAddressRegex   = regexp.MustCompile(`\A[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}\z`)
	eui64AddressRegex = regexp.MustCompile(`\A[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){7}\z`)
	passKeyRegex      = regexp.MustCompile(`\A[0-9]{6}\z`)
	classChannelRegex = regexp.MustCompile(`\A[0-9]+/[0-9]+\z`)
)

// Validation errors for RFC 9944 Device and EndpointApp resources.
var (
	ErrMissingActive                = errors.New("rfc9944: Device active attribute is required")
	ErrInvalidMACAddress            = errors.New("rfc9944: invalid 48-bit MAC address format")
	ErrInvalidEUI64Address          = errors.New("rfc9944: invalid 64-bit EUI-64 address format")
	ErrIRKWithSeparateBroadcastAddr = errors.New("rfc9944: separateBroadcastAddress must not be set when irk is provided")
	ErrInvalidPassKey               = errors.New("rfc9944: BLE passkey must be a 6-digit integer between 0 and 999999")
	ErrInvalidApplicationType       = errors.New("rfc9944: applicationType must be 'deviceControl' or 'telemetry'")
	ErrClientTokenTooLong           = errors.New("rfc9944: clientToken must not exceed 500 characters")
)

// IsValidMACAddress checks whether addr matches the 48-bit MAC address pattern
// `^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$`.
// Reference: RFC 9944, Section 7.1.1, Section 7.2.1 & Section 7.3.1
func IsValidMACAddress(addr string) bool {
	return macAddressRegex.MatchString(addr)
}

// IsValidEUI64Address checks whether addr matches the 64-bit EUI-64 pattern
// `^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){7}$`.
// Reference: RFC 9944, Section 7.5.1
func IsValidEUI64Address(addr string) bool {
	return eui64AddressRegex.MatchString(addr)
}

// IsValidPassKey checks whether key is a valid 6-digit BLE passkey integer (0..999999).
// Reference: RFC 9944, Section 7.1.3
func IsValidPassKey(key int) bool {
	return key >= 0 && key <= 999999
}

// IsValidPassKeyString checks whether a string representation matches `^[0-9]{6}$`.
// Reference: RFC 9944, Section 7.1.3
func IsValidPassKeyString(key string) bool {
	return passKeyRegex.MatchString(key)
}

// IsValidClassChannel checks whether entry matches the DPP global operating class/channel syntax (e.g., "81/1").
// Reference: RFC 9944, Section 7.2.2
func IsValidClassChannel(entry string) bool {
	return classChannelRegex.MatchString(entry)
}

// IsValidApplicationType checks case-insensitively whether appType is "deviceControl" or "telemetry".
// Reference: RFC 9944, Section 6.2
func IsValidApplicationType(appType string) bool {
	return strings.EqualFold(appType, AppTypeDeviceControl) || strings.EqualFold(appType, AppTypeTelemetry)
}

// Validate checks required attributes on Device and any attached RFC 9944 extensions.
// Reference: RFC 9944, Sections 3 & 7
func (d Device) Validate() error {
	if d.Active == nil {
		return ErrMissingActive
	}
	if d.BLE != nil {
		if err := d.BLE.Validate(); err != nil {
			return err
		}
	}
	if d.DPP != nil {
		if err := d.DPP.Validate(); err != nil {
			return err
		}
	}
	if d.EthernetMAB != nil {
		if err := d.EthernetMAB.Validate(); err != nil {
			return err
		}
	}
	if d.Zigbee != nil {
		if err := d.Zigbee.Validate(); err != nil {
			return err
		}
	}
	if d.EndpointAppsExt != nil {
		if err := d.EndpointAppsExt.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// Validate validates BLEExtension attributes per RFC 9944 Section 7.1.
func (b BLEExtension) Validate() error {
	if !IsValidMACAddress(b.DeviceMacAddress) {
		return ErrInvalidMACAddress
	}
	if b.IRK != "" && len(b.SeparateBroadcastAddress) > 0 {
		return ErrIRKWithSeparateBroadcastAddr
	}
	for _, addr := range b.SeparateBroadcastAddress {
		if !IsValidMACAddress(addr) {
			return fmt.Errorf("%w: separateBroadcastAddress %q", ErrInvalidMACAddress, addr)
		}
	}
	if len(b.VersionSupport) == 0 {
		return errors.New("rfc9944: BLE versionSupport is required")
	}
	if len(b.PairingMethods) == 0 {
		return errors.New("rfc9944: BLE pairingMethods is required")
	}
	if b.PairingPassKey != nil && !IsValidPassKey(b.PairingPassKey.Key) {
		return ErrInvalidPassKey
	}
	if b.PairingOOB != nil && b.PairingOOB.Key == "" {
		return errors.New("rfc9944: BLE pairingOOB key is required")
	}
	return nil
}

// Validate validates DPPExtension attributes per RFC 9944 Section 7.2.
func (d DPPExtension) Validate() error {
	if d.DPPVersion <= 0 {
		return errors.New("rfc9944: DPP dppVersion must be a positive integer")
	}
	if d.DeviceMacAddress != "" && !IsValidMACAddress(d.DeviceMacAddress) {
		return ErrInvalidMACAddress
	}
	for _, cc := range d.ClassChannel {
		if !IsValidClassChannel(cc) {
			return fmt.Errorf("rfc9944: invalid DPP classChannel %q", cc)
		}
	}
	return nil
}

// Validate validates EthernetMABExtension attributes per RFC 9944 Section 7.3.
func (e EthernetMABExtension) Validate() error {
	if !IsValidMACAddress(e.DeviceMacAddress) {
		return ErrInvalidMACAddress
	}
	return nil
}

// Validate validates ZigbeeExtension attributes per RFC 9944 Section 7.5.
func (z ZigbeeExtension) Validate() error {
	if !IsValidEUI64Address(z.DeviceEUI64Address) {
		return ErrInvalidEUI64Address
	}
	if len(z.VersionSupport) == 0 {
		return errors.New("rfc9944: Zigbee versionSupport is required")
	}
	return nil
}

// Validate validates EndpointAppsExtension attributes per RFC 9944 Section 7.6.
func (e EndpointAppsExtension) Validate() error {
	if len(e.Applications) == 0 {
		return errors.New("rfc9944: endpointAppsExt applications is required")
	}
	for i, app := range e.Applications {
		if strings.TrimSpace(app.Value) == "" {
			return fmt.Errorf("rfc9944: endpointAppsExt applications[%d].value is required", i)
		}
	}
	return nil
}

// Validate validates EndpointApp attributes per RFC 9944 Section 6.
func (a EndpointApp) Validate() error {
	if !IsValidApplicationType(a.ApplicationType) {
		return ErrInvalidApplicationType
	}
	if strings.TrimSpace(a.ApplicationName) == "" {
		return errors.New("rfc9944: EndpointApp applicationName is required")
	}
	if len(a.ClientToken) > MaxClientTokenLength {
		return ErrClientTokenTooLong
	}
	if a.CertificateInfo != nil && strings.TrimSpace(a.CertificateInfo.SubjectName) == "" {
		return errors.New("rfc9944: certificateInfo.subjectName is required")
	}
	return nil
}

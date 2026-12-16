package rfc7642

import "testing"

func TestConstants(t *testing.T) {
	if SCIMVersion2 != "2.0" {
		t.Fatalf("unexpected SCIMVersion2: %q", SCIMVersion2)
	}
	if RoleClient != "client" || RoleServiceProvider != "service_provider" {
		t.Fatal("unexpected SCIM role constants")
	}
	if ResourceUser != "User" || ResourceGroup != "Group" {
		t.Fatal("unexpected SCIM resource constants")
	}
	if TriggerSourceAdministrator == "" || TriggerSourceEndUser == "" || TriggerSourceAutomated == "" {
		t.Fatal("unexpected empty trigger source constant")
	}
}

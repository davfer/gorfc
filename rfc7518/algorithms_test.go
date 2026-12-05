package rfc7518

import "testing"

func TestAlgorithmAndKeyConstants(t *testing.T) {
	if AlgRS256 != "RS256" || AlgES256 != "ES256" || AlgHS256 != "HS256" || AlgNone != "none" {
		t.Fatal("unexpected JWS algorithm constants")
	}
	if KeyTypeRSA != "RSA" || KeyTypeEC != "EC" || KeyTypeOct != "oct" {
		t.Fatal("unexpected JWK key type constants")
	}
	if CurveP256 != "P-256" || CurveP384 != "P-384" || CurveP521 != "P-521" {
		t.Fatal("unexpected JWK EC curve constants")
	}
}

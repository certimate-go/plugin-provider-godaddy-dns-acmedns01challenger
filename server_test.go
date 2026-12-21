package main

import (
	"testing"

	"github.com/certimate-go/certimate/pkg/plugin"
	"github.com/go-acme/lego/v5/providers/dns/godaddy"
	"github.com/go-acme/lego/v5/providers/dns/godaddyv3"
)

func TestCredentialSelection(t *testing.T) {
	for _, tc := range []struct{ name, credentials, want string }{
		{"legacy", `{"apiKey":"id","apiSecret":"secret"}`, "v1"},
		{"key", `{"authMethod":"apikey","apiKey":"id","apiSecret":"secret"}`, "v1"},
		{"token", `{"authMethod":"pat","personalAccessToken":"token"}`, "v3"},
		{"missing token", `{"authMethod":"pat","apiKey":"id","apiSecret":"secret"}`, "error"},
		{"invalid", `{"authMethod":"invalid"}`, "error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			challenger, err := newChallenger(&plugin.Request{AccessConfigJSON: tc.credentials}, dnsSettings{})
			if tc.want == "error" {
				if err == nil {
					t.Fatal("invalid credentials accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			switch challenger.(type) {
			case *godaddy.DNSProvider:
				if tc.want != "v1" {
					t.Fatal("unexpected v1 provider")
				}
			case *godaddyv3.DNSProvider:
				if tc.want != "v3" {
					t.Fatal("unexpected v3 provider")
				}
			default:
				t.Fatalf("unexpected challenger %T", challenger)
			}
		})
	}
}

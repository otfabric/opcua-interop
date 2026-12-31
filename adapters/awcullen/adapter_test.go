// SPDX-License-Identifier: MIT

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/awcullen/opcua/ua"
)

func TestStatusOf(t *testing.T) {
	for _, tc := range []struct {
		code     ua.StatusCode
		name     string
		severity string
	}{
		{ua.Good, "Good", "Good"},
		{ua.BadNodeIDUnknown, "BadNodeIdUnknown", "Bad"},
		{ua.BadAttributeIDInvalid, "BadAttributeIdInvalid", "Bad"},
		{ua.UncertainInitialValue, "UncertainInitialValue", "Uncertain"},
	} {
		got := statusOf(tc.code)
		if got.Name != tc.name || got.Severity != tc.severity {
			t.Errorf("statusOf(%#x) = %q/%q, want %q/%q", uint32(tc.code), got.Name, got.Severity, tc.name, tc.severity)
		}
		if got.Code != uint32(tc.code) {
			t.Errorf("statusOf(%#x).Code = %#x", uint32(tc.code), got.Code)
		}
	}
	// A status with no constant is rendered as its hex code, never dropped.
	got := statusOf(ua.StatusCode(0x12340000))
	if got.Name != "0x12340000" {
		t.Errorf("unknown status name = %q, want 0x12340000", got.Name)
	}
}

func TestStatusNamesSpelling(t *testing.T) {
	// The own stack (and the ledger's jq signatures) spell the acronyms as Id,
	// Uri, Url and Tcp; awcullen's Go constants write ID/URI/URL/TCP, and
	// gen-tables.sh rewrites them so a status name is identical across adapters.
	for code, name := range statusNames {
		for _, bad := range []string{"ID", "URI", "URL", "TCP"} {
			if containsWord(name, bad) {
				t.Errorf("status %#x name %q keeps %q; gen-tables.sh should rewrite it", code, name, bad)
			}
		}
	}
	for code, want := range map[uint32]string{
		0x80340000: "BadNodeIdUnknown",
		0x80350000: "BadAttributeIdInvalid",
		0x80830000: "BadTcpEndpointUrlInvalid",
		0x80170000: "BadCertificateUriInvalid",
	} {
		if statusNames[code] != want {
			t.Errorf("status %#x = %q, want %q", code, statusNames[code], want)
		}
	}
}

func containsWord(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestParseLiteral(t *testing.T) {
	for _, tc := range []struct {
		typ, lit string
		want     any
	}{
		{"Int32", "-123456789", int32(-123456789)},
		{"UInt16", "500", uint16(500)},
		{"Double", "1.5", float64(1.5)},
		{"Boolean", "true", true},
		{"Boolean", "0", false},
		{"String", "hello", "hello"},
		{"Int32[]", "1,2,3", []int32{1, 2, 3}},
		{"Int32[]", "[]", []int32{}},
	} {
		got, err := parseLiteral(tc.typ, tc.lit)
		if err != nil {
			t.Errorf("parseLiteral(%q,%q) error: %v", tc.typ, tc.lit, err)
			continue
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("parseLiteral(%q,%q) = %#v, want %#v", tc.typ, tc.lit, got, tc.want)
		}
	}
	if _, err := parseLiteral("Boolean", "maybe"); err == nil {
		t.Error("parseLiteral(Boolean, maybe) should fail")
	}
	if _, err := parseLiteral("Nonsense", "x"); err == nil {
		t.Error("parseLiteral with an unknown type should fail")
	}
}

func TestLiteralValueLenient(t *testing.T) {
	// §12: a malformed literal falls back to its text, so the server answers.
	if v := literalValue("Int32", "not-a-number"); v != "not-a-number" {
		t.Errorf("literalValue fallback = %#v, want the raw string", v)
	}
}

func TestParseNodeRef(t *testing.T) {
	for _, tc := range []struct {
		in  string
		ok  bool
		uri string
	}{
		{"i=85", true, ""},
		{"ns=2;s=Foo", true, ""},
		{"nsu=urn:example;s=Foo", true, "urn:example"},
		{"g=72962b91-fa75-4ae6-8d28-b404dc7daf63", true, ""},
		{"", false, ""},
		{"nonsense", false, ""},
		{"nsu=;s=Foo", false, ""},
		{"nsu=urn:example;ns=2;s=Foo", false, ""},
	} {
		ref, err := parseNodeRef(tc.in)
		if (err == nil) != tc.ok {
			t.Errorf("parseNodeRef(%q) err=%v, want ok=%v", tc.in, err, tc.ok)
			continue
		}
		if tc.ok && ref.uri != tc.uri {
			t.Errorf("parseNodeRef(%q).uri = %q, want %q", tc.in, ref.uri, tc.uri)
		}
	}
	// i=0 parses to the numeric-0 NodeId the stack treats as nil.
	ref, err := parseNodeRef("i=0")
	if err != nil {
		t.Fatalf("parseNodeRef(i=0): %v", err)
	}
	if ref.id == nil || nodeIDString(ref.id) != "i=0" {
		t.Errorf("parseNodeRef(i=0).id = %v, want i=0", ref.id)
	}
}

func TestCapabilitiesDocument(t *testing.T) {
	caps := capabilities()
	if caps["schemaVersion"] != contractVersion {
		t.Errorf("schemaVersion = %v, want %v", caps["schemaVersion"], contractVersion)
	}
	adapter := caps["adapter"].(map[string]any)
	if adapter["name"] != adapterName || adapter["version"] != adapterVersion {
		t.Errorf("adapter = %v", adapter)
	}
	// It must round-trip as JSON (the contract requires one JSON document).
	if _, err := json.Marshal(caps); err != nil {
		t.Fatalf("capabilities not JSON: %v", err)
	}
	// The stack has no PubSub: the block must say so, never fake support.
	if ps := caps["pubsub"].(map[string]any); ps["supported"] != false {
		t.Errorf("pubsub.supported = %v, want false", ps["supported"])
	}
	// Every declared client operation must be a real command.
	for _, op := range caps["clientOperations"].([]string) {
		if _, ok := commands[op]; !ok {
			t.Errorf("clientOperations lists %q, which is not a command", op)
		}
	}
}

// TestSelfTestOnBaseline builds the real baseline fixture into an unstarted
// server and checks every seeded value, as the `test` command does. The fixture
// is found relative to the package (host) or at /fixtures (the image build);
// the test skips where neither is present rather than failing.
func TestSelfTestOnBaseline(t *testing.T) {
	var src string
	for _, c := range []string{"../../fixtures/baseline/fixture.json", "/fixtures/baseline/fixture.json"} {
		if _, err := os.Stat(c); err == nil {
			src = c
			break
		}
	}
	if src == "" {
		t.Skip("baseline fixture not reachable from the test working directory")
	}
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	sub := filepath.Join(dir, "baseline")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "fixture.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	if code := selfTest(dir); code != exitOK {
		t.Fatalf("selfTest(baseline) = %d, want %d", code, exitOK)
	}
}

func TestValidateFixtureBadPath(t *testing.T) {
	if code := validateFixture([]string{filepath.Join(t.TempDir(), "nope.json")}); code != exitFixture {
		t.Errorf("validateFixture(missing) = %d, want %d", code, exitFixture)
	}
}

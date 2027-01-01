package scanossapi

import (
	"encoding/json"
	"testing"
)

func TestReachabilityCompatibilityFailureModel(t *testing.T) {
	const payload = `{
		"info_code":"UNSUPPORTED_SCHEMA",
		"info_message":"unsupported findings schema version 1.4",
		"status":{"status":"SUCCESS"}
	}`

	var response ComponentReachabilityResponse
	if err := json.Unmarshal([]byte(payload), &response); err != nil {
		t.Fatalf("unmarshal generated response: %v", err)
	}
	if response.InfoCode != "UNSUPPORTED_SCHEMA" || response.InfoMessage == nil {
		t.Fatalf("response = %+v, want explicit compatibility failure", response)
	}
}

func TestCryptoMetadataRoundTrip(t *testing.T) {
	const payload = `{"provider":"BC","futureKey":{"nested":true}}`

	var metadata CryptoFinderMetadata
	if err := json.Unmarshal([]byte(payload), &metadata); err != nil {
		t.Fatalf("unmarshal generated metadata: %v", err)
	}
	if metadata.Provider == nil || *metadata.Provider != "BC" {
		t.Fatalf("provider = %v, want BC", metadata.Provider)
	}
	if _, ok := metadata.Get("futureKey"); !ok {
		t.Fatal("unknown metadata key was not retained")
	}
	if _, ok := metadata.Get("cryptoModule"); ok {
		t.Fatal("cryptoModule was synthesized")
	}

	roundTrip, err := json.Marshal(metadata)
	if err != nil {
		t.Fatalf("marshal generated metadata: %v", err)
	}
	var raw map[string]any
	if err := json.Unmarshal(roundTrip, &raw); err != nil {
		t.Fatalf("decode round trip: %v", err)
	}
	if raw["futureKey"] == nil {
		t.Fatal("unknown metadata key was lost on round trip")
	}
}

func TestDeclaredExpressionSurvivesSDKRoundTrip(t *testing.T) {
	const expr = "(MIT OR Apache-2.0) AND Unicode-3.0"
	for _, model := range []any{&ComponentLicenseInfo{}, &LicenseEvidenceItem{}, &EvidenceLicenses{}} {
		if err := json.Unmarshal([]byte(`{"declared_expression":"(MIT OR Apache-2.0) AND Unicode-3.0"}`), model); err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(model)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]any
		if err := json.Unmarshal(encoded, &fields); err != nil || fields["declared_expression"] != expr {
			t.Fatalf("%T lost declaration: %s (%v)", model, encoded, err)
		}
	}
}

// TestRemediationItemStatus decodes a /v3/remediation/intelligence response as
// the server writes it (internal/api TestRemediationItemStatusHitsOnTheWire):
// status lands in ComponentRemediationInfo.Status, not in AdditionalProperties,
// next to the payload keys and the unchanged info_code/info_message.
func TestRemediationItemStatus(t *testing.T) {
	const payload = `{
		"components": [
			{"purl":"pkg:maven/org.example/lib@1.0.0","version":"1.0.0",
			 "status":{"code":"OK"},"risk":{"band":"healthy"}},
			{"purl":"pkg:github/acme/router@v1.8.1","version":"v1.8.1","info_code":"WARNING",
			 "info_message":"Showing results for pkg:golang/github.com/acme/router, published from this source repository",
			 "status":{"code":"OK","details":[{"severity":"info","code":"SOURCE_FALLBACK",
			   "message":"Showing results for pkg:golang/github.com/acme/router, published from this source repository",
			   "data":{"served_purl":"pkg:golang/github.com/acme/router"}}]},
			 "risk":{"band":"watch"}},
			{"purl":"pkg:npm/left-pad@1.3.0","info_code":"COMPONENT_NOT_FOUND",
			 "info_message":"Component not found in the Remediation Intelligence corpus",
			 "status":{"code":"ERROR","details":[{"severity":"error","code":"COMPONENT_NOT_FOUND",
			   "message":"Component not found in the Remediation Intelligence corpus"}]}},
			{"purl":"pkg:npm/future@1.0.0","version":"1.0.0",
			 "status":{"code":"OK","details":[{"severity":"warning","code":"SOME_FUTURE_CODE","message":"m"}]}}
		],
		"data_as_of": null,
		"status": {"status":"PARTIAL_SUCCESS","message":"Resolved 3 of 4 purls"}
	}`

	var response RemediationResponse
	if err := json.Unmarshal([]byte(payload), &response); err != nil {
		t.Fatalf("unmarshal generated response: %v", err)
	}
	if len(response.Components) != 4 {
		t.Fatalf("components = %d, want 4", len(response.Components))
	}
	for i, c := range response.Components {
		if c.Status == nil {
			t.Fatalf("item %d: Status is nil", i)
		}
		if _, ok := c.Get("status"); ok {
			t.Errorf("item %d: status also kept in AdditionalProperties", i)
		}
	}

	scored := response.Components[0]
	if scored.Status.Code != ItemStatusCodeOK || scored.Status.Details != nil {
		t.Errorf("scored status = %+v, want OK with no details", scored.Status)
	}
	if _, ok := scored.Get("risk"); !ok {
		t.Error("payload key risk not kept in AdditionalProperties")
	}

	fallback := response.Components[1]
	if fallback.Status.Code != ItemStatusCodeOK || fallback.Status.Details == nil || len(*fallback.Status.Details) != 1 {
		t.Fatalf("fallback status = %+v, want OK with one detail", fallback.Status)
	}
	d := (*fallback.Status.Details)[0]
	if d.Severity != StatusDetailSeverityInfo || d.Code != "SOURCE_FALLBACK" || d.Data == nil ||
		(*d.Data)["served_purl"] != "pkg:golang/github.com/acme/router" {
		t.Errorf("fallback detail = %+v, want info SOURCE_FALLBACK with served_purl", d)
	}
	if fallback.InfoCode == nil || *fallback.InfoCode != InfoCodeWARNING || fallback.InfoMessage == nil || d.Message != *fallback.InfoMessage {
		t.Errorf("fallback info = %v / %v, want WARNING and the detail's message", fallback.InfoCode, fallback.InfoMessage)
	}

	miss := response.Components[2]
	if miss.Status.Code != ItemStatusCodeERROR || miss.Status.Details == nil ||
		(*miss.Status.Details)[0].Severity != StatusDetailSeverityError ||
		(*miss.Status.Details)[0].Code != "COMPONENT_NOT_FOUND" {
		t.Errorf("miss status = %+v, want ERROR with a COMPONENT_NOT_FOUND error detail", miss.Status)
	}

	// Detail codes are open: an unknown one decodes like any other.
	if future := response.Components[3]; (*future.Status.Details)[0].Code != "SOME_FUTURE_CODE" {
		t.Errorf("unknown detail code not kept: %+v", future.Status)
	}
}

// A client tells an inferred NIST date, a date in force already and no NIST
// date apart, and reads the responses of an API before pqc.nist.
func TestPQCNISTStatus(t *testing.T) {
	decode := func(payload string) PQCClassification {
		t.Helper()
		var c PQCClassification
		if err := json.Unmarshal([]byte(payload), &c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	inferred := decode(`{"status":"vulnerable","family":"ECDSA","deadline":2027,
		"deadlines":[{"source":"NIST Transition Timelines","disallowed_after":2027,"citation":"c"}],
		"nist":{"status":"deprecated","basis":"inferred","missing":["curve"],"url":"https://csrc.nist.gov/projects/crypto-transitions/timelines"},
		"dataset_version":"1.9.0"}`)
	if n := inferred.Nist; n == nil || n.Status != "deprecated" || n.Basis == nil || *n.Basis != "inferred" ||
		n.Missing == nil || len(*n.Missing) != 1 || (*n.Missing)[0] != "curve" || n.Url == nil {
		t.Errorf("inferred nist = %+v", n)
	}
	if d := (*inferred.Deadlines)[0]; d.DeprecatedAfter != nil || d.DisallowedAfter == nil || *d.DisallowedAfter != 2027 {
		t.Errorf("deadline = %+v, want disallowed_after only", d)
	}
	if n := decode(`{"status":"vulnerable","nist":{"status":"undated"},"dataset_version":"1.9.0"}`).Nist; n == nil || n.Status != "undated" || n.Basis != nil || n.Missing != nil || n.Url != nil {
		t.Errorf("undated nist = %+v", n)
	}
	if n := decode(`{"status":"vulnerable","deadline":2030,"dataset_version":"1.8.0"}`).Nist; n != nil {
		t.Errorf("older response: nist = %+v, want nil", n)
	}
}

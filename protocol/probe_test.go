package protocol

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestProbeCapabilitiesAreDiscoveryAndBounded(t *testing.T) {
	want := map[string]int{
		CapabilityPrometheusListLabelNames:   ProbeMaxLabelNames,
		CapabilityPrometheusMetricMetadata:   ProbeMaxMetrics,
		CapabilityPrometheusCountLabelValues: ProbeMaxLabelValues,
	}
	found := 0
	for _, capability := range Capabilities() {
		if !IsProbeCapability(capability.Name) {
			continue
		}
		found++
		if !IsDiscoveryCapability(capability.Name) {
			t.Errorf("%s reads no telemetry, so it is discovery", capability.Name)
		}
		if capability.Limits.MaxItems != want[capability.Name] || capability.Limits.TimeoutMS == 0 || capability.Limits.MaxResultBytes == 0 {
			t.Errorf("%s limits = %+v: every probe read has an item limit, a timeout and a size limit", capability.Name, capability.Limits)
		}
		if CapabilityFamily(capability.Name) != FamilyPrometheus {
			t.Errorf("%s family = %q, want prometheus, so the datasource rule applies", capability.Name, CapabilityFamily(capability.Name))
		}
	}
	if found != len(want) {
		t.Fatalf("found %d probe capabilities, want %d", found, len(want))
	}
	if IsProbeCapability(CapabilityPrometheusListLabelValues) {
		t.Error("prometheus.list_label_values is not a probe read")
	}
}

// A probe read always names its metrics: arguments with no match[] do not parse.
func TestProbeArgsRequireAMetricFilter(t *testing.T) {
	forty := make([]string, ProbeMaxMetrics)
	fortyOne := make([]string, ProbeMaxMetrics+1)
	for i := range fortyOne {
		fortyOne[i] = fmt.Sprintf("metric_%d", i)
		if i < len(forty) {
			forty[i] = fortyOne[i]
		}
	}
	quoted := func(values []string) string {
		encoded, _ := json.Marshal(values)
		return string(encoded)
	}
	tests := []struct {
		name       string
		capability string
		args       string
		wantErr    string
	}{
		{"names: no match", CapabilityPrometheusListLabelNames, `{"datasource_uid":"p"}`, "match is required"},
		{"names: empty match", CapabilityPrometheusListLabelNames, `{"datasource_uid":"p","match":[]}`, "match is required"},
		{"names: blank selector", CapabilityPrometheusListLabelNames, `{"datasource_uid":"p","match":["  "]}`, "empty selector"},
		{"names: too many", CapabilityPrometheusListLabelNames, `{"datasource_uid":"p","match":` + quoted(fortyOne) + `}`, "more than the 40 allowed"},
		{"names: no datasource", CapabilityPrometheusListLabelNames, `{"match":["up"]}`, "datasource_uid"},
		{"names: 40 are fine", CapabilityPrometheusListLabelNames, `{"datasource_uid":"p","match":` + quoted(forty) + `}`, ""},
		{"names: a long selector", CapabilityPrometheusListLabelNames, `{"datasource_uid":"p","match":["` + strings.Repeat("a", ProbeMaxSelectorBytes+1) + `"]}`, "bytes"},
		{"names: too many bytes together", CapabilityPrometheusListLabelNames, `{"datasource_uid":"p","match":` + quoted([]string{strings.Repeat("a", 2000), strings.Repeat("b", 2000), strings.Repeat("c", 2000), strings.Repeat("d", 2000), strings.Repeat("e", 2000)}) + `}`, "more than the 8192 allowed"},
		{"count: no match", CapabilityPrometheusCountLabelValues, `{"datasource_uid":"p","label":"service"}`, "match is required"},
		{"count: no label", CapabilityPrometheusCountLabelValues, `{"datasource_uid":"p","match":["up"]}`, "label is required"},
		{"count: ok", CapabilityPrometheusCountLabelValues, `{"datasource_uid":"p","label":"service","match":["up"]}`, ""},
		{"metadata: no metrics", CapabilityPrometheusMetricMetadata, `{"datasource_uid":"p"}`, "metrics is required"},
		{"metadata: too many", CapabilityPrometheusMetricMetadata, `{"datasource_uid":"p","metrics":` + quoted(fortyOne) + `}`, "more than the 40 allowed"},
		{"metadata: blank name", CapabilityPrometheusMetricMetadata, `{"datasource_uid":"p","metrics":[""]}`, "empty name"},
		{"metadata: ok", CapabilityPrometheusMetricMetadata, `{"datasource_uid":"p","metrics":["up"]}`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseArgs(tt.capability, json.RawMessage(tt.args))
			switch {
			case tt.wantErr == "" && err != nil:
				t.Fatalf("ParseArgs: %v", err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Fatalf("ParseArgs err = %v, want it to hold %q", err, tt.wantErr)
			}
		})
	}
}

// Only the labels that name a service may have their values returned. The match is exact.
func TestServiceLabelCandidates(t *testing.T) {
	for _, label := range []string{"service", "service_name", "app", "destination_workload"} {
		if !IsServiceLabelCandidate(label) {
			t.Errorf("%s names a service", label)
		}
	}
	for _, label := range []string{"", "tenant_id", "customer", "customer_id", "email", "user", "instance", "pod", "Service", "service2", "my_service", "__name__"} {
		if IsServiceLabelCandidate(label) {
			t.Errorf("%s must never have its values returned", label)
		}
	}
	candidates := ServiceLabelCandidates()
	candidates[0] = "tenant_id"
	if IsServiceLabelCandidate("tenant_id") {
		t.Error("a caller changed the list through the copy")
	}
}

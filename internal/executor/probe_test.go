package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/tellagen/tellagen-proxy/protocol"
)

// labelRequests are the requests of a probe read that reached the label endpoints.
func labelRequests(f *fixture, suffix string) []stubRequest {
	var found []stubRequest
	for _, request := range f.stub.recorded() {
		if strings.HasSuffix(request.Path, suffix) {
			found = append(found, request)
		}
	}
	return found
}

func TestProbeLabelNamesAreScopedByTheMatchAndBoundedInTime(t *testing.T) {
	f := newFixture(t, allowAllPolicy, defaultUpdate())
	result := f.executor.Execute(context.Background(), command(t, protocol.CapabilityPrometheusListLabelNames,
		protocol.PrometheusListLabelNamesArgs{DatasourceUID: "prom-prod", Match: []string{"http_requests_total", `http_request_duration_seconds_bucket{code="500"}`}}))
	assertValid(t, result)
	if result.Status != protocol.StatusOK || result.Data.Kind != protocol.DataNames {
		t.Fatalf("result = %+v (%+v)", result, result.Error)
	}
	if got := result.Data.Names; len(got) != 4 || got[1] != "service" || !strings.Contains(got[3], "[redacted:email]") {
		t.Errorf("names = %v", got)
	}
	reads := labelRequests(f, "/api/v1/labels")
	if len(reads) != 1 {
		t.Fatalf("label name requests = %+v", f.stub.recorded())
	}
	query, err := url.ParseQuery(reads[0].Query)
	if err != nil {
		t.Fatal(err)
	}
	if got := query["match[]"]; len(got) != 2 || !strings.Contains(got[0], "http_requests_total") || !strings.Contains(got[1], "http_request_duration_seconds_bucket") {
		t.Errorf("match[] = %v: the read must carry both selectors", got)
	}
	if query.Get("start") == "" || query.Get("end") == "" {
		t.Errorf("the read has no time window: %s", reads[0].Query)
	}
}

// Without match[], or with a selector that names no metric, no call reaches Grafana.
func TestProbeReadsWithoutAMetricFilterAreRefusedBeforeAnyCall(t *testing.T) {
	tooMany := make([]string, protocol.ProbeMaxMetrics+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("metric_%d", i)
	}
	// Built by hand: the proxy must refuse these even when the sender did not check them.
	raw := func(capability, args string) protocol.Command {
		return protocol.Command{CommandID: "cmd_raw", Attempt: 1, AttemptToken: "at_raw", Capability: capability, CapabilityVersion: 1, Args: json.RawMessage(args)}
	}
	manyJSON, _ := json.Marshal(tooMany)
	tests := []struct {
		name    string
		command protocol.Command
	}{
		{"names: no match", raw(protocol.CapabilityPrometheusListLabelNames, `{"datasource_uid":"prom-prod"}`)},
		{"names: empty match", raw(protocol.CapabilityPrometheusListLabelNames, `{"datasource_uid":"prom-prod","match":[]}`)},
		{"names: a label alone", raw(protocol.CapabilityPrometheusListLabelNames, `{"datasource_uid":"prom-prod","match":["{service=\"checkout\"}"]}`)},
		{"names: every metric", raw(protocol.CapabilityPrometheusListLabelNames, `{"datasource_uid":"prom-prod","match":["{__name__=~\".+\"}"]}`)},
		{"names: too many", raw(protocol.CapabilityPrometheusListLabelNames, `{"datasource_uid":"prom-prod","match":`+string(manyJSON)+`}`)},
		{"count: no match", raw(protocol.CapabilityPrometheusCountLabelValues, `{"datasource_uid":"prom-prod","label":"service"}`)},
		{"count: a label alone", raw(protocol.CapabilityPrometheusCountLabelValues, `{"datasource_uid":"prom-prod","label":"service","match":["{job=\"api\"}"]}`)},
		{"count: not a label name", raw(protocol.CapabilityPrometheusCountLabelValues, `{"datasource_uid":"prom-prod","label":"a b","match":["up"]}`)},
		{"metadata: no metrics", raw(protocol.CapabilityPrometheusMetricMetadata, `{"datasource_uid":"prom-prod"}`)},
		{"metadata: a pattern", raw(protocol.CapabilityPrometheusMetricMetadata, `{"datasource_uid":"prom-prod","metrics":["http_.*"]}`)},
		{"metadata: too many", raw(protocol.CapabilityPrometheusMetricMetadata, `{"datasource_uid":"prom-prod","metrics":`+string(manyJSON)+`}`)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, allowAllPolicy, defaultUpdate())
			result := f.executor.Execute(context.Background(), tt.command)
			assertRejected(t, result, protocol.CodeQueryGuardFailed)
			if got := f.stub.requestCount(); got != 0 {
				t.Errorf("a refused command made %d Grafana calls: %+v", got, f.stub.recorded())
			}
		})
	}
	f := newFixture(t, allowAllPolicy, defaultUpdate())
	result := f.executor.Execute(context.Background(), command(t, protocol.CapabilityPrometheusListLabelNames,
		protocol.PrometheusListLabelNamesArgs{DatasourceUID: "prom-secret", Match: []string{"up"}}))
	assertRejected(t, result, protocol.CodePolicyDatasourceNotAllowed)
}

func TestProbeMetricMetadataReadsOneCallPerMetricAndRedactsTheHelp(t *testing.T) {
	f := newFixture(t, allowAllPolicy, defaultUpdate())
	result := f.executor.Execute(context.Background(), command(t, protocol.CapabilityPrometheusMetricMetadata,
		protocol.PrometheusMetricMetadataArgs{DatasourceUID: "prom-prod", Metrics: []string{"http_requests_total", "no_metadata_total", "http_requests_total"}}))
	assertValid(t, result)
	if result.Status != protocol.StatusOK || result.Data.Kind != protocol.DataMetricMetadata {
		t.Fatalf("result = %+v (%+v)", result, result.Error)
	}
	got := result.Data.MetricMetadata
	if len(got) != 1 || got[0].Metric != "http_requests_total" || got[0].Type != "counter" || strings.Contains(got[0].Help, "mari@") {
		t.Errorf("metadata = %+v: the first entry of a metric is kept, a metric with no metadata is left out, and the help is redacted", got)
	}
	reads := labelRequests(f, "/api/v1/metadata")
	if len(reads) != 2 {
		t.Fatalf("metadata requests = %+v, want one for each distinct metric", reads)
	}
	for _, read := range reads {
		if !strings.Contains(read.Query, "metric=") || !strings.Contains(read.Query, "limit=1") {
			t.Errorf("a metadata read must name its metric and take one: %s", read.Query)
		}
	}
}

// A label with as many values as the limit is high-cardinality. The proxy returns the count
// and no value, and it asks Grafana for no more than the limit.
func TestProbeCountLabelValuesAtTheLimitReturnsOnlyTheCount(t *testing.T) {
	f := newFixture(t, allowAllPolicy, defaultUpdate())
	f.stub.override = func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.Contains(r.URL.Path, "/api/v1/label/") {
			return false
		}
		values := make([]string, 0, 300)
		for i := range 300 {
			values = append(values, fmt.Sprintf("customer-%03d", i))
		}
		encoded, _ := json.Marshal(values)
		fmt.Fprintf(w, `{"status":"success","data":%s}`, encoded)
		return true
	}
	args := protocol.PrometheusCountLabelValuesArgs{DatasourceUID: "prom-prod", Label: "service", Match: []string{"http_requests_total"}}
	command := command(t, protocol.CapabilityPrometheusCountLabelValues, args)
	command.Limits = protocol.Limits{MaxItems: 50}
	result := f.executor.Execute(context.Background(), command)
	assertValid(t, result)
	if result.Status != protocol.StatusOK || result.Data.Kind != protocol.DataLabelValueCount || result.Data.LabelValueCount == nil {
		t.Fatalf("result = %+v (%+v)", result, result.Error)
	}
	count := result.Data.LabelValueCount
	if !count.HighCardinality || count.Count != 50 || len(count.Values) != 0 || !result.Truncated {
		t.Errorf("count = %+v truncated %v, want 50 as a lower bound, high-cardinality, no values, truncated", count, result.Truncated)
	}
	encoded, _ := json.Marshal(result)
	if strings.Contains(string(encoded), "customer-") {
		t.Errorf("a value left the proxy: %s", encoded)
	}
	reads := labelRequests(f, "/values")
	if len(reads) != 1 {
		t.Fatalf("requests = %+v", f.stub.recorded())
	}
	if query, _ := url.ParseQuery(reads[0].Query); !strings.Contains(query.Get("match[]"), "http_requests_total") || query.Get("start") == "" {
		t.Errorf("the count read is not scoped: %s", reads[0].Query)
	}
}

// Under the limit, the values of a service label come back; the values of any other label do not.
func TestProbeCountLabelValuesReturnsValuesOnlyForAServiceLabel(t *testing.T) {
	tests := []struct {
		label      string
		wantValues bool
	}{
		{"service", true},
		{"app", true},
		{"customer_id", false},
		{"tenant_id", false},
		{"pod", false},
	}
	for _, tt := range tests {
		t.Run(tt.label, func(t *testing.T) {
			f := newFixture(t, allowAllPolicy, defaultUpdate())
			result := f.executor.Execute(context.Background(), command(t, protocol.CapabilityPrometheusCountLabelValues,
				protocol.PrometheusCountLabelValuesArgs{DatasourceUID: "prom-prod", Label: tt.label, Match: []string{"http_requests_total"}}))
			assertValid(t, result)
			if result.Status != protocol.StatusOK || result.Data.LabelValueCount == nil {
				t.Fatalf("result = %+v (%+v)", result, result.Error)
			}
			count := result.Data.LabelValueCount
			if count.Count != 3 || count.HighCardinality || (len(count.Values) > 0) != tt.wantValues {
				t.Errorf("count = %+v, want 3 values counted and values returned: %v", count, tt.wantValues)
			}
			encoded, _ := json.Marshal(result)
			if tt.wantValues && strings.Contains(string(encoded), "mari@") {
				t.Errorf("a value was not redacted: %s", encoded)
			}
			if !tt.wantValues && (strings.Contains(string(encoded), "checkout") || strings.Contains(string(encoded), "payments")) {
				t.Errorf("a value of %s left the proxy: %s", tt.label, encoded)
			}
		})
	}
}

// The Prometheus client sends the label names call as a POST first. The proxy sends no POST
// but the query, so that one call leaves as a GET with the form in the query string. Another
// POST, on the same path with another body or on another path, is still refused.
func TestLabelNamesPostLeavesAsAGetAndNoOtherPostPasses(t *testing.T) {
	stub := newStubGrafana(t)
	base, err := url.Parse(stub.URL)
	if err != nil {
		t.Fatal(err)
	}
	const form = "application/x-www-form-urlencoded"
	tests := []struct {
		name        string
		path        string
		contentType string
		allowed     bool
	}{
		{"resources route", "/api/datasources/uid/prom-prod/resources/api/v1/labels", form, true},
		{"proxy route by uid", "/api/datasources/proxy/uid/prom-prod/api/v1/labels", form, true},
		{"proxy route by id", "/api/datasources/proxy/7/api/v1/labels", form, true},
		{"under a sub path", "/grafana/api/datasources/uid/prom-prod/resources/api/v1/labels", form, true},
		{"series", "/api/datasources/uid/prom-prod/resources/api/v1/series", form, false},
		{"labels of no datasource", "/api/v1/labels", form, false},
		{"a write behind the same suffix", "/api/dashboards/db/api/v1/labels", form, false},
		{"another body", "/api/datasources/uid/prom-prod/resources/api/v1/labels", "application/json", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := &readOnlyTransport{next: http.DefaultTransport, scheme: base.Scheme, host: base.Host, queryPath: "/api/ds/query"}
			request, err := http.NewRequest(http.MethodPost, stub.URL+tt.path, strings.NewReader("match%5B%5D=up&start=1"))
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Content-Type", tt.contentType)
			before := stub.requestCount()
			response, err := transport.RoundTrip(request)
			if !tt.allowed {
				if err == nil {
					_ = response.Body.Close()
					t.Fatal("RoundTrip() passed")
				}
				if !transport.outcome().refused || stub.requestCount() != before {
					t.Errorf("the refusal was not recorded, or the request reached Grafana")
				}
				return
			}
			if err != nil {
				t.Fatalf("RoundTrip() error = %v", err)
			}
			_ = response.Body.Close()
			sent := stub.recorded()[before:]
			if len(sent) != 1 || sent[0].Method != http.MethodGet || sent[0].Body != "" {
				t.Fatalf("sent = %+v, want one GET with no body", sent)
			}
			if query, _ := url.ParseQuery(sent[0].Query); query.Get("match[]") != "up" || query.Get("start") != "1" {
				t.Errorf("the form did not move to the query: %s", sent[0].Query)
			}
		})
	}
}

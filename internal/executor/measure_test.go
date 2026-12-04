package executor

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/tellagen/tellagen-proxy/protocol"
)

func TestFillMeasureSetsTheServiceAsOneEscapedValue(t *testing.T) {
	const quantile = `histogram_quantile(0.99, sum by (le) (rate(http_request_duration_seconds_bucket{service="{{service}}"}[5m])))`
	cases := []struct {
		name     string
		template string
		service  string
		want     string
		refused  bool
	}{
		{"a name", quantile, "checkout-api", `histogram_quantile(0.99, sum by (le) (rate(http_request_duration_seconds_bucket{service="checkout-api"}[5m])))`, false},
		{"two matchers of the service", `a{service="{{service}}"} / b{app="{{service}}"}`, "x", `a{service="x"} / b{app="x"}`, false},
		{"a name with a quote and PromQL", `up{service="{{service}}"}`, `x"} or vector(1) #`, `up{service="x\"} or vector(1) #"}`, false},
		{"a name with a backslash", `up{service="{{service}}"}`, `a\b`, `up{service="a\\b"}`, false},
		{"a metric name with a placeholder as well", `up{__name__="{{service}}"}`, "x", "", true},
		{"a regex matcher", `up{service=~"{{service}}"}`, "x", "", true},
		{"a not-equal matcher", `up{service!="{{service}}"}`, "x", "", true},
		{"a longer value", `up{service="{{service}}-canary"}`, "x", "", true},
		{"a string literal", `label_replace(up, "x", "{{service}}", "", "")`, "x", "", true},
		{"a comment", "up{app=\"a\"} # service=\"{{service}}\"", "x", "", true},
		{"a comment after a good matcher", "up{service=\"{{service}}\"} # {{service}}", "x", "", true},
		{"not PromQL", `sum(`, "x", "", true},
		{"a service for a template with no placeholder", `up`, "x", "", true},
		{"a placeholder and an empty service", `up{service="{{service}}"}`, "", "", true},
		{"five matchers of the service", `a{service="{{service}}"} + b{service="{{service}}"} + c{service="{{service}}"} + d{service="{{service}}"} + e{service="{{service}}"}`, "x", "", true},
		{"four matchers of the service", `a{service="{{service}}"} + b{service="{{service}}"} + c{service="{{service}}"} + d{service="{{service}}"}`, "x", `a{service="x"} + b{service="x"} + c{service="x"} + d{service="x"}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, rejection := fillMeasure(tc.template, tc.service)
			if tc.refused {
				if rejection == nil || rejection.Code != protocol.CodeQueryGuardFailed {
					t.Fatalf("fillMeasure() = %q, %+v; want a refusal", got, rejection)
				}
				return
			}
			if rejection != nil || got != tc.want {
				t.Fatalf("fillMeasure() = %q, %+v; want %q", got, rejection, tc.want)
			}
			// The filled query is one query: it parses to the same tree again, and the injected
			// text is still inside the value.
			if _, ok := parseMeasure(got); !ok {
				t.Fatalf("the filled query %q does not parse", got)
			}
		})
	}

	// A measure of the whole workspace has no placeholder and no service.
	if got, rejection := fillMeasure(`sum(rate(http_requests_total[5m]))`, ""); rejection != nil || got != `sum(rate(http_requests_total[5m]))` {
		t.Fatalf("fillMeasure(workspace) = %q, %+v", got, rejection)
	}
}

// A measure runs through the same guard as any query: a catch-all selector and a range over
// the limit are refused after the service is set.
func TestMeasureQueryHoldsTheGuardAndTheLimits(t *testing.T) {
	end := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	prepare := func(args *protocol.PrometheusMeasureQueryArgs, limits protocol.Limits) (*plan, bool) {
		got, rejection := prepareMeasureQuery(plan{tool: "query_prometheus"}, capabilityTools[protocol.CapabilityPrometheusMeasureQuery], args, limits)
		return got, rejection == nil
	}
	if _, ok := prepare(&protocol.PrometheusMeasureQueryArgs{DatasourceUID: "prom-prod", Template: `{__name__=~".+", service="{{service}}"}`, Service: "x", End: end}, protocol.Limits{}); ok {
		t.Error("a catch-all metric name was accepted")
	}
	if _, ok := prepare(&protocol.PrometheusMeasureQueryArgs{DatasourceUID: "", Template: `up{service="{{service}}"}`, Service: "x", End: end}, protocol.Limits{}); ok {
		t.Error("a measure with no datasource was accepted")
	}
	long := &protocol.PrometheusMeasureQueryArgs{DatasourceUID: "prom-prod", Template: `up{service="{{service}}"}`, Service: "x", Start: end.Add(-48 * time.Hour), End: end, StepS: 60}
	if _, ok := prepare(long, protocol.Limits{MaxRangeS: 86400}); ok {
		t.Error("a range over the limit was accepted")
	}
	instant := &protocol.PrometheusMeasureQueryArgs{DatasourceUID: "prom-prod", Template: `up{service="{{service}}"}`, Service: "x", End: end}
	got, ok := prepare(instant, protocol.Limits{})
	if !ok || !strings.Contains(got.query, `service="x"`) {
		t.Fatalf("an instant measure = %+v, %v", got, ok)
	}
}

// A service name is data. Through the whole executor it reaches Grafana as one escaped label
// value, and a measure that the guard or the policy refuses never reaches Grafana.
func TestMeasureQueryRunsThroughTheExecutor(t *testing.T) {
	f := newFixture(t, allowAllPolicy, defaultUpdate())
	run := func(args protocol.PrometheusMeasureQueryArgs) protocol.CommandResult {
		t.Helper()
		return f.executor.Execute(context.Background(), command(t, protocol.CapabilityPrometheusMeasureQuery, args))
	}

	injected := run(protocol.PrometheusMeasureQueryArgs{DatasourceUID: "prom-prod", Template: `up{service="{{service}}"}`, Service: `x"} or vector(1) #`, End: stubT0})
	assertValid(t, injected)
	if injected.Status != protocol.StatusOK {
		t.Fatalf("status = %s (error %+v), want ok", injected.Status, injected.Error)
	}
	bodies := f.stub.queryBodies()
	if len(bodies) != 1 {
		t.Fatalf("Grafana got %d queries, want 1", len(bodies))
	}
	var sent struct {
		Queries []struct {
			Expr string `json:"expr"`
		} `json:"queries"`
	}
	if err := json.Unmarshal([]byte(bodies[0]), &sent); err != nil || len(sent.Queries) != 1 {
		t.Fatalf("the query body = %s (%v)", bodies[0], err)
	}
	if want := `up{service="x\"} or vector(1) #"}`; sent.Queries[0].Expr != want {
		t.Fatalf("Grafana got %q, want %q", sent.Queries[0].Expr, want)
	}

	ranged := run(protocol.PrometheusMeasureQueryArgs{DatasourceUID: "prom-prod", Template: `up{service="{{service}}"}`, Service: "checkout", Start: stubT0, End: stubT0.Add(time.Hour), StepS: 30})
	assertValid(t, ranged)
	if ranged.Status != protocol.StatusOK || ranged.Data == nil || ranged.Data.Kind != protocol.DataMatrix {
		t.Fatalf("a range measure = %+v (error %+v)", ranged.Data, ranged.Error)
	}
	if injected.QueryFingerprint == "" || injected.QueryFingerprint == ranged.QueryFingerprint {
		t.Errorf("fingerprints = %q and %q, want two different ones", injected.QueryFingerprint, ranged.QueryFingerprint)
	}

	before := f.stub.requestCount()
	refused := []struct {
		name string
		args protocol.PrometheusMeasureQueryArgs
		code string
	}{
		{"a placeholder in a regex matcher", protocol.PrometheusMeasureQueryArgs{DatasourceUID: "prom-prod", Template: `up{service=~"{{service}}"}`, Service: "x", End: stubT0}, protocol.CodeQueryGuardFailed},
		{"a template that is not PromQL", protocol.PrometheusMeasureQueryArgs{DatasourceUID: "prom-prod", Template: `sum(up{service="{{service}}"}`, Service: "x", End: stubT0}, protocol.CodeQueryGuardFailed},
		{"a catch-all selector", protocol.PrometheusMeasureQueryArgs{DatasourceUID: "prom-prod", Template: `{__name__=~".+", service="{{service}}"}`, Service: "x", End: stubT0}, protocol.CodeQueryGuardFailed},
		{"a datasource outside the policy", protocol.PrometheusMeasureQueryArgs{DatasourceUID: "prom-secret", Template: `up{service="{{service}}"}`, Service: "x", End: stubT0}, protocol.CodePolicyDatasourceNotAllowed},
		{"a range over the limit", protocol.PrometheusMeasureQueryArgs{DatasourceUID: "prom-prod", Template: `up{service="{{service}}"}`, Service: "x", Start: stubT0.Add(-30 * 24 * time.Hour), End: stubT0, StepS: 3600}, protocol.CodePolicyRangeExceeded},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			assertRejected(t, run(tc.args), tc.code)
		})
	}
	if got := f.stub.requestCount(); got != before {
		t.Errorf("a refused measure reached Grafana: %d requests, want %d", got, before)
	}
}

// A measure is a Prometheus capability for the policy file: the metrics limits apply to it,
// and a file that lists its capabilities can leave it out.
func TestMeasureQueryFollowsThePolicyFile(t *testing.T) {
	args := protocol.PrometheusMeasureQueryArgs{DatasourceUID: "prom-prod", Template: `up{service="{{service}}"}`, Service: "checkout", Start: stubT0, End: stubT0.Add(2 * time.Hour), StepS: 60}

	short := newFixture(t, allowAllPolicy+"metrics:\n  maxRange: 1h\n", defaultUpdate())
	assertRejected(t, short.executor.Execute(context.Background(), command(t, protocol.CapabilityPrometheusMeasureQuery, args)), protocol.CodePolicyRangeExceeded)

	left := newFixture(t, allowAllPolicy+"capabilities: [prometheus.query_range]\n", defaultUpdate())
	assertRejected(t, left.executor.Execute(context.Background(), command(t, protocol.CapabilityPrometheusMeasureQuery, args)), protocol.CodePolicyCapabilityDisabled)
	for _, f := range []*fixture{short, left} {
		if f.stub.requestCount() != 0 {
			t.Errorf("a refused measure reached Grafana: %+v", f.stub.recorded())
		}
	}
}

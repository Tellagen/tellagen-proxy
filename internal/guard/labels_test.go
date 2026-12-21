package guard

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/tellagen/tellagen-proxy/protocol"
)

func TestCheckProbeMatch(t *testing.T) {
	tooMany := make([]string, protocol.ProbeMaxMetrics+1)
	atTheMost := make([]string, protocol.ProbeMaxMetrics)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("metric_%d", i)
		if i < len(atTheMost) {
			atTheMost[i] = tooMany[i]
		}
	}
	tests := []struct {
		name    string
		match   []string
		refused string
		want    []string
	}{
		{name: "a metric name", match: []string{"http_requests_total"}, want: []string{"http_requests_total"}},
		{name: "a name with a label", match: []string{`http_requests_total{code="500"}`}, want: []string{`http_requests_total{code="500"}`}},
		{name: "an exact name matcher", match: []string{`{__name__="up"}`}, want: []string{`{__name__="up"}`}},
		{name: "a name pattern beside an exact matcher", match: []string{`{__name__=~"http_.+",job="api"}`}, want: []string{`{__name__=~"http_.+",job="api"}`}},
		{name: "a metric name with dots, in quotes", match: []string{`{"http.server.request.duration"}`}, want: []string{`{__name__="http.server.request.duration"}`}},
		{name: "two metrics", match: []string{"a_total", "b_total"}, want: []string{"a_total", "b_total"}},
		{name: "a duplicate counts once", match: []string{"a_total", "a_total"}, want: []string{"a_total"}},
		{name: "forty metrics", match: atTheMost, want: atTheMost},

		{name: "no match at all", match: nil, refused: "match[] is required"},
		{name: "an empty list", match: []string{}, refused: "match[] is required"},
		{name: "forty-one metrics", match: tooMany, refused: "more than the 40 allowed"},
		{name: "too many bytes together", match: []string{"a" + strings.Repeat("a", 2000), "b" + strings.Repeat("b", 2000), "c" + strings.Repeat("c", 2000), "d" + strings.Repeat("d", 2000), "e" + strings.Repeat("e", 2000)}, refused: "more than the 8192 allowed"},
		{name: "an empty selector", match: []string{""}, refused: "empty"},
		{name: "a blank selector", match: []string{"   "}, refused: "empty"},
		{name: "a label and no metric", match: []string{`{service="checkout"}`}, refused: "names no metric"},
		{name: "a label pattern and no metric", match: []string{`{job=~"api.*"}`}, refused: "no metric name and no exact matcher"},
		{name: "a name pattern alone", match: []string{`{__name__=~"http_.+"}`}, refused: "no metric name and no exact matcher"},
		{name: "a name pattern that selects every metric", match: []string{`{__name__=~".+"}`}, refused: "matches every metric"},
		{name: "every metric but one", match: []string{`{__name__!="up",service="x"}`}, refused: "names no metric"},
		{name: "one bad selector among good ones", match: []string{"up", `{job=~".+"}`}, refused: "no metric name and no exact matcher"},
		{name: "not a selector", match: []string{`sum(up)`}, refused: "is not a selector"},
		{name: "a range", match: []string{`up[5m]`}, refused: "is not a selector"},
		{name: "an offset", match: []string{`up offset 1h`}, refused: "is not a selector"},
		{name: "does not parse", match: []string{`up{`}, refused: "does not parse"},
		{name: "too long", match: []string{`up{job="` + strings.Repeat("a", MaxQueryBytes) + `"}`}, refused: "more than the 8192 allowed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, rejection := CheckProbeMatch(tt.match)
			if tt.refused != "" {
				if rejection == nil || !strings.Contains(rejection.Message, tt.refused) {
					t.Fatalf("CheckProbeMatch = %v, %+v, want a refusal holding %q", got, rejection, tt.refused)
				}
				if rejection.Code != protocol.CodeQueryGuardFailed {
					t.Errorf("code = %q", rejection.Code)
				}
				return
			}
			if rejection != nil {
				t.Fatalf("CheckProbeMatch refused: %+v", rejection)
			}
			if !slices.Equal(got, tt.want) {
				t.Fatalf("selectors = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCheckMetricNames(t *testing.T) {
	if got, rejection := CheckMetricNames([]string{"up", "http_requests_total", "up", "job:rate5m"}); rejection != nil || !slices.Equal(got, []string{"up", "http_requests_total", "job:rate5m"}) {
		t.Fatalf("CheckMetricNames = %v, %+v", got, rejection)
	}
	tooMany := make([]string, protocol.ProbeMaxMetrics+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("metric_%d", i)
	}
	for name, metrics := range map[string][]string{
		"none":       nil,
		"too many":   tooMany,
		"a pattern":  {"http_.*"},
		"a selector": {`up{job="api"}`},
		"empty":      {""},
		"a space":    {"up "},
	} {
		if _, rejection := CheckMetricNames(metrics); rejection == nil {
			t.Errorf("%s: want a refusal", name)
		}
	}
}

func values(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("value-%04d", i)
	}
	return out
}

// A label with as many values as the limit, or more, is high-cardinality: the answer is the
// count and holds no value, whatever the label is called.
func TestCountLabelValuesAtTheLimitReturnsOnlyTheCount(t *testing.T) {
	for _, label := range []string{"service", "customer_id"} {
		for _, n := range []int{200, 201, 1500} {
			answer := CountLabelValues(label, values(n), 200)
			if !answer.HighCardinality || answer.Count != n || len(answer.Values) != 0 || answer.Label != label {
				t.Errorf("%s with %d values and a limit of 200: %+v, want the count and no values", label, n, answer)
			}
		}
	}
	// With no limit nothing but the count goes out.
	if answer := CountLabelValues("service", values(3), 0); !answer.HighCardinality || len(answer.Values) != 0 {
		t.Errorf("with no limit: %+v", answer)
	}
}

// Under the limit only a service label candidate gets its values back. Any other label is
// answered with the count alone, because a value can hold a customer name.
func TestCountLabelValuesReturnsValuesOnlyForServiceLabels(t *testing.T) {
	names := []string{"payments", "checkout", "checkout", "search"}
	answer := CountLabelValues("service", names, 200)
	if answer.HighCardinality || answer.Count != 3 || !slices.Equal(answer.Values, []string{"checkout", "payments", "search"}) {
		t.Errorf("service: %+v, want 3 sorted distinct values", answer)
	}
	for _, label := range []string{"tenant_id", "customer", "email", "user", "instance", "__name__", "Service"} {
		answer := CountLabelValues(label, []string{"acme-corp", "mari@example.ee"}, 200)
		if answer.HighCardinality || answer.Count != 2 || len(answer.Values) != 0 {
			t.Errorf("%s: %+v, want the count and no values", label, answer)
		}
	}
	if answer := CountLabelValues("service", nil, 200); answer.Count != 0 || answer.HighCardinality || len(answer.Values) != 0 {
		t.Errorf("no values: %+v", answer)
	}
}

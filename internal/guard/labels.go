package guard

import (
	"regexp"
	"slices"

	"github.com/prometheus/prometheus/model/labels"
	"github.com/prometheus/prometheus/promql/parser"

	"github.com/tellagen/tellagen-proxy/protocol"
)

// CheckProbeMatch checks match[] of a probe read and returns the selectors printed back from
// their parsed form, without duplicates. It refuses a call with no selector, with more than
// protocol.ProbeMaxMetrics, and a selector that does not name a metric: a probe is always
// scoped by a metric filter, so {service="checkout"} alone, or a name pattern that matches
// every metric, is not enough.
func CheckProbeMatch(match []string) ([]string, *Rejection) {
	switch {
	case len(match) == 0:
		return nil, refused("match[] is required. Name the metrics to read, such as http_requests_total")
	case len(match) > protocol.ProbeMaxMetrics:
		return nil, refused("match[] has %d selectors, more than the %d allowed", len(match), protocol.ProbeMaxMetrics)
	}
	total := 0
	for _, selector := range match {
		total += len(selector)
	}
	if total > protocol.ProbeMaxMatchBytes {
		return nil, refused("match[] has %d bytes, more than the %d allowed", total, protocol.ProbeMaxMatchBytes)
	}
	checked := make([]string, 0, len(match))
	for _, selector := range match {
		vector, rejection := parseProbeSelector(selector)
		if rejection != nil {
			return nil, rejection
		}
		if printed := vector.String(); !slices.Contains(checked, printed) {
			checked = append(checked, printed)
		}
	}
	return checked, nil
}

func parseProbeSelector(selector string) (*parser.VectorSelector, *Rejection) {
	if rejection := checkLength("selector", selector); rejection != nil {
		return nil, rejection
	}
	tree, rejection := parsePromQL(selector)
	if rejection != nil {
		return nil, rejection
	}
	vector, ok := tree.(*parser.VectorSelector)
	if !ok || vector.Timestamp != nil || vector.StartOrEnd != 0 || vector.OriginalOffset != 0 {
		return nil, refused("%q is not a selector such as http_requests_total or http_requests_total{code=\"500\"}", truncateForMessage(selector))
	}
	if rejection := checkVectorSelector(vector.Name, vector.LabelMatchers); rejection != nil {
		return nil, rejection
	}
	if !namesAMetric(vector) {
		return nil, refused("the selector %s names no metric. Name one, such as http_requests_total", describeMatchers(vector.LabelMatchers))
	}
	return vector, nil
}

// namesAMetric reports whether a selector holds a metric filter: a metric name, an exact
// __name__ matcher, or a __name__ pattern that does not select every metric (the caller has
// already refused one that does).
func namesAMetric(vector *parser.VectorSelector) bool {
	if vector.Name != "" {
		return true
	}
	for _, matcher := range vector.LabelMatchers {
		if matcher.Name != metricNameLabel {
			continue
		}
		switch matcher.Type {
		case labels.MatchEqual:
			if matcher.Value != "" {
				return true
			}
		case labels.MatchRegexp:
			if !matcher.Matches("") {
				return true
			}
		}
	}
	return false
}

var metricNamePattern = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*$`)

// CheckMetricNames checks the names of a metadata read: one to protocol.ProbeMaxMetrics
// exact metric names, with no selector and no pattern. It returns the names without
// duplicates.
func CheckMetricNames(metrics []string) ([]string, *Rejection) {
	switch {
	case len(metrics) == 0:
		return nil, refused("metrics is required. Name the metrics to read")
	case len(metrics) > protocol.ProbeMaxMetrics:
		return nil, refused("metrics has %d names, more than the %d allowed", len(metrics), protocol.ProbeMaxMetrics)
	}
	checked := make([]string, 0, len(metrics))
	for _, metric := range metrics {
		if len(metric) > 256 || !metricNamePattern.MatchString(metric) {
			return nil, refused("%q is not a metric name", truncateForMessage(metric))
		}
		if !slices.Contains(checked, metric) {
			checked = append(checked, metric)
		}
	}
	return checked, nil
}

// CountLabelValues turns the values a source returned for one label into the answer of
// prometheus.count_label_values. limit is the most values that the read asked for. A label
// that has as many values as the limit, or more, is high-cardinality: the answer is the count
// alone and holds no value. Under the limit the count comes with the values only when the
// label is a service label candidate; for any other label (tenant_id, customer, email) the
// answer is the count alone, because a value can hold a customer name. With no limit nothing
// is returned but the count of what the source sent, marked high-cardinality, so a caller
// that forgot the limit still sees no value.
func CountLabelValues(label string, values []string, limit int) protocol.LabelValueCount {
	distinct := slices.Clone(values)
	slices.Sort(distinct)
	distinct = slices.Compact(distinct)
	answer := protocol.LabelValueCount{Label: label, Count: len(distinct)}
	if limit <= 0 || len(distinct) >= limit {
		answer.HighCardinality = true
		return answer
	}
	if protocol.IsServiceLabelCandidate(label) {
		answer.Values = distinct
	}
	return answer
}

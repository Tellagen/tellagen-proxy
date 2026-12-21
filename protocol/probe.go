package protocol

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// The three probe reads show which labels and metadata a metric has. Each one names its
// metrics, so it never reads a whole datasource, and has a limit on what it returns.
//
// A label value can hold a customer name, an email or an id. The proxy returns values only
// for the service label candidates below. For any other label the answer is the count alone.
const (
	// CapabilityPrometheusListLabelNames lists the label names of the series that match
	// match[]. It needs at least one selector and takes at most ProbeMaxMetrics.
	CapabilityPrometheusListLabelNames = "prometheus.list_label_names"
	// CapabilityPrometheusMetricMetadata reads the type, unit and help of up to ProbeMaxMetrics
	// named metrics.
	CapabilityPrometheusMetricMetadata = "prometheus.metric_metadata"
	// CapabilityPrometheusCountLabelValues counts the values of one label on the series that
	// match match[]. At the limit it says "high cardinality" and returns no values.
	CapabilityPrometheusCountLabelValues = "prometheus.count_label_values"
)

const (
	// ProbeMaxMetrics is the most metrics (selectors of match[], or names of metrics) one
	// probe command may name.
	ProbeMaxMetrics = 40
	// ProbeMaxLabelNames is the ceiling of label names one command returns.
	ProbeMaxLabelNames = 200
	// ProbeMaxLabelValues is the ceiling of the limit of a count: a label with this many
	// values or more is high-cardinality. A caller can only lower it.
	ProbeMaxLabelValues = 1000
	// ProbeMaxSelectorBytes is the longest selector of match[].
	ProbeMaxSelectorBytes = 2048
	// ProbeMaxMatchBytes is the most bytes of all the selectors of match[] together, so the
	// request that reaches the datasource stays small.
	ProbeMaxMatchBytes = 8192
)

// IsProbeCapability reports whether a capability is one of the three probe reads.
func IsProbeCapability(name string) bool {
	switch name {
	case CapabilityPrometheusListLabelNames, CapabilityPrometheusMetricMetadata, CapabilityPrometheusCountLabelValues:
		return true
	}
	return false
}

// serviceLabelCandidates are the labels that name a service on the usual stacks: Istio and
// Envoy (destination_workload), Kubernetes (app, workload), OpenTelemetry (service_name) and
// plain exporters (service). They are the only labels whose values the proxy returns. A
// label such as tenant_id or customer is never in this list.
var serviceLabelCandidates = []string{
	"service", "service_name", "app", "application", "workload", "destination_workload", "destination_service_name",
}

// ServiceLabelCandidates returns the labels whose values a probe read may return.
func ServiceLabelCandidates() []string {
	return slices.Clone(serviceLabelCandidates)
}

// IsServiceLabelCandidate reports whether the proxy may return the values of a label. The
// match is exact: customer_service and service2 are not candidates.
func IsServiceLabelCandidate(label string) bool {
	return slices.Contains(serviceLabelCandidates, label)
}

// checkProbeMatch checks the shape of match[]. The guard of the proxy parses the selectors.
func checkProbeMatch(match []string) error {
	switch {
	case len(match) == 0:
		return errors.New("match is required: name the metrics to read")
	case len(match) > ProbeMaxMetrics:
		return fmt.Errorf("match names %d metrics, more than the %d allowed", len(match), ProbeMaxMetrics)
	}
	total := 0
	for _, selector := range match {
		if strings.TrimSpace(selector) == "" {
			return errors.New("match holds an empty selector")
		}
		if len(selector) > ProbeMaxSelectorBytes {
			return fmt.Errorf("a selector of match has %d bytes, more than the %d allowed", len(selector), ProbeMaxSelectorBytes)
		}
		total += len(selector)
	}
	if total > ProbeMaxMatchBytes {
		return fmt.Errorf("match has %d bytes, more than the %d allowed", total, ProbeMaxMatchBytes)
	}
	return nil
}

// PrometheusListLabelNamesArgs are the arguments of prometheus.list_label_names.
type PrometheusListLabelNamesArgs struct {
	DatasourceUID string `json:"datasource_uid"`
	// Match holds one to ProbeMaxMetrics selectors, each naming a metric, such as
	// http_requests_total or http_requests_total{code="500"}.
	Match []string `json:"match"`
}

// Validate implements the check ParseArgs makes after it decodes the arguments.
func (a *PrometheusListLabelNamesArgs) Validate() error {
	if strings.TrimSpace(a.DatasourceUID) == "" {
		return errors.New("datasource_uid is required")
	}
	return checkProbeMatch(a.Match)
}

// Summary implements Args.
func (a *PrometheusListLabelNamesArgs) Summary() ArgsSummary {
	return ArgsSummary{DatasourceUID: a.DatasourceUID, Query: strings.Join(a.Match, " ")}
}

// PrometheusMetricMetadataArgs are the arguments of prometheus.metric_metadata.
type PrometheusMetricMetadataArgs struct {
	DatasourceUID string `json:"datasource_uid"`
	// Metrics holds one to ProbeMaxMetrics metric names. A name is exact: no selector, no
	// pattern.
	Metrics []string `json:"metrics"`
}

// Validate implements the check ParseArgs makes after it decodes the arguments.
func (a *PrometheusMetricMetadataArgs) Validate() error {
	if strings.TrimSpace(a.DatasourceUID) == "" {
		return errors.New("datasource_uid is required")
	}
	switch {
	case len(a.Metrics) == 0:
		return errors.New("metrics is required: name the metrics to read")
	case len(a.Metrics) > ProbeMaxMetrics:
		return fmt.Errorf("metrics names %d metrics, more than the %d allowed", len(a.Metrics), ProbeMaxMetrics)
	}
	for _, metric := range a.Metrics {
		if strings.TrimSpace(metric) == "" {
			return errors.New("metrics holds an empty name")
		}
	}
	return nil
}

// Summary implements Args.
func (a *PrometheusMetricMetadataArgs) Summary() ArgsSummary {
	return ArgsSummary{DatasourceUID: a.DatasourceUID, Query: strings.Join(a.Metrics, " ")}
}

// PrometheusCountLabelValuesArgs are the arguments of prometheus.count_label_values.
type PrometheusCountLabelValuesArgs struct {
	DatasourceUID string `json:"datasource_uid"`
	Label         string `json:"label"`
	// Match holds one to ProbeMaxMetrics selectors, as for prometheus.list_label_names.
	Match []string `json:"match"`
}

// Validate implements the check ParseArgs makes after it decodes the arguments.
func (a *PrometheusCountLabelValuesArgs) Validate() error {
	if strings.TrimSpace(a.DatasourceUID) == "" {
		return errors.New("datasource_uid is required")
	}
	if strings.TrimSpace(a.Label) == "" {
		return errors.New("label is required")
	}
	return checkProbeMatch(a.Match)
}

// Summary implements Args.
func (a *PrometheusCountLabelValuesArgs) Summary() ArgsSummary {
	return ArgsSummary{DatasourceUID: a.DatasourceUID, Query: strings.TrimSpace(a.Label + " " + strings.Join(a.Match, " "))}
}

// MetricMetadata is what a Prometheus-compatible source says about one metric. A metric the
// source knows nothing about is left out of the answer.
type MetricMetadata struct {
	Metric string `json:"metric"`
	// Type is counter, gauge, histogram, gaugehistogram, summary, info, stateset or unknown.
	Type string `json:"type"`
	Unit string `json:"unit,omitempty"`
	Help string `json:"help,omitempty"`
}

// LabelValueCount answers prometheus.count_label_values.
type LabelValueCount struct {
	Label string `json:"label"`
	// Count is how many values the label has. When HighCardinality is set, the proxy stopped
	// reading at the limit, so Count is the limit and the label has at least that many.
	Count           int  `json:"count"`
	HighCardinality bool `json:"high_cardinality,omitempty"`
	// Values is set only when the label is a service label candidate and its count is under
	// the limit. For any other label the answer is the count alone.
	Values []string `json:"values,omitempty"`
}

package executor

import (
	"encoding/json"
	"strings"
	"time"

	mcpgrafana "github.com/grafana/mcp-grafana/v2"

	"github.com/tellagen/tellagen-proxy/internal/guard"
	"github.com/tellagen/tellagen-proxy/protocol"
)

// The label reads look back one hour, because a label read over all time is expensive on a
// large datasource.
const (
	probeFrom = "now-1h"
	probeTo   = "now"
)

// probeLimit is the limit of one probe read: the narrowest of the binary, the policy file and
// the command. It is never zero, so a read is never open-ended.
func probeLimit(limits protocol.Limits, ceiling int) int {
	if limits.MaxItems <= 0 {
		return ceiling
	}
	return min(limits.MaxItems, ceiling)
}

func prepareProbeLabelNames(p plan, tool *mcpgrafana.Tool, args *protocol.PrometheusListLabelNamesArgs, limits protocol.Limits) (*plan, *guard.Rejection) {
	if rejection := requireDatasource(args.DatasourceUID); rejection != nil {
		return nil, rejection
	}
	match, rejection := guard.CheckProbeMatch(args.Match)
	if rejection != nil {
		return nil, rejection
	}
	limits.MaxItems = probeLimit(limits, protocol.ProbeMaxLabelNames)
	p.query = strings.Join(match, " ")
	toolArgs := map[string]any{
		"datasourceUid": args.DatasourceUID, "matches": match, "limit": limits.MaxItems + 1,
		"startRfc3339": probeFrom, "endRfc3339": probeTo,
	}
	p.run = runNames(tool, toolArgs, limits)
	return &p, nil
}

// prepareProbeMetricMetadata reads the metadata of each named metric with its own call, so a
// metric never costs more than one. When the time of the command runs low, the metrics not
// read yet are named in the skipped list and the answer is partial.
func prepareProbeMetricMetadata(p plan, tool *mcpgrafana.Tool, args *protocol.PrometheusMetricMetadataArgs, limits protocol.Limits) (*plan, *guard.Rejection) {
	if rejection := requireDatasource(args.DatasourceUID); rejection != nil {
		return nil, rejection
	}
	metrics, rejection := guard.CheckMetricNames(args.Metrics)
	if rejection != nil {
		return nil, rejection
	}
	limits.MaxItems = probeLimit(limits, protocol.ProbeMaxMetrics)
	p.query = strings.Join(metrics, " ")
	p.run = func(call toolCaller) (*protocol.ResultData, []string, bool, *callFailure) {
		found := make([]protocol.MetricMetadata, 0, len(metrics))
		var skipped []string
		for i, metric := range metrics {
			if i >= limits.MaxItems {
				skipped = append(skipped, "metadata:"+metric)
				continue
			}
			if !p.deadline.IsZero() && time.Until(p.deadline) < probeStopBefore {
				skipped = append(skipped, "metadata:"+metric)
				continue
			}
			text, failure := call(tool, map[string]any{"datasourceUid": args.DatasourceUID, "metric": metric, "limit": 1})
			if failure != nil {
				if p.baseDone {
					skipped = append(skipped, "metadata:"+metric)
					continue
				}
				return nil, nil, false, failure
			}
			var read map[string][]struct {
				Type string `json:"type"`
				Help string `json:"help"`
				Unit string `json:"unit"`
			}
			if err := json.Unmarshal([]byte(text), &read); err != nil {
				return nil, nil, false, decodeFailure(tool)
			}
			p.baseDone = true
			// Metadata is keyed by name. Only the metric that was asked for is kept, and
			// the first entry when the targets disagree.
			if entries := read[metric]; len(entries) > 0 {
				found = append(found, protocol.MetricMetadata{Metric: metric, Type: entries[0].Type, Unit: entries[0].Unit, Help: entries[0].Help})
			}
		}
		return &protocol.ResultData{Kind: protocol.DataMetricMetadata, MetricMetadata: found}, skipped, len(skipped) > 0, nil
	}
	return &p, nil
}

// probeStopBefore is how much time a metadata read keeps in reserve: with less left the next
// call is not started.
const probeStopBefore = 500 * time.Millisecond

// prepareProbeCountLabelValues reads at most limit values of one label on the matched series
// and answers the count. The values themselves never leave the proxy unless the label is a
// service label candidate and has fewer values than the limit (guard.CountLabelValues).
func prepareProbeCountLabelValues(p plan, tool *mcpgrafana.Tool, args *protocol.PrometheusCountLabelValuesArgs, limits protocol.Limits) (*plan, *guard.Rejection) {
	if rejection := requireDatasource(args.DatasourceUID); rejection != nil {
		return nil, rejection
	}
	if rejection := guard.CheckLabelName(args.Label); rejection != nil {
		return nil, rejection
	}
	match, rejection := guard.CheckProbeMatch(args.Match)
	if rejection != nil {
		return nil, rejection
	}
	limit := probeLimit(limits, protocol.ProbeMaxLabelValues)
	p.query = strings.TrimSpace(args.Label + " " + strings.Join(match, " "))
	toolArgs := map[string]any{
		"datasourceUid": args.DatasourceUID, "labelName": args.Label, "matches": match, "limit": limit,
		"startRfc3339": probeFrom, "endRfc3339": probeTo,
	}
	p.run = func(call toolCaller) (*protocol.ResultData, []string, bool, *callFailure) {
		text, failure := call(tool, toolArgs)
		if failure != nil {
			return nil, nil, false, failure
		}
		var values []string
		if err := json.Unmarshal([]byte(text), &values); err != nil {
			return nil, nil, false, decodeFailure(tool)
		}
		answer := guard.CountLabelValues(args.Label, values, limit)
		return &protocol.ResultData{Kind: protocol.DataLabelValueCount, LabelValueCount: &answer}, nil, answer.HighCardinality, nil
	}
	return &p, nil
}

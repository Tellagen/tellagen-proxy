package executor

import (
	"strings"

	mcpgrafana "github.com/grafana/mcp-grafana/v2"
	"github.com/prometheus/prometheus/model/labels"
	"github.com/prometheus/prometheus/promql/parser"

	"github.com/tellagen/tellagen-proxy/internal/guard"
	"github.com/tellagen/tellagen-proxy/protocol"
)

// prepareMeasureQuery runs a saved measure that an admin approved in Tellagen. Its text
// holds the placeholder {{service}} as the whole value of one = matcher. The proxy parses
// the text, sets the service as the value of that matcher, prints the tree (so the value is
// escaped) and runs the printed query as an ordinary query: the same guard, range and
// series limits apply as for prometheus.query_range and prometheus.query_instant.
func prepareMeasureQuery(p plan, tool *mcpgrafana.Tool, args *protocol.PrometheusMeasureQueryArgs, limits protocol.Limits) (*plan, *guard.Rejection) {
	expr, rejection := fillMeasure(args.Template, args.Service)
	if rejection != nil {
		return nil, rejection
	}
	if args.StepS > 0 {
		return preparePrometheusRange(p, tool, &protocol.PrometheusQueryRangeArgs{
			DatasourceUID: args.DatasourceUID, Expr: expr, Start: args.Start, End: args.End, StepS: args.StepS,
		}, limits)
	}
	return preparePrometheusInstant(p, tool, &protocol.PrometheusQueryInstantArgs{
		DatasourceUID: args.DatasourceUID, Expr: expr, At: args.End,
	}, limits)
}

const (
	// maxMeasurePlaceholders is how many matchers of one measure may take the service.
	maxMeasurePlaceholders = 4
	// metricNameLabel is the label that holds the metric name. The placeholder may not
	// stand in it.
	metricNameLabel = "__name__"
)

var measureParser = parser.NewParser(parser.Options{})

// parseMeasure fails closed: a parser panic is a refusal.
func parseMeasure(template string) (tree parser.Expr, ok bool) {
	defer func() {
		if recovered := recover(); recovered != nil {
			tree, ok = nil, false
		}
	}()
	parsed, err := measureParser.ParseExpr(template)
	if err != nil {
		return nil, false
	}
	return parsed, true
}

// fillMeasure sets the service into the template and returns the printed query. The
// placeholder is accepted only as the whole value of an = label matcher of a selector. It is
// refused in a string literal, in a longer value, in a matcher of another type, and in a
// comment (the count of the raw text is higher than the count of matchers that were filled).
func fillMeasure(template, service string) (string, *guard.Rejection) {
	refuse := func(message string) (string, *guard.Rejection) {
		return "", &guard.Rejection{Code: protocol.CodeQueryGuardFailed, Message: message}
	}
	if len(template) > protocol.MeasureTemplateMax {
		return refuse("the measure is too long")
	}
	tree, ok := parseMeasure(template)
	if !ok {
		return refuse("the measure is not valid PromQL")
	}
	filled, bad := 0, false
	parser.Inspect(tree, func(node parser.Node, _ []parser.Node) error {
		switch typed := node.(type) {
		case *parser.StringLiteral:
			if strings.Contains(typed.Val, protocol.MeasurePlaceholder) {
				bad = true
			}
		case *parser.VectorSelector:
			for i, matcher := range typed.LabelMatchers {
				if !strings.Contains(matcher.Value, protocol.MeasurePlaceholder) {
					continue
				}
				if matcher.Type != labels.MatchEqual || matcher.Value != protocol.MeasurePlaceholder || matcher.Name == metricNameLabel {
					bad = true
					continue
				}
				typed.LabelMatchers[i] = labels.MustNewMatcher(labels.MatchEqual, matcher.Name, service)
				filled++
			}
		}
		return nil
	})
	if bad || filled != strings.Count(template, protocol.MeasurePlaceholder) {
		return refuse("the placeholder must be the whole value of a label matcher")
	}
	switch {
	case filled == 0 && service != "":
		return refuse("a service was given for a measure without a placeholder")
	case filled > 0 && service == "":
		// An empty value would match every series that has no such label.
		return refuse("a measure with a placeholder needs a service")
	case filled > maxMeasurePlaceholders:
		return refuse("the measure has more placeholders than a measure may")
	}
	return tree.String(), nil
}

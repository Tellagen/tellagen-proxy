package protocol

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// A saved measure is a query that an admin approved in Tellagen. Its text holds one
// placeholder, {{service}}, in place of the service the answer is about. Tellagen never
// fills the placeholder: the proxy parses the text, accepts the placeholder only as the
// whole value of an = matcher, and sets the service as an escaped label value, so a name
// that holds a quote or a PromQL fragment stays one value. The check below is the one
// Tellagen makes when it saves a measure and again before it queues a command. It is
// stricter than the proxy needs (it also refuses a # or a $ anywhere), because it has no
// PromQL parser.

// MeasurePlaceholder is the one place a service goes in the text of a measure.
const MeasurePlaceholder = "{{service}}"

const (
	// MeasureTemplateMax is the longest text of a measure, in bytes.
	MeasureTemplateMax = 4096
	// MeasureServiceMax is the longest service value the proxy sets, in bytes.
	MeasureServiceMax = 128
)

// ErrMeasureTemplate means the text of a measure breaks a rule of the placeholder or of the
// size.
var ErrMeasureTemplate = errors.New("the text of the measure is not allowed")

// placeholderMatcher is the only shape the placeholder may have: a label name, =, and the
// placeholder as the whole value in double quotes. A =~, != or !~ matcher, a single quote, and
// a placeholder inside a longer value do not match it.
var placeholderMatcher = regexp.MustCompile(`(?:^|[^A-Za-z0-9_:])[A-Za-z_][A-Za-z0-9_]*[ \t]*=[ \t]*"\{\{service\}\}"`)

// ValidateMeasureTemplate checks the text of a measure and returns how many times it holds
// the placeholder. A measure of services needs at least one and a measure of the whole
// workspace none: the caller checks that against the scope.
func ValidateMeasureTemplate(template string) (int, error) {
	switch {
	case strings.TrimSpace(template) == "":
		return 0, fmt.Errorf("%w: it is empty", ErrMeasureTemplate)
	case len(template) > MeasureTemplateMax:
		return 0, fmt.Errorf("%w: it is over %d bytes", ErrMeasureTemplate, MeasureTemplateMax)
	case strings.Contains(template, "#"):
		return 0, fmt.Errorf("%w: it holds a #", ErrMeasureTemplate)
	case strings.Contains(template, "$"):
		// A dashboard variable (such as $cluster) means nothing outside its dashboard, and
		// the proxy would refuse it at run time.
		return 0, fmt.Errorf("%w: it holds a $ (a dashboard variable)", ErrMeasureTemplate)
	}
	for _, r := range template {
		if r == unicode.ReplacementChar || (unicode.IsControl(r) && r != '\n' && r != '\t' && r != '\r') {
			return 0, fmt.Errorf("%w: it holds a control or invalid character", ErrMeasureTemplate)
		}
	}
	placeholders := strings.Count(template, MeasurePlaceholder)
	if matched := len(placeholderMatcher.FindAllString(template, -1)); matched != placeholders {
		return 0, fmt.Errorf("%w: %s must be the whole value of a label matcher, as in service=%q", ErrMeasureTemplate, MeasurePlaceholder, MeasurePlaceholder)
	}
	if rest := strings.ReplaceAll(template, MeasurePlaceholder, ""); strings.Contains(rest, "{{") || strings.Contains(rest, "}}") {
		return 0, fmt.Errorf("%w: it holds {{ or }} outside the placeholder", ErrMeasureTemplate)
	}
	return placeholders, nil
}

// PrometheusMeasureQueryArgs are the arguments of prometheus.measure_query. With StepS set
// the proxy runs a range query from Start to End; without it, an instant query at End.
type PrometheusMeasureQueryArgs struct {
	DatasourceUID string `json:"datasource_uid"`
	// Template is the approved text, with the placeholder when the measure has a service.
	Template string `json:"template"`
	// Service is the value the proxy sets for the placeholder: the name of the service in
	// the monitoring system. It is empty when the template has no placeholder.
	Service string    `json:"service,omitempty"`
	Start   time.Time `json:"start"`
	End     time.Time `json:"end"`
	StepS   int       `json:"step_s,omitempty"`
}

// Validate implements the check ParseArgs makes after it decodes the arguments.
func (a *PrometheusMeasureQueryArgs) Validate() error {
	if strings.TrimSpace(a.DatasourceUID) == "" {
		return errors.New("datasource_uid is required")
	}
	placeholders, err := ValidateMeasureTemplate(a.Template)
	if err != nil {
		return err
	}
	if (placeholders > 0) != (a.Service != "") {
		return errors.New("service is set when and only when the template holds the placeholder")
	}
	if len(a.Service) > MeasureServiceMax || strings.ContainsFunc(a.Service, unicode.IsControl) || strings.ContainsRune(a.Service, unicode.ReplacementChar) {
		return fmt.Errorf("service is over %d bytes or holds a control character", MeasureServiceMax)
	}
	if a.End.IsZero() {
		return errors.New("end is required")
	}
	if a.StepS < 0 || (a.StepS > 0 && !a.Start.Before(a.End)) {
		return errors.New("a range needs start before end and a positive step")
	}
	return nil
}

// Summary implements Args. An audit line shows the template, never a filled query: the
// service is a separate field of the command.
func (a *PrometheusMeasureQueryArgs) Summary() ArgsSummary {
	summary := ArgsSummary{DatasourceUID: a.DatasourceUID, Query: a.Template, End: &a.End, StepS: a.StepS}
	if a.StepS > 0 {
		summary.Start = &a.Start
	}
	return summary
}

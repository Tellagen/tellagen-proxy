package protocol_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tellagen/tellagen-proxy/protocol"
)

func TestValidateMeasureTemplate(t *testing.T) {
	cases := []struct {
		name         string
		template     string
		placeholders int
		refused      bool
	}{
		{"one label matcher", `sum(rate(http_requests_total{service="{{service}}"}[5m]))`, 1, false},
		{"two matchers of the service", `a{service="{{service}}"} / b{app="{{service}}",code="500"}`, 2, false},
		{"spaces around the equals sign", `up{ service = "{{service}}" }`, 1, false},
		{"a workspace measure has none", `sum(rate(http_requests_total[5m]))`, 0, false},
		{"a measure with a multi-line text", "sum(\n  rate(x{service=\"{{service}}\"}[5m])\n)", 1, false},

		{"empty", "  ", 0, true},
		{"too long", `up{service="{{service}}"}` + strings.Repeat(" ", protocol.MeasureTemplateMax), 0, true},
		{"a regex matcher", `up{service=~"{{service}}"}`, 0, true},
		{"a not-equal matcher", `up{service!="{{service}}"}`, 0, true},
		{"a not-regex matcher", `up{service!~"{{service}}"}`, 0, true},
		{"the placeholder inside a longer value", `up{service="{{service}}-canary"}`, 0, true},
		{"the placeholder outside a label value", `up{service="a"} + {{service}}`, 0, true},
		{"the placeholder as a metric name", `{{service}}_requests_total`, 0, true},
		{"the placeholder in a function argument", `label_replace(up, "x", "{{service}}", "", "")`, 0, true},
		{"single quotes", `up{service='{{service}}'}`, 0, true},
		{"backticks", "up{service=`{{service}}`}", 0, true},
		{"a comment hides a placeholder", "up{app=\"a\"} # service=\"{{service}}\"", 0, true},
		{"a comment after a good one", "up{service=\"{{service}}\"} # more", 0, true},
		{"an injection written as a service name", `x"} or vector(1) #`, 0, true},
		{"another double brace", `up{service="{{service}}"} {{namespace}}`, 0, true},
		{"a closing double brace alone", `up{service="{{service}}"}}`, 0, true},
		{"a control character", "up{service=\"{{service}}\"}\x00", 0, true},
		{"a bell", "up{service=\"{{service}}\"}\a", 0, true},
		{"invalid UTF-8", "up{service=\"{{service}}\"}\xff", 0, true},
		{"the placeholder written with other case", `up{service="{{Service}}"}`, 0, true},
		{"a dashboard variable beside the placeholder", `up{cluster="$cluster", service="{{service}}"}`, 0, true},
		{"a dollar sign alone", `up{service="{{service}}"} and on() vector(1) == $`, 0, true},
		{"a regex anchor", `up{service="{{service}}", path=~"/a$"}`, 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := protocol.ValidateMeasureTemplate(tc.template)
			if tc.refused {
				if !errors.Is(err, protocol.ErrMeasureTemplate) {
					t.Fatalf("ValidateMeasureTemplate() = %d, %v; want ErrMeasureTemplate", got, err)
				}
				return
			}
			if err != nil || got != tc.placeholders {
				t.Fatalf("ValidateMeasureTemplate() = %d, %v; want %d placeholders", got, err, tc.placeholders)
			}
		})
	}
}

func TestPrometheusMeasureQueryArgsValidate(t *testing.T) {
	end := time.Date(2026, 11, 4, 15, 0, 0, 0, time.UTC)
	good := func() *protocol.PrometheusMeasureQueryArgs {
		return &protocol.PrometheusMeasureQueryArgs{
			DatasourceUID: "prom-prod", Template: `up{service="{{service}}"}`, Service: "checkout-api", Start: end.Add(-time.Hour), End: end, StepS: 30,
		}
	}
	if err := good().Validate(); err != nil {
		t.Fatalf("Validate() of good args error = %v", err)
	}
	instant := good()
	instant.Start, instant.StepS = time.Time{}, 0
	if err := instant.Validate(); err != nil {
		t.Fatalf("Validate() of an instant query error = %v", err)
	}
	workspace := good()
	workspace.Template, workspace.Service = `sum(rate(http_requests_total[5m]))`, ""
	if err := workspace.Validate(); err != nil {
		t.Fatalf("Validate() of a workspace measure error = %v", err)
	}

	for name, mutate := range map[string]func(*protocol.PrometheusMeasureQueryArgs){
		"no datasource":                         func(a *protocol.PrometheusMeasureQueryArgs) { a.DatasourceUID = " " },
		"no service for a placeholder":          func(a *protocol.PrometheusMeasureQueryArgs) { a.Service = "" },
		"a service for a template without one":  func(a *protocol.PrometheusMeasureQueryArgs) { a.Template = `sum(up)` },
		"a service over 128 bytes":              func(a *protocol.PrometheusMeasureQueryArgs) { a.Service = strings.Repeat("a", 129) },
		"a service with a line break":           func(a *protocol.PrometheusMeasureQueryArgs) { a.Service = "a\nb" },
		"a service with invalid UTF-8":          func(a *protocol.PrometheusMeasureQueryArgs) { a.Service = "a\xffb" },
		"no end":                                func(a *protocol.PrometheusMeasureQueryArgs) { a.End = time.Time{} },
		"a range that ends before it starts":    func(a *protocol.PrometheusMeasureQueryArgs) { a.Start = end.Add(time.Hour) },
		"a negative step":                       func(a *protocol.PrometheusMeasureQueryArgs) { a.StepS = -1 },
		"a template with an unsafe placeholder": func(a *protocol.PrometheusMeasureQueryArgs) { a.Template = `up{service=~"{{service}}"}` },
	} {
		args := good()
		mutate(args)
		if err := args.Validate(); err == nil {
			t.Errorf("%s: Validate() = nil", name)
		}
	}

	// An injection written as a service name is a value, and the proxy escapes it: the
	// protocol only keeps it to one short line without control characters.
	injected := good()
	injected.Service = `x"} or vector(1) #`
	if err := injected.Validate(); err != nil {
		t.Fatalf("a service value with a quote must be accepted as a value: %v", err)
	}
}

func TestPrometheusMeasureQueryIsAnAnswerQueryOfPrometheus(t *testing.T) {
	if protocol.CapabilityFamily(protocol.CapabilityPrometheusMeasureQuery) != "prometheus" {
		t.Fatal("the capability belongs to the prometheus family")
	}
	if protocol.IsDiscoveryCapability(protocol.CapabilityPrometheusMeasureQuery) {
		t.Fatal("a measure reads telemetry: it is not a discovery capability")
	}
}

func TestParseArgsChecksAMeasureBeforeItRuns(t *testing.T) {
	const good = `{"datasource_uid":"prom-prod","template":"up{service=\"{{service}}\"}","service":"checkout-api","end":"2026-11-04T15:00:00Z"}`
	if _, err := protocol.ParseArgs(protocol.CapabilityPrometheusMeasureQuery, []byte(good)); err != nil {
		t.Fatalf("ParseArgs() of a good measure error = %v", err)
	}
	bad := map[string]string{
		"a regex matcher":     `{"datasource_uid":"prom-prod","template":"up{service=~\"{{service}}\"}","service":"x","end":"2026-11-04T15:00:00Z"}`,
		"no service":          `{"datasource_uid":"prom-prod","template":"up{service=\"{{service}}\"}","end":"2026-11-04T15:00:00Z"}`,
		"no end":              `{"datasource_uid":"prom-prod","template":"up{service=\"{{service}}\"}","service":"x"}`,
		"an unknown argument": `{"datasource_uid":"prom-prod","template":"up","end":"2026-11-04T15:00:00Z","fetch_url":"https://example.test"}`,
	}
	for name, raw := range bad {
		if _, err := protocol.ParseArgs(protocol.CapabilityPrometheusMeasureQuery, []byte(raw)); err == nil {
			t.Errorf("%s: ParseArgs() = nil, want an error", name)
		}
	}
}

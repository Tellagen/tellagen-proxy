package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tellagen/tellagen-proxy/internal/settings"
	"github.com/tellagen/tellagen-proxy/protocol"
)

const (
	testAccessID     = "cf_access_test_id.access"
	testAccessSecret = "cf_access_test_secret_0123456789abcdef"
)

// withServiceToken wires a Cloudflare Access service token into the executor the
// way the proxy's command does: through the settings, which wrap the transport.
func withServiceToken() fixtureOption {
	return func(f *fixture, config *Config) {
		values := map[string]string{
			"TELLAGEN_PROXY_TOKEN":            "tlg_proxy_01JD8K2A-0000.secretsecretsecret",
			"GRAFANA_URL":                     f.stub.URL,
			"GRAFANA_SERVICE_ACCOUNT_TOKEN":   "glsa_test",
			"GRAFANA_CF_ACCESS_CLIENT_ID":     testAccessID,
			"GRAFANA_CF_ACCESS_CLIENT_SECRET": testAccessSecret,
		}
		s, err := settings.Load(settings.Environment{Getenv: func(name string) string { return values[name] }, ReadFile: os.ReadFile, Now: time.Now})
		if err != nil {
			f.stub.Close()
			panic(err)
		}
		direct := http.DefaultTransport.(*http.Transport).Clone()
		direct.Proxy = nil
		config.Transport = s.WithGrafanaAccess(direct)
		config.Secrets = s.AccessValues
	}
}

func TestEveryCapabilitySendsTheServiceTokenOnEveryGrafanaRequest(t *testing.T) {
	for _, tt := range capabilityCases() {
		t.Run(tt.capability, func(t *testing.T) {
			f := newFixture(t, allowAllPolicy, defaultUpdate(), withServiceToken())
			result := f.executor.Execute(context.Background(), command(t, tt.capability, tt.args))
			assertValid(t, result)
			if result.Status != protocol.StatusOK {
				t.Fatalf("result = %+v, error %+v", result, result.Error)
			}
			tt.check(t, result.Data)
			requests := f.stub.recorded()
			if len(requests) == 0 {
				t.Fatal("no request reached Grafana")
			}
			for _, request := range requests {
				if request.AccessID != testAccessID || request.AccessSecret != testAccessSecret {
					t.Errorf("%s %s carried %q and %q", request.Method, request.Path, request.AccessID, request.AccessSecret)
				}
			}
			encoded, err := json.Marshal(result)
			if err != nil {
				t.Fatal(err)
			}
			for _, value := range []string{testAccessID, testAccessSecret} {
				if strings.Contains(string(encoded), value) {
					t.Errorf("the result holds %q", value)
				}
			}
		})
	}
}

// The headers come from the proxy's settings and from nothing else. A
// GRAFANA_EXTRA_HEADERS in the environment, the way mcp-grafana reads its own, is
// never used: with no service token set none is sent, and with one set only the
// configured values go out.
func TestTheServiceTokenNeverComesFromGrafanaExtraHeaders(t *testing.T) {
	t.Setenv("GRAFANA_EXTRA_HEADERS", `{"CF-Access-Client-Id":"from-extra-headers","CF-Access-Client-Secret":"from-extra-headers","X-Extra":"x"}`)
	for name, options := range map[string][]fixtureOption{"no service token": nil, "a service token": {withServiceToken()}} {
		t.Run(name, func(t *testing.T) {
			for _, tt := range capabilityCases() {
				f := newFixture(t, allowAllPolicy, defaultUpdate(), options...)
				if result := f.executor.Execute(context.Background(), command(t, tt.capability, tt.args)); result.Status != protocol.StatusOK {
					t.Fatalf("%s: result = %+v, error %+v", tt.capability, result, result.Error)
				}
				for _, request := range f.stub.recorded() {
					if request.Headers.Get("X-Extra") != "" || strings.Contains(fmt.Sprint(request.Headers), "from-extra-headers") {
						t.Errorf("%s: %s took a header from GRAFANA_EXTRA_HEADERS: %v", tt.capability, request.Path, request.Headers)
					}
					if name == "no service token" && (request.AccessID != "" || request.AccessSecret != "") {
						t.Errorf("%s: %s carried a service token with none set", tt.capability, request.Path)
					}
					if name == "a service token" && (request.AccessID != testAccessID || request.AccessSecret != testAccessSecret) {
						t.Errorf("%s: %s carried %q and %q", tt.capability, request.Path, request.AccessID, request.AccessSecret)
					}
				}
			}
		})
	}
}

// echoHeaders makes the stub answer a query the way a careless gateway would:
// with the headers it received, in an error body or in a payload.
func echoHeaders(inBody func(w http.ResponseWriter, r *http.Request)) func(w http.ResponseWriter, r *http.Request) bool {
	return func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/api/ds/query" && r.URL.Path != "/api/datasources" {
			return false
		}
		inBody(w, r)
		return true
	}
}

func TestAResultThatEchoesTheServiceTokenIsDropped(t *testing.T) {
	cases := map[string]struct {
		capability string
		args       any
		echo       func(w http.ResponseWriter, r *http.Request)
	}{
		"an error body": {protocol.CapabilityPrometheusQueryRange, promRange(`up`), func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprintf(w, `{"message":"bad request from %s with %s"}`, r.Header.Get("CF-Access-Client-Id"), r.Header.Get("CF-Access-Client-Secret"))
		}},
		"a payload": {protocol.CapabilityGrafanaListDatasources, protocol.GrafanaListDatasourcesArgs{}, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `[{"id":1,"uid":"prom-prod","name":%q,"type":"prometheus"}]`, "seen "+r.Header.Get("CF-Access-Client-Secret"))
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, allowAllPolicy, defaultUpdate(), withServiceToken())
			f.stub.override = echoHeaders(tc.echo)
			result := f.executor.Execute(context.Background(), command(t, tc.capability, tc.args))
			assertValid(t, result)
			encoded, _ := json.Marshal(result)
			if result.Status != protocol.StatusError || result.Error == nil || result.Error.Code != protocol.CodeSourceUnavailable || result.Data != nil {
				t.Errorf("result = %s, want an error result with no data", encoded)
			}
			for _, value := range []string{testAccessID, testAccessSecret} {
				if strings.Contains(string(encoded), value) {
					t.Errorf("the result holds %q: %s", value, encoded)
				}
			}

			// The same echo with no guard shows that the stub reaches the result,
			// so the check above is not passing for want of a leak.
			unguarded := newFixture(t, allowAllPolicy, defaultUpdate(), withServiceToken(), func(_ *fixture, config *Config) { config.Secrets = nil })
			unguarded.stub.override = echoHeaders(tc.echo)
			leaked, _ := json.Marshal(unguarded.executor.Execute(context.Background(), command(t, tc.capability, tc.args)))
			if !strings.Contains(string(leaked), testAccessSecret) {
				t.Errorf("without the guard the echo did not reach the result: %s", leaked)
			}
		})
	}
}

func TestHoldsSecretFindsAValueInAnyFieldAndInItsJSONForm(t *testing.T) {
	tricky := `a<b"c\d`
	cases := map[string]struct {
		secrets []string
		result  protocol.CommandResult
		want    bool
	}{
		"in the message":    {[]string{"s3cret-value"}, protocol.CommandResult{Error: &protocol.ResultError{Message: "got s3cret-value back"}}, true},
		"in a name":         {[]string{"s3cret-value"}, protocol.CommandResult{Data: &protocol.ResultData{Names: []string{"x", "s3cret-value"}}}, true},
		"in its JSON form":  {[]string{tricky}, protocol.CommandResult{Error: &protocol.ResultError{Message: "got " + tricky}}, true},
		"not in the result": {[]string{"s3cret-value"}, protocol.CommandResult{Error: &protocol.ResultError{Message: "nothing to see"}}, false},
		"no secrets":        {nil, protocol.CommandResult{Error: &protocol.ResultError{Message: "s3cret-value"}}, false},
		"an empty secret":   {[]string{""}, protocol.CommandResult{Error: &protocol.ResultError{Message: "anything"}}, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			e := &Executor{config: Config{Secrets: func() []string { return tc.secrets }}}
			if tc.secrets == nil {
				e.config.Secrets = nil
			}
			if got := e.holdsSecret(tc.result); got != tc.want {
				t.Errorf("holdsSecret() = %v, want %v", got, tc.want)
			}
		})
	}
}

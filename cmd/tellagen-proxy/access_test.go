package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tellagen/tellagen-proxy/protocol"
)

const (
	testAccessID     = "cf_access_test_id.access"
	testAccessSecret = "cf_access_test_secret_0123456789abcdef"
)

// grafanaCall is one request that reached the fake Grafana.
type grafanaCall struct {
	path, userAgent, accessID, accessSecret string
	header                                  http.Header
}

// recordingGrafana is the fake Grafana of the other tests, and it keeps every
// request it gets.
type recordingGrafana struct {
	*httptest.Server
	mu    sync.Mutex
	calls []grafanaCall
}

func newRecordingGrafana(t *testing.T) *recordingGrafana {
	g := &recordingGrafana{}
	next := grafanaHandler()
	g.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		g.calls = append(g.calls, grafanaCall{
			path: r.URL.Path, userAgent: r.UserAgent(), header: r.Header.Clone(),
			accessID: r.Header.Get("CF-Access-Client-Id"), accessSecret: r.Header.Get("CF-Access-Client-Secret"),
		})
		g.mu.Unlock()
		next.ServeHTTP(w, r)
	}))
	t.Cleanup(g.Close)
	return g
}

func (g *recordingGrafana) recorded() []grafanaCall {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]grafanaCall{}, g.calls...)
}

func accessEnvironment(grafanaURL, tellagenURL string) map[string]string {
	return map[string]string{
		"TELLAGEN_URL":                    tellagenURL,
		"TELLAGEN_PROXY_TOKEN":            testToken,
		"GRAFANA_URL":                     grafanaURL,
		"GRAFANA_SERVICE_ACCOUNT_TOKEN":   "glsa_secret",
		"GRAFANA_CF_ACCESS_CLIENT_ID":     testAccessID,
		"GRAFANA_CF_ACCESS_CLIENT_SECRET": testAccessSecret,
		"TELLAGEN_HEALTH_ADDR":            "127.0.0.1:0",
	}
}

// With a Cloudflare Access service token set, every request to Grafana carries it:
// the proxy's own reads for the hello, and the command that runs through the
// embedded mcp-grafana. Nothing that leaves the proxy for Tellagen holds it.
func TestTheServiceTokenReachesGrafanaOnBothPathsAndGoesNowhereElse(t *testing.T) {
	t.Setenv("GRAFANA_EXTRA_HEADERS", `{"CF-Access-Client-Id":"from-extra-headers","X-Extra":"x"}`)
	command := protocol.Command{
		CommandID: "cmd_01", Attempt: 1, AttemptToken: "at_1", RunID: "inv_1",
		Initiator:  protocol.Initiator{Kind: protocol.InitiatorSystem},
		Capability: protocol.CapabilityGrafanaListDatasources, CapabilityVersion: 1,
		Args: json.RawMessage(`{}`), DeadlineMS: 20_000, LeaseMS: 30_000,
	}
	tellagen := newFakeTellagen(t, command)
	grafana := newRecordingGrafana(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var out, errOut syncBuffer
	address := make(chan string, 1)
	done := make(chan int, 1)
	go func() {
		done <- runProxy(ctx, environment(accessEnvironment(grafana.URL, tellagen.server.URL)), &out, &errOut, func(addr string) { address <- addr })
	}()
	select {
	case <-address:
	case code := <-done:
		t.Fatalf("the proxy exited with %d: %s", code, errOut.String())
	case <-time.After(20 * time.Second):
		t.Fatal("the proxy did not start")
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		if _, result := tellagen.snapshot(); result != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no result arrived. log:\n%s", errOut.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
	waitForLine(t, &out)
	cancel()
	select {
	case code := <-done:
		if code != exitOK {
			t.Errorf("exit code = %d\n%s", code, errOut.String())
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the proxy did not stop")
	}

	hello, result := tellagen.snapshot()
	if result.Status != protocol.StatusOK || hello.Sources[0].Health != protocol.HealthOK || len(hello.Sources[0].Datasources) != 2 {
		t.Fatalf("result = %+v, source = %+v: the proxy could not read Grafana", result, hello.Sources)
	}

	own, embedded := 0, 0
	for _, call := range grafana.recorded() {
		if strings.HasPrefix(call.userAgent, "mcp-grafana/") {
			embedded++
		} else {
			own++
		}
		if call.accessID != testAccessID || call.accessSecret != testAccessSecret {
			t.Errorf("%s (%s) carried %q and %q", call.path, call.userAgent, call.accessID, call.accessSecret)
		}
		if call.header.Get("X-Extra") != "" || strings.Contains(call.header.Get("CF-Access-Client-Id"), "from-extra-headers") {
			t.Errorf("%s took a header from GRAFANA_EXTRA_HEADERS: %v", call.path, call.header)
		}
	}
	if own == 0 || embedded == 0 {
		t.Errorf("Grafana saw %d requests from the proxy's own client and %d from the embedded mcp-grafana, want some of each", own, embedded)
	}

	tellagen.mu.Lock()
	sent := strings.Join(tellagen.raw, "\n")
	tellagen.mu.Unlock()
	for name, text := range map[string]string{"what Tellagen received": sent, "stdout": out.String(), "stderr": errOut.String()} {
		for _, value := range []string{testAccessID, testAccessSecret, "from-extra-headers"} {
			if strings.Contains(text, value) {
				t.Errorf("%s holds %q", name, value)
			}
		}
	}
	if !strings.Contains(sent, "/api/proxy/v1/hello") || !strings.Contains(sent, "/result") {
		t.Errorf("the fake Tellagen did not see the hello and the result:\n%s", sent)
	}
}

func TestStartingWithHalfAServiceTokenIsRefused(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "secret")
	if err := os.WriteFile(file, []byte(testAccessSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		set  map[string]string
		want string
	}{
		"only the client ID":          {map[string]string{"GRAFANA_CF_ACCESS_CLIENT_ID": testAccessID}, "GRAFANA_CF_ACCESS_CLIENT_ID is set, but GRAFANA_CF_ACCESS_CLIENT_SECRET or GRAFANA_CF_ACCESS_CLIENT_SECRET_FILE is not"},
		"only the client secret file": {map[string]string{"GRAFANA_CF_ACCESS_CLIENT_SECRET_FILE": file}, "GRAFANA_CF_ACCESS_CLIENT_SECRET_FILE is set, but GRAFANA_CF_ACCESS_CLIENT_ID or GRAFANA_CF_ACCESS_CLIENT_ID_FILE is not"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			grafana := newRecordingGrafana(t)
			values := accessEnvironment(grafana.URL, "https://connect.example.com")
			delete(values, "GRAFANA_CF_ACCESS_CLIENT_ID")
			delete(values, "GRAFANA_CF_ACCESS_CLIENT_SECRET")
			for key, value := range tc.set {
				values[key] = value
			}
			var out, errOut bytes.Buffer
			if code := run(nil, environment(values), &out, &errOut); code != exitFailed {
				t.Errorf("exit code = %d, want %d", code, exitFailed)
			}
			text := errOut.String()
			if !strings.Contains(text, tc.want) || !strings.Contains(text, "tellagen-proxy doctor") {
				t.Errorf("stderr does not explain the problem:\n%s", text)
			}
			for _, value := range []string{testAccessID, testAccessSecret} {
				if strings.Contains(text, value) || strings.Contains(out.String(), value) {
					t.Errorf("the output holds %q", value)
				}
			}
			if out.Len() != 0 || len(grafana.recorded()) != 0 {
				t.Errorf("the proxy started: stdout %q, %d requests to Grafana", out.String(), len(grafana.recorded()))
			}
		})
	}
}

// The doctor reads Grafana with the service token too, and prints the names of the
// settings it came from and never the values.
func TestDoctorSendsTheServiceTokenAndPrintsNone(t *testing.T) {
	grafana := newRecordingGrafana(t)
	tellagen := newFakeTellagen(t, protocol.Command{})
	var out, errOut bytes.Buffer
	run([]string{"doctor"}, environment(accessEnvironment(grafana.URL, tellagen.server.URL)), &out, &errOut)
	paths := map[string]bool{}
	for _, call := range grafana.recorded() {
		paths[call.path] = true
		if call.accessID != testAccessID || call.accessSecret != testAccessSecret {
			t.Errorf("%s carried %q and %q", call.path, call.accessID, call.accessSecret)
		}
	}
	for _, path := range []string{"/api/health", "/api/user", "/api/datasources"} {
		if !paths[path] {
			t.Errorf("the doctor did not call %s: %v", path, paths)
		}
	}
	text := out.String()
	if !strings.Contains(text, "Cloudflare Access service token from GRAFANA_CF_ACCESS_CLIENT_ID and GRAFANA_CF_ACCESS_CLIENT_SECRET") {
		t.Errorf("the doctor does not say where the service token comes from:\n%s", text)
	}
	for _, value := range []string{testAccessID, testAccessSecret} {
		if strings.Contains(text, value) || strings.Contains(errOut.String(), value) {
			t.Errorf("the doctor output holds %q", value)
		}
	}
}

package settings

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testAccessID     = "cf_access_test_id.access"
	testAccessSecret = "cf_access_test_secret_0123456789abcdef"
)

func accessEnv() map[string]string {
	values := validEnv()
	values["GRAFANA_CF_ACCESS_CLIENT_ID"] = testAccessID
	values["GRAFANA_CF_ACCESS_CLIENT_SECRET"] = testAccessSecret
	return values
}

func TestLoadAccessSettings(t *testing.T) {
	dir := t.TempDir()
	idFile := writeFile(t, dir, "id", testAccessID+"\n", 0o600)
	secretFile := writeFile(t, dir, "secret", testAccessSecret+"\n", 0o600)
	cases := map[string]map[string]string{
		"both inline":       {"GRAFANA_CF_ACCESS_CLIENT_ID": testAccessID, "GRAFANA_CF_ACCESS_CLIENT_SECRET": testAccessSecret},
		"both files":        {"GRAFANA_CF_ACCESS_CLIENT_ID_FILE": idFile, "GRAFANA_CF_ACCESS_CLIENT_SECRET_FILE": secretFile},
		"inline and a file": {"GRAFANA_CF_ACCESS_CLIENT_ID": testAccessID, "GRAFANA_CF_ACCESS_CLIENT_SECRET_FILE": secretFile},
	}
	for name, extra := range cases {
		t.Run(name, func(t *testing.T) {
			values := validEnv()
			for key, value := range extra {
				values[key] = value
			}
			s, err := Load(envOf(values))
			if err != nil {
				t.Fatalf("Load() error = %v", err)
			}
			if !s.AccessConfigured() {
				t.Fatal("AccessConfigured() = false")
			}
			if got := strings.Join(s.AccessValues(), "|"); got != testAccessID+"|"+testAccessSecret {
				t.Errorf("AccessValues() = %q", got)
			}
			files, waited := 0, 0
			for key := range extra {
				if strings.HasSuffix(key, "_FILE") {
					files++
				}
			}
			for _, secret := range s.Secrets() {
				if secret.FromFile() && strings.HasPrefix(secret.Name(), "GRAFANA_CF_ACCESS_") {
					waited++
				}
			}
			if waited != files {
				t.Errorf("Secrets() lists %d Cloudflare Access files, want %d, so that the start waits for a sidecar", waited, files)
			}
		})
	}
}

func TestAccessIsOffByDefault(t *testing.T) {
	s, err := Load(envOf(validEnv()))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if s.AccessConfigured() || len(s.AccessValues()) != 0 {
		t.Error("the service token must be off when nothing is set")
	}
	if got := s.WithGrafanaAccess(http.DefaultTransport); got != http.DefaultTransport {
		t.Errorf("WithGrafanaAccess() = %T, want the transport unchanged", got)
	}
}

func TestLoadRefusesHalfAServiceToken(t *testing.T) {
	cases := map[string]struct {
		set  map[string]string
		want string
	}{
		"only the id":          {map[string]string{"GRAFANA_CF_ACCESS_CLIENT_ID": testAccessID}, "GRAFANA_CF_ACCESS_CLIENT_ID is set, but GRAFANA_CF_ACCESS_CLIENT_SECRET or GRAFANA_CF_ACCESS_CLIENT_SECRET_FILE is not"},
		"only the secret":      {map[string]string{"GRAFANA_CF_ACCESS_CLIENT_SECRET": testAccessSecret}, "GRAFANA_CF_ACCESS_CLIENT_SECRET is set, but GRAFANA_CF_ACCESS_CLIENT_ID or GRAFANA_CF_ACCESS_CLIENT_ID_FILE is not"},
		"only the id file":     {map[string]string{"GRAFANA_CF_ACCESS_CLIENT_ID_FILE": "/run/secrets/cf-id"}, "GRAFANA_CF_ACCESS_CLIENT_ID_FILE is set, but GRAFANA_CF_ACCESS_CLIENT_SECRET or GRAFANA_CF_ACCESS_CLIENT_SECRET_FILE is not"},
		"only the secret file": {map[string]string{"GRAFANA_CF_ACCESS_CLIENT_SECRET_FILE": "/run/secrets/cf-secret"}, "GRAFANA_CF_ACCESS_CLIENT_SECRET_FILE is set, but GRAFANA_CF_ACCESS_CLIENT_ID or GRAFANA_CF_ACCESS_CLIENT_ID_FILE is not"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			values := validEnv()
			for key, value := range tc.set {
				values[key] = value
			}
			text := problemsOf(t, values).Error()
			if !strings.Contains(text, tc.want) || !strings.Contains(text, "Set both Cloudflare Access settings or neither") {
				t.Errorf("problems = %q, want %q", text, tc.want)
			}
			if strings.Contains(text, testAccessID) || strings.Contains(text, testAccessSecret) {
				t.Errorf("the problem prints a value: %q", text)
			}
		})
	}
}

func TestLoadTreatsEmptyAccessValuesAsUnset(t *testing.T) {
	values := validEnv()
	values["GRAFANA_CF_ACCESS_CLIENT_ID"] = ""
	values["GRAFANA_CF_ACCESS_CLIENT_SECRET_FILE"] = "  "
	s, err := Load(envOf(values))
	if err != nil {
		t.Fatalf("Load() error = %v, want empty values to count as unset, as Helm and Compose pass them", err)
	}
	if s.AccessConfigured() {
		t.Error("an empty value must not turn the service token on")
	}
}

func TestLoadRefusesTheServiceTokenOverPlainHTTP(t *testing.T) {
	cases := map[string]struct {
		url     string
		refused bool
	}{
		"https":             {"https://grafana.example.com", false},
		"a remote address":  {"http://grafana.example.com", true},
		"a private address": {"http://10.0.0.5:3000", true},
		"localhost":         {"http://localhost:3000", false},
		"loopback":          {"http://127.0.0.1:3000", false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			values := accessEnv()
			values["GRAFANA_URL"] = tc.url
			_, err := Load(envOf(values))
			if tc.refused != (err != nil) {
				t.Fatalf("Load() error = %v, refused = %v", err, tc.refused)
			}
			if err != nil && (!strings.Contains(err.Error(), "unencrypted") || strings.Contains(err.Error(), testAccessSecret)) {
				t.Errorf("error = %q", err)
			}
		})
	}
	plain := validEnv()
	plain["GRAFANA_URL"] = "http://grafana.example.com"
	if _, err := Load(envOf(plain)); err != nil {
		t.Errorf("plain http without a service token must stay allowed: %v", err)
	}
}

// echoServer answers every request and records the Cloudflare Access headers it got.
type echoServer struct {
	*httptest.Server
	mu   sync.Mutex
	seen []http.Header
}

func newEchoServer(t *testing.T, handler func(w http.ResponseWriter, r *http.Request) bool) *echoServer {
	e := &echoServer{}
	e.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		e.seen = append(e.seen, r.Header.Clone())
		e.mu.Unlock()
		if handler == nil || !handler(w, r) {
			_, _ = io.WriteString(w, "ok")
		}
	}))
	t.Cleanup(e.Close)
	return e
}

func (e *echoServer) headers() []http.Header {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]http.Header{}, e.seen...)
}

func accessSettings(t *testing.T, grafanaURL string, extra map[string]string) *Settings {
	t.Helper()
	values := accessEnv()
	values["GRAFANA_URL"] = grafanaURL
	for key, value := range extra {
		values[key] = value
	}
	s, err := Load(envOf(values))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	return s
}

func TestServiceTokenGoesOnEveryRequestToGrafanaAndNowhereElse(t *testing.T) {
	other := newEchoServer(t, nil)
	grafana := newEchoServer(t, func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, other.URL+"/landed", http.StatusFound)
			return true
		}
		return false
	})
	s := accessSettings(t, grafana.URL, nil)
	client := &http.Client{Transport: s.WithGrafanaAccess(http.DefaultTransport)}

	for _, path := range []string{"/api/health", "/api/datasources", "/api/ds/query"} {
		method := http.MethodGet
		if path == "/api/ds/query" {
			method = http.MethodPost
		}
		request, err := http.NewRequestWithContext(t.Context(), method, grafana.URL+path, strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		_ = response.Body.Close()
		if request.Header.Get(accessIDHeader) != "" || request.Header.Get(accessSecretHeader) != "" {
			t.Errorf("%s: the caller's request was changed: %v", path, request.Header)
		}
	}
	for i, header := range grafana.headers() {
		if header.Get(accessIDHeader) != testAccessID || header.Get(accessSecretHeader) != testAccessSecret {
			t.Errorf("request %d to Grafana carried %q and %q", i, header.Get(accessIDHeader), header.Get(accessSecretHeader))
		}
	}
	if got := len(grafana.headers()); got != 3 {
		t.Fatalf("Grafana saw %d requests, want 3", got)
	}

	// A redirect that leaves the Grafana host, and a request for another host, carry
	// nothing: the host check sits below the redirect logic of the client.
	response, err := client.Get(grafana.URL + "/redirect")
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	response, err = client.Get(other.URL + "/direct")
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if len(other.headers()) != 2 {
		t.Fatalf("the other server saw %d requests, want 2", len(other.headers()))
	}
	for i, header := range other.headers() {
		if header.Get(accessIDHeader) != "" || header.Get(accessSecretHeader) != "" {
			t.Errorf("request %d to another host carried the service token: %v", i, header)
		}
	}
}

func TestServiceTokenReplacesHeadersAnEarlierLayerSet(t *testing.T) {
	grafana := newEchoServer(t, nil)
	s := accessSettings(t, grafana.URL, nil)
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, grafana.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set(accessIDHeader, "from-an-earlier-layer")
	request.Header.Set("Cf-Access-Client-Secret", "from-an-earlier-layer")
	response, err := s.WithGrafanaAccess(http.DefaultTransport).RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	header := grafana.headers()[0]
	if header.Get(accessIDHeader) != testAccessID || header.Get(accessSecretHeader) != testAccessSecret || len(header.Values(accessIDHeader)) != 1 {
		t.Errorf("headers = %v, want only the configured service token", header)
	}
}

func TestServiceTokenFromFilesRotatesWithoutARestart(t *testing.T) {
	grafana := newEchoServer(t, nil)
	dir := t.TempDir()
	idFile := writeFile(t, dir, "id", "id-one\n", 0o600)
	secretFile := writeFile(t, dir, "secret", "secret-one\n", 0o600)
	values := validEnv()
	values["GRAFANA_URL"] = grafana.URL
	values["GRAFANA_CF_ACCESS_CLIENT_ID_FILE"] = idFile
	values["GRAFANA_CF_ACCESS_CLIENT_SECRET_FILE"] = secretFile
	now := time.Date(2026, 11, 6, 10, 0, 0, 0, time.UTC)
	env := envOf(values)
	env.Now = func() time.Time { return now }
	s, err := Load(env)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: s.WithGrafanaAccess(http.DefaultTransport)}
	get := func() {
		t.Helper()
		response, err := client.Get(grafana.URL)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
	}
	get()
	writeFile(t, dir, "id", "id-two\n", 0o600)
	writeFile(t, dir, "secret", "secret-two\n", 0o600)
	get()
	now = now.Add(RefreshInterval + time.Second)
	get()
	seen := grafana.headers()
	for i, want := range [][2]string{{"id-one", "secret-one"}, {"id-one", "secret-one"}, {"id-two", "secret-two"}} {
		if seen[i].Get(accessIDHeader) != want[0] || seen[i].Get(accessSecretHeader) != want[1] {
			t.Errorf("request %d carried %q and %q, want %q and %q", i, seen[i].Get(accessIDHeader), seen[i].Get(accessSecretHeader), want[0], want[1])
		}
	}
}

type closeRecorder struct {
	io.Reader
	closed bool
}

func (c *closeRecorder) Close() error {
	c.closed = true
	return nil
}

func TestServiceTokenThatCannotBeReadFailsTheRequestWithoutSendingIt(t *testing.T) {
	grafana := newEchoServer(t, nil)
	dir := t.TempDir()
	values := validEnv()
	values["GRAFANA_URL"] = grafana.URL
	values["GRAFANA_CF_ACCESS_CLIENT_ID"] = testAccessID
	values["GRAFANA_CF_ACCESS_CLIENT_SECRET_FILE"] = filepath.Join(dir, "absent")
	s, err := Load(envOf(values))
	if err != nil {
		t.Fatal(err)
	}
	body := &closeRecorder{Reader: strings.NewReader("{}")}
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, grafana.URL+"/api/ds/query", body)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.WithGrafanaAccess(http.DefaultTransport).RoundTrip(request)
	if err == nil || !strings.Contains(err.Error(), "GRAFANA_CF_ACCESS_CLIENT_SECRET_FILE") {
		t.Fatalf("RoundTrip() error = %v, want it to name the setting", err)
	}
	if strings.Contains(err.Error(), testAccessID) {
		t.Errorf("the error prints the client ID: %v", err)
	}
	if !body.closed {
		t.Error("the request body was not closed")
	}
	if len(grafana.headers()) != 0 {
		t.Error("a request went out without the service token")
	}
}

func TestServiceTokenWithABadCharacterFailsWithoutPrintingIt(t *testing.T) {
	grafana := newEchoServer(t, nil)
	dir := t.TempDir()
	secretFile := writeFile(t, dir, "secret", "first-half\nsecond-half\n", 0o600)
	values := validEnv()
	values["GRAFANA_URL"] = grafana.URL
	values["GRAFANA_CF_ACCESS_CLIENT_ID"] = testAccessID
	values["GRAFANA_CF_ACCESS_CLIENT_SECRET_FILE"] = secretFile
	s, err := Load(envOf(values))
	if err != nil {
		t.Fatal(err)
	}
	_, err = (&http.Client{Transport: s.WithGrafanaAccess(http.DefaultTransport)}).Get(grafana.URL)
	if err == nil {
		t.Fatal("a header value with a line break must not be sent")
	}
	for _, leak := range []string{"first-half", "second-half", testAccessID} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("the error prints %q: %v", leak, err)
		}
	}
	if len(grafana.headers()) != 0 {
		t.Error("a request went out with a broken header")
	}
}

func TestSecretsStayHiddenFromEveryWayOfPrintingThem(t *testing.T) {
	s, err := Load(envOf(accessEnv()))
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	for _, handler := range []slog.Handler{slog.NewJSONHandler(&out, nil), slog.NewTextHandler(&out, nil)} {
		slog.New(handler).Info("starting", "secret", s.CFAccessClientSecret, "id", s.CFAccessClientID, "token", s.GrafanaToken, "settings", s)
	}
	encoded, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	prints := []string{
		out.String(),
		string(encoded),
		fmt.Sprintf("%v|%+v|%#v", s, s, s),
		fmt.Sprintf("%v|%+v|%#v|%s", s.CFAccessClientSecret, s.CFAccessClientID, s.CFAccessClientSecret, s.CFAccessClientID),
		fmt.Sprint(s.CFAccessClientSecret),
	}
	for i, text := range prints {
		for _, value := range []string{testAccessID, testAccessSecret, "glsa_secret", testToken} {
			if strings.Contains(text, value) {
				t.Errorf("print %d holds %q: %s", i, value, text)
			}
		}
	}
	if got := s.CFAccessClientSecret.String(); got != "GRAFANA_CF_ACCESS_CLIENT_SECRET" {
		t.Errorf("String() = %q, want the variable name", got)
	}
	var none *Secret
	if none.String() != "" {
		t.Error("a nil Secret must print as empty")
	}
}

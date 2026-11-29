package maasapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// maas-api's auth middleware 500s (AUTH_FAILURE refId 002) on any v1 call
// missing a non-empty X-MaaS-Group header. The client must refuse those
// calls locally, naming the real problem, instead of sending a request that
// fails with a confusing auth error.
func TestClientRefusesGrouplessCalls(t *testing.T) {
	c := NewClient("http://127.0.0.1:1", "test-tenant") // never dialed: guard must fire first
	tests := []struct {
		name string
		run  func() error
	}{
		{"search nil groups", func() error { _, err := c.SearchAPIKeys(context.Background(), "u@x.com", nil); return err }},
		{"search empty groups", func() error { _, err := c.SearchAPIKeys(context.Background(), "u@x.com", []string{}); return err }},
		{"revoke nil groups", func() error { return c.RevokeAPIKey(context.Background(), "key-1", nil) }},
		{"revoke empty groups", func() error { return c.RevokeAPIKey(context.Background(), "key-1", []string{}) }},
	}
	for _, tc := range tests {
		err := tc.run()
		if err == nil {
			t.Fatalf("%s: want local refusal, got nil error", tc.name)
		}
		if !strings.Contains(err.Error(), "no groups") {
			t.Fatalf("%s: error %q should name the missing groups, not leak a transport/auth error", tc.name, err)
		}
	}
}

func TestUserScopedKeyCallsPresentTheOwner(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("X-MaaS-Username"); got != "alice@example.com" {
			t.Errorf("X-MaaS-Username = %q, want the key owner", got)
		}
		if got := r.Header.Get("X-MaaS-Group"); got != `["team-a"]` {
			t.Errorf("X-MaaS-Group = %q", got)
		}
		if got := r.Header.Get("Authorization"); got != "" {
			t.Errorf("Authorization = %q, want no admin bearer", got)
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/api-keys/search":
			var body struct {
				Filters struct{ Username string } `json:"filters"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.Filters.Username != "alice@example.com" {
				t.Errorf("search filter username = %q", body.Filters.Username)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": []map[string]any{{"id": "k1"}}, "has_more": false})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/api-keys/k1":
			w.WriteHeader(http.StatusOK)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
	}))
	defer server.Close()

	c := NewClient(server.URL, "test-tenant")
	keys, err := c.ListUserAPIKeys(context.Background(), " alice@example.com ", "team-a")
	if err != nil || len(keys) != 1 || keys[0].ID != "k1" {
		t.Fatalf("ListUserAPIKeys = %v, %v", keys, err)
	}
	if status, err := c.RevokeUserAPIKey(context.Background(), "k1", "alice@example.com", "team-a"); err != nil || status != http.StatusOK {
		t.Fatalf("RevokeUserAPIKey = %d, %v", status, err)
	}
	if _, err := c.RevokeUserAPIKey(context.Background(), "k1", "", "team-a"); err == nil {
		t.Fatal("revoke without owner should fail locally")
	}
}

func TestClientErrorsAndLogsDoNotLeakResponseBody(t *testing.T) {
	const secret = "upstream-response-secret"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(secret))
	}))
	defer server.Close()

	c := NewClient(server.URL, "test-tenant")
	ctx := context.Background()
	tests := []struct {
		name string
		err  error
	}{
		{"create", func() error { _, err := c.CreateAPIKey(ctx, "alice@example.com", "team-a", "atlas"); return err }()},
		{"search", func() error { _, err := c.SearchAPIKeys(ctx, "alice@example.com", []string{"team-a"}); return err }()},
		{"revoke", c.RevokeAPIKey(ctx, "key-1", []string{"team-a"})},
	}
	for _, tc := range tests {
		if tc.err == nil {
			t.Fatalf("%s: want upstream error", tc.name)
		}
		if strings.Contains(tc.err.Error(), secret) {
			t.Fatalf("%s: error leaked upstream response body: %q", tc.name, tc.err)
		}
	}

	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(old)
	_, _ = c.SearchAPIKeys(ctx, "alice@example.com", []string{"team-a"})
	if strings.Contains(logs.String(), secret) {
		t.Fatalf("search log leaked upstream response body: %q", logs.String())
	}
	if !strings.Contains(logs.String(), "status=502") {
		t.Fatalf("search log should retain status classification, got %q", logs.String())
	}
}

func TestIsUserAPIKeyRevokedRequiresCompleteScopedMetadata(t *testing.T) {
	const metadata = `{"id":"key-1","username":"alice","tenant":"test-tenant","status":"revoked"}`
	const diagnosticMarker = "fixture-response-marker"
	for _, tc := range []struct {
		name, tenant, body       string
		wantRequest, wantRevoked bool
	}{
		{"confirmed", "test-tenant", metadata, true, true},
		{"missing configured tenant", "", metadata, false, false},
		{"malformed suffix", "test-tenant", metadata + diagnosticMarker, true, false},
		{"oversized body", "test-tenant", metadata + strings.Repeat(" ", 64<<10), true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requested := false
			client := NewClient("http://fixture.invalid", tc.tenant)
			client.client = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				requested = true
				if req.Method != http.MethodGet || req.URL.Path != "/v1/api-keys/key-1" ||
					req.Header.Get("X-MaaS-Username") != "alice" || req.Header.Get("X-MaaS-Tenant") != tc.tenant {
					t.Fatal("revocation confirmation did not use the expected key or scope")
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})}
			revoked, err := client.IsUserAPIKeyRevoked(t.Context(), "key-1", "alice", "team-a")
			if requested != tc.wantRequest || revoked != tc.wantRevoked || (err == nil) != tc.wantRevoked {
				t.Errorf("requested=%v revoked=%v error=%t; want requested=%v revoked=%v",
					requested, revoked, err != nil, tc.wantRequest, tc.wantRevoked)
			}
			if err != nil && strings.Contains(err.Error(), diagnosticMarker) {
				t.Error("verification error exposed upstream response content")
			}
		})
	}
}

func TestRevokeAPIKeyRejectsRedirectWhenClientFollowsRedirects(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete && r.URL.Path == "/v1/api-keys/key-1" {
			w.Header().Set("Location", "/login")
			w.WriteHeader(http.StatusFound)
			return
		}
		t.Error("admin exact-key revoke followed a redirect")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := NewClient(server.URL, "test-tenant")
	err := client.RevokeAPIKey(t.Context(), "key-1", []string{"team-a"})
	if err == nil || !strings.Contains(err.Error(), "status 302") {
		t.Fatalf("expected redirect rejection, got %v", err)
	}
}

func TestRevokeAPIKeyAcceptsOnly2xx(t *testing.T) {
	for _, tc := range []struct {
		status  int
		wantErr bool
	}{
		{http.StatusContinue, true},
		{http.StatusOK, false},
		{http.StatusNoContent, false},
		{http.StatusMultipleChoices, true},
		{http.StatusBadRequest, true},
	} {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			client := NewClient("http://fixture.invalid", "test-tenant")
			client.client = &http.Client{Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(""))}, nil
			})}
			err := client.RevokeAPIKey(context.Background(), "key-1", []string{"team-a"})
			if (err != nil) != tc.wantErr {
				t.Fatalf("error=%v; want error=%v", err, tc.wantErr)
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func TestRevokeAllUserAPIKeysAcceptsOnly2xx(t *testing.T) {
	for _, tc := range []struct {
		status    int
		body      string
		wantErr   bool
		wantN     int
		wantKnown bool
	}{
		{http.StatusContinue, "", true, 0, false},
		{http.StatusOK, `{"revokedCount":2}`, false, 2, true},
		{http.StatusOK, `{}`, false, 0, false},
		{http.StatusOK, `{"revokedCount":null}`, false, 0, false},
		{http.StatusOK, `{"revokedCount":-1}`, true, 0, false},
		{http.StatusAccepted, `{"revokedCount":3}`, false, 3, true},
		{http.StatusNoContent, "", false, 0, false},
		{http.StatusMultipleChoices, "", true, 0, false},
		{http.StatusBadRequest, "", true, 0, false},
	} {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			client := NewClient("http://fixture.invalid", "test-tenant")
			client.client = &http.Client{Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})}
			n, known, err := client.RevokeAllUserAPIKeys(context.Background(), "alice", "team-a", false)
			if (err != nil) != tc.wantErr {
				t.Fatalf("error=%v; want error=%v", err, tc.wantErr)
			}
			if !tc.wantErr && n != tc.wantN {
				t.Fatalf("count=%d; want %d", n, tc.wantN)
			}
			if !tc.wantErr && known != tc.wantKnown {
				t.Fatalf("known=%v; want %v", known, tc.wantKnown)
			}
		})
	}
}

func TestCreateAPIKeyCompletesKnownMetadata(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/api-keys" {
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("X-MaaS-Username"); got != "alice@example.com" {
			t.Errorf("X-MaaS-Username = %q", got)
		}
		if got := r.Header.Get("X-MaaS-Tenant"); got != "models-as-a-service" {
			t.Errorf("X-MaaS-Tenant = %q", got)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "key-1", "key": "sk-test-secret", "name": "atlas",
		})
	}))
	defer server.Close()

	c := NewClient(server.URL, "models-as-a-service")
	key, err := c.CreateAPIKey(context.Background(), " alice@example.com ", "GE", "atlas")
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	if key.ID != "key-1" || key.Key != "sk-test-secret" || key.Name != "atlas" ||
		key.Username != "alice@example.com" || key.Tenant != "models-as-a-service" || key.Status != "active" {
		t.Fatalf("CreateAPIKey response = %#v", key)
	}
	if key.Subscription != "" || key.CreationDate != "" || key.ExpirationDate != "" {
		t.Fatalf("CreateAPIKey invented unknown metadata: %#v", key)
	}
}

func TestCreateAPIKeyPreservesMetadataReturnedByMaaS(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "key-1", "key": "sk-test-secret", "name": "atlas",
			"username": "canonical@example.com", "tenant": "canonical-tenant", "status": "pending",
		})
	}))
	defer server.Close()

	key, err := NewClient(server.URL, "request-tenant").CreateAPIKey(context.Background(), "request@example.com", "GE", "atlas")
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	if key.Username != "canonical@example.com" || key.Tenant != "canonical-tenant" || key.Status != "pending" {
		t.Fatalf("MaaS metadata was overwritten: %#v", key)
	}
}

func TestCreateUserAPIKeyRejectsJSONRedirects(t *testing.T) {
	for _, status := range []int{300, 301, 302, 307, 308} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			c := NewClient("http://fixture.invalid", "")
			c.client = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
			})}
			key, err := c.CreateUserAPIKey(context.Background(), "alice", "users", CreateKeyRequest{Name: "test"})
			if err == nil || key != nil {
				t.Fatalf("redirect accepted: key=%+v err=%v", key, err)
			}
		})
	}
}

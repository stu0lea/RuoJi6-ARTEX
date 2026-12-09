package oob

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	ishserver "github.com/projectdiscovery/interactsh/pkg/server"
)

type fakeOOBStore struct {
	mu         sync.Mutex
	session    *db.OOBSession
	tokens     []string
	unread     []*db.OOBInteraction
	inserted   []*db.OOBInteraction
	marked     []int64
	lastLimit  int
	lastTaskID int64
	lastToken  string
}

func (f *fakeOOBStore) LoadOOBSession(taskID int64) (*db.OOBSession, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.session, nil
}

func (f *fakeOOBStore) SaveOOBSession(taskID int64, serverURL, sessionYAML string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.session = &db.OOBSession{TaskID: taskID, ServerURL: serverURL, SessionYAML: sessionYAML}
	return nil
}

func (f *fakeOOBStore) AddOOBToken(taskID int64, token, url, note string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokens = append(f.tokens, token)
	return nil
}

func (f *fakeOOBStore) OOBTokenCount(taskID int64) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.tokens), nil
}

func (f *fakeOOBStore) ListOOBTokens(taskID int64) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.tokens...), nil
}

func (f *fakeOOBStore) InsertOOBInteraction(taskID int64, it *db.OOBInteraction) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inserted = append(f.inserted, it)
	f.unread = append(f.unread, it)
	return nil
}

func (f *fakeOOBStore) UnreadOOBInteractions(taskID int64, token string, limit int) ([]*db.OOBInteraction, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastTaskID = taskID
	f.lastToken = token
	f.lastLimit = limit
	out := f.unread
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (f *fakeOOBStore) MarkOOBInteractionsDelivered(taskID int64, ids []int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.marked = append(f.marked, ids...)
	return nil
}

func (f *fakeOOBStore) insertedCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.inserted)
}

func TestNormalizeServerURL(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{name: "bare host", raw: " oast.example.com/ ", want: "https://oast.example.com"},
		{name: "http port", raw: "http://127.0.0.1:8080", want: "http://127.0.0.1:8080"},
		{name: "case and path", raw: "HTTPS://OAST.example.com/base/", want: "https://oast.example.com/base"},
		{name: "empty", raw: "", want: ""},
		{name: "unsupported scheme", raw: "ftp://oast.example.com", wantErr: true},
		{name: "missing host", raw: "https:///poll", wantErr: true},
		{name: "malformed", raw: "://bad", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NormalizeServerURL(tc.raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("NormalizeServerURL(%q) = %q, want error", tc.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("NormalizeServerURL(%q): %v", tc.raw, err)
			}
			if got != tc.want {
				t.Fatalf("NormalizeServerURL(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

func TestConfigNormalizesMaxTokensPerTask(t *testing.T) {
	tests := []struct {
		name string
		in   int
		want int
	}{
		{name: "default", in: 0, want: DefaultMaxTokensPerTask},
		{name: "negative", in: -1, want: DefaultMaxTokensPerTask},
		{name: "configured", in: 750, want: 750},
		{name: "clamped", in: MaxTokensPerTaskLimit + 1, want: MaxTokensPerTaskLimit},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{MaxTokensPerTask: tc.in}.normalized()
			if cfg.MaxTokensPerTask != tc.want {
				t.Fatalf("MaxTokensPerTask = %d, want %d", cfg.MaxTokensPerTask, tc.want)
			}
		})
	}
}

func TestTokenFromHostAndNormalizeTokenArg(t *testing.T) {
	hostTests := map[string]string{
		"ABC123.OAST.EXAMPLE.COM":            "abc123",
		"https://abc123.oast.example.com/p":  "abc123",
		"http://abc123.oast.example.com:443": "abc123",
		"localhost":                          "localhost",
		"":                                   "",
	}
	for raw, want := range hostTests {
		if got := tokenFromHost(raw); got != want {
			t.Errorf("tokenFromHost(%q) = %q, want %q", raw, got, want)
		}
	}

	argTests := map[string]string{
		" ABC123 ":                "abc123",
		"ABC123.OAST.EXAMPLE.COM": "abc123",
		" HTTPS://ABC123.OAST.EXAMPLE.COM/a?b=c ": "abc123",
	}
	for raw, want := range argTests {
		if got := normalizeTokenArg(raw); got != want {
			t.Errorf("normalizeTokenArg(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestMatchToken(t *testing.T) {
	tokens := []string{"abc123", "zzz999"}
	tests := []struct {
		name string
		in   *ishserver.Interaction
		want string
	}{
		{
			name: "http unique id",
			in:   &ishserver.Interaction{UniqueID: "ABC123.OAST.EXAMPLE.COM", FullId: "ABC123.OAST.EXAMPLE.COM"},
			want: "abc123",
		},
		{
			name: "nested full id",
			in:   &ishserver.Interaction{UniqueID: "abc123", FullId: "abc123.sub.oast.example.com"},
			want: "abc123",
		},
		{
			name: "smtp from",
			in:   &ishserver.Interaction{SMTPFrom: "<zzz999@oast.example.com>"},
			want: "zzz999",
		},
		{
			name: "not ours",
			in:   &ishserver.Interaction{UniqueID: "other.oast.example.com"},
			want: "",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := matchToken(tokens, tc.in); got != tc.want {
				t.Fatalf("matchToken() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestConvertInteraction(t *testing.T) {
	at := time.Date(2026, 12, 5, 10, 11, 12, 123, time.UTC)
	in := &ishserver.Interaction{
		Protocol:      "http",
		UniqueID:      "abc123.oast.example.com",
		FullId:        "abc123.oast.example.com",
		QType:         "",
		RawRequest:    "POST /submit?id=7 HTTP/1.1\r\nHost: abc123.oast.example.com\r\nX-Test: value\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}",
		RawResponse:   "HTTP/1.1 200 OK\r\n\r\nok",
		RemoteAddress: "203.0.113.9:4567",
		Timestamp:     at,
	}
	got := convertInteraction(42, "abc123", in)
	if got.TaskID != 42 || got.Token != "abc123" || got.Protocol != "http" {
		t.Fatalf("unexpected identity fields: %+v", got)
	}
	if got.FullID != "abc123.oast.example.com" {
		t.Fatalf("full_id = %q", got.FullID)
	}
	if got.Method != "POST" || got.Path != "/submit" || got.Query != "id=7" {
		t.Fatalf("unexpected HTTP fields: %+v", got)
	}
	if got.Headers["X-Test"] != "value" || got.Headers["Content-Type"] != "application/json" {
		t.Fatalf("unexpected headers: %#v", got.Headers)
	}
	if got.Body != `{"ok":true}` || got.RemoteAddress != in.RemoteAddress {
		t.Fatalf("unexpected body/remote: %+v", got)
	}
	if !got.OccurredAt.Equal(at) {
		t.Fatalf("occurred_at = %v, want %v", got.OccurredAt, at)
	}
	var raw rawTranscript
	if err := json.Unmarshal([]byte(got.Raw), &raw); err != nil {
		t.Fatalf("raw transcript is invalid JSON: %v", err)
	}
	if raw.RawRequest != in.RawRequest || raw.RawResponse != in.RawResponse {
		t.Fatalf("raw transcript lost data: %+v", raw)
	}
	if got.DedupeKey == "" {
		t.Fatal("dedupe key is empty")
	}
}

func TestDedupeKeyStableAndDistinct(t *testing.T) {
	in := &ishserver.Interaction{
		Protocol:      "dns",
		RemoteAddress: "203.0.113.9",
		Timestamp:     time.Date(2026, 12, 5, 10, 11, 12, 0, time.UTC),
		QType:         "A",
		RawRequest:    ";; QUESTION SECTION",
	}
	a := dedupeKey(1, "abc123", in)
	b := dedupeKey(1, "abc123", in)
	if a != b {
		t.Fatalf("dedupe key is unstable: %q != %q", a, b)
	}
	in.RawRequest = ";; different"
	if c := dedupeKey(1, "abc123", in); c == a {
		t.Fatal("dedupe key did not change with the request")
	}
}

func TestTruncateCleansPostgresText(t *testing.T) {
	dirty := "prefix\x00middle\xffsuffix"
	got := truncate(dirty, 100)
	if strings.ContainsRune(got, '\x00') {
		t.Fatalf("truncate left a NUL: %q", got)
	}
	if !utf8.ValidString(got) {
		t.Fatalf("truncate returned invalid UTF-8: %q", got)
	}
	if !strings.Contains(got, "\uFFFD") {
		t.Fatalf("truncate did not replace invalid UTF-8: %q", got)
	}

	long := strings.Repeat("中", 4)
	got = truncate(long, 7)
	if !strings.HasSuffix(got, "\n[truncated]") {
		t.Fatalf("truncate marker missing: %q", got)
	}
	if !utf8.ValidString(got) {
		t.Fatalf("truncated string is invalid UTF-8: %q", got)
	}
	if strings.HasPrefix(got, "中中中") {
		t.Fatalf("truncate split past the byte limit: %q", got)
	}
}

func TestPollReadsPersistedInteractionsWithoutStartingClient(t *testing.T) {
	store := &fakeOOBStore{
		tokens: []string{"abc123"},
		unread: []*db.OOBInteraction{
			{ID: 7, TaskID: 42, Token: "abc123", Protocol: "dns"},
			{ID: 8, TaskID: 42, Token: "abc123", Protocol: "http"},
		},
	}
	m := NewManager(store, Config{Enabled: true, ServerURL: "https://oast.example.com"})
	got, err := m.Poll(42, "ABC123.oast.example.com", 999)
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if len(got) != 2 || got[0].ID != 7 || got[1].ID != 8 {
		t.Fatalf("Poll returned %#v", got)
	}
	if store.lastTaskID != 42 || store.lastToken != "abc123" || store.lastLimit != 50 {
		t.Fatalf("unexpected store query: task=%d token=%q limit=%d", store.lastTaskID, store.lastToken, store.lastLimit)
	}
	if !reflect.DeepEqual(store.marked, []int64{7, 8}) {
		t.Fatalf("marked = %v, want [7 8]", store.marked)
	}
}

func TestPollRejectsDisabledAndForeignTokens(t *testing.T) {
	disabled := NewManager(&fakeOOBStore{tokens: []string{"abc123"}}, Config{})
	if _, err := disabled.Poll(42, "abc123", 20); !errors.Is(err, ErrDisabled) {
		t.Fatalf("disabled Poll error = %v, want ErrDisabled", err)
	}

	store := &fakeOOBStore{tokens: []string{"abc123"}}
	m := NewManager(store, Config{Enabled: true, ServerURL: "https://oast.example.com"})
	if _, err := m.Poll(42, "other", 20); err == nil || !strings.Contains(err.Error(), "不属于") {
		t.Fatalf("foreign token error = %v", err)
	}
	if store.lastLimit != 0 {
		t.Fatalf("foreign token should be rejected before querying interactions, limit=%d", store.lastLimit)
	}
}

func TestPollTracksConsecutiveEmptyPollsAndResetsOnHit(t *testing.T) {
	store := &fakeOOBStore{tokens: []string{"abc123"}}
	m := NewManager(store, Config{Enabled: true, ServerURL: "https://oast.example.com"})

	for i := 1; i <= EmptyPollStopAt; i++ {
		if _, err := m.Poll(42, "abc123", 20); err != nil {
			t.Fatalf("empty Poll %d: %v", i, err)
		}
		if got := m.EmptyPollCount(42, "abc123"); got != i {
			t.Fatalf("empty count after poll %d = %d", i, got)
		}
	}
	if m.EmptyPollCount(43, "abc123") != 0 {
		t.Fatal("empty poll count leaked to another task")
	}

	store.unread = []*db.OOBInteraction{{ID: 9, TaskID: 42, Token: "abc123", Protocol: "http"}}
	if _, err := m.Poll(42, "abc123", 20); err != nil {
		t.Fatalf("Poll with hit: %v", err)
	}
	if got := m.EmptyPollCount(42, "abc123"); got != 0 {
		t.Fatalf("empty count after hit = %d, want 0", got)
	}
}

func TestTestConnectionRejectsInvalidURLBeforeDialing(t *testing.T) {
	if err := TestConnection("ftp://oast.example.com", ""); err == nil {
		t.Fatal("TestConnection accepted a non-HTTP server URL")
	}
	if err := TestConnection("https:///poll", ""); err == nil {
		t.Fatal("TestConnection accepted a URL without a host")
	}
}

// Set ARTEX_OOB_TEST_SERVER to a running interactsh server, for example
// http://lvh.me:18080 in local Docker, to exercise registration, callback
// polling, persistence, and oob_poll end to end.
func TestInteractshHTTPRoundTrip(t *testing.T) {
	serverURL := strings.TrimSpace(os.Getenv("ARTEX_OOB_TEST_SERVER"))
	if serverURL == "" {
		t.Skip("set ARTEX_OOB_TEST_SERVER to run the live interactsh roundtrip")
	}

	store := &fakeOOBStore{}
	m := NewManager(store, Config{Enabled: true, ServerURL: serverURL})
	m.pollInterval = 500 * time.Millisecond
	defer m.Close()

	tok, err := m.Generate(4242, "integration roundtrip")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy: nil,
		},
	}
	resp, err := client.Get(tok.URL + "/artex-oob-test?source=integration")
	if err != nil {
		t.Fatalf("trigger callback: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	deadline := time.Now().Add(30 * time.Second)
	for store.insertedCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(500 * time.Millisecond)
	}
	if store.insertedCount() == 0 {
		t.Fatal("interactsh callback was not persisted before timeout")
	}

	got, err := m.Poll(4242, tok.Token, 20)
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("Poll returned %d interactions, want 1: %#v", len(got), got)
	}
	it := got[0]
	if it.Protocol != "http" || it.Method != "GET" ||
		it.Path != "/artex-oob-test" || it.Query != "source=integration" {
		t.Fatalf("unexpected interaction: %+v", it)
	}
}

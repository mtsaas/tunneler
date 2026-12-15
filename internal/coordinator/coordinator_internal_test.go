package coordinator

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/mtsaas/tunneler/internal/api"
)

// TestResumeExpiredSessions starts a coordinator on a database of sessions
// that all expired while it was down. Each one's timer fires at once, so its
// revocation runs while New is still resuming the others, which -race
// reports if New resumes them outside c.mu. Every session ends up revoked.
func TestResumeExpiredSessions(t *testing.T) {
	const n = 300
	path := filepath.Join(t.TempDir(), "t.db")
	st, err := openStore(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := range n {
		s := &session{
			info: api.Session{
				ID:        fmt.Sprint("S", i),
				Owner:     "alice@example.com",
				Cluster:   "prod",
				Service:   "shop-postgres",
				Kind:      "postgres",
				Username:  fmt.Sprint("tnl_alice_", i),
				ExpiresAt: time.Now().Add(-time.Hour),
			},
			subject: "sub-1",
		}
		if err := st.insert(s); err != nil {
			t.Fatal(err)
		}
	}
	st.db.Close()

	c, err := New(&Config{Database: path}, nil, slog.New(slog.DiscardHandler), slog.DiscardHandler)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// With no exit node connected to drop their accounts, the revocations
	// keep the sessions on record as pending drops.
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		saved, err := c.store.load()
		if err != nil {
			t.Fatal(err)
		}
		revoked := 0
		for _, s := range saved {
			if s.revoked {
				revoked++
			}
		}
		if revoked == n {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d expired sessions revoked", revoked, n)
		}
	}
}

func TestAuditUserAgentSanitization(t *testing.T) {
	reqWithUA := func(ua string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		if ua != "" {
			r.Header.Set("User-Agent", ua)
		}
		return r
	}

	if got := auditUserAgent(reqWithUA("")); got != "" {
		t.Fatalf("empty UA = %q, want empty", got)
	}
	if got := auditUserAgent(reqWithUA("   \t\r\n  ")); got != "" {
		t.Fatalf("whitespace UA = %q, want empty", got)
	}
	if attr := userAgentAttr(""); !attr.Equal(slog.Attr{}) {
		t.Fatalf("userAgentAttr(\"\") = %v, want zero Attr", attr)
	}
	if got := auditUserAgent(reqWithUA("  my-app/1.2 tunneler-go/v0.10.0  ")); got != "my-app/1.2 tunneler-go/v0.10.0" {
		t.Fatalf("trimmed UA = %q", got)
	}
	if got := auditUserAgent(reqWithUA("app/1\r\ninjected\x00\x7f/2")); got != "app/1injected/2" {
		t.Fatalf("control chars UA = %q, want %q", got, "app/1injected/2")
	}

	// Length cap must respect UTF-8 rune boundaries.
	longUTF8 := strings.Repeat("é", maxAuditUserAgentLen) // 2 bytes per rune
	got := auditUserAgent(reqWithUA(longUTF8))
	if len(got) > maxAuditUserAgentLen {
		t.Fatalf("len(got) = %d, want <= %d", len(got), maxAuditUserAgentLen)
	}
	if !utf8.ValidString(got) {
		t.Fatalf("truncated UA is not valid UTF-8: %q", got)
	}
	if len(got) != maxAuditUserAgentLen {
		t.Fatalf("len(got) = %d, want %d", len(got), maxAuditUserAgentLen)
	}

	// Odd prefix + 2-byte runes should cap at 255 bytes rather than splitting a rune.
	oddUTF8 := "a" + strings.Repeat("é", maxAuditUserAgentLen)
	gotOdd := auditUserAgent(reqWithUA(oddUTF8))
	if len(gotOdd) != maxAuditUserAgentLen-1 || !utf8.ValidString(gotOdd) {
		t.Fatalf("odd UTF-8 truncation len=%d valid=%v", len(gotOdd), utf8.ValidString(gotOdd))
	}
}

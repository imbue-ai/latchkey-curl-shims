// Runs real latchkey with LATCHKEY_CURL pointing at the router, against a
// local HTTPS server that replies with what it received: the request's
// headers and its TLS ClientHello. This checks what the router's own tests
// cannot, since they call the router with argv written by hand: that it
// still routes the invocations latchkey actually makes.
//
// The ClientHello is compared with the ones `curl-impersonate
// --impersonate <profile>` and the system curl send when run directly, so
// the test does not depend on any particular browser profile's fingerprint.
//
// Environment:
//
//	SHIMS_DIR  directory holding latchkey-curl-router and curl-impersonate
//	           side by side, as a release tarball installs them (required)
//	LATCHKEY   the latchkey executable (default: latchkey on PATH)
package integration

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// The profile the router is told to use, through the variable it reads
// its default from, so the reference request can name the same one.
const profile = "chrome150"

// What the server replies with.
type reply struct {
	Path    string      `json:"path"`
	Headers http.Header `json:"headers"`
	Hello   string      `json:"hello"`
}

// isGrease reports whether v is one of the reserved GREASE values
// (RFC 8701), which Chrome picks at random for every connection.
func isGrease(v uint16) bool {
	return v&0x0f0f == 0x0a0a && v>>8 == v&0xff
}

// withoutGrease converts values to plain numbers, so that %x prints
// tls.CurveID and tls.SignatureScheme as numbers rather than as hex of
// their names, and drops the GREASE ones.
func withoutGrease[T ~uint16](values []T) []uint16 {
	var kept []uint16
	for _, v := range values {
		if !isGrease(uint16(v)) {
			kept = append(kept, uint16(v))
		}
	}
	return kept
}

// helloFingerprint describes a ClientHello by what identifies the TLS
// library and its settings: cipher suites, extensions, groups, signature
// schemes, versions and ALPN. GREASE values are dropped, and the extensions
// are sorted, because Chrome sends them in a random order.
func helloFingerprint(info *tls.ClientHelloInfo) string {
	extensions := withoutGrease(info.Extensions)
	slices.Sort(extensions)
	return fmt.Sprintf(
		"ciphers=%x extensions=%x groups=%x points=%x sigalgs=%x versions=%x alpn=%q",
		withoutGrease(info.CipherSuites),
		extensions,
		withoutGrease(info.SupportedCurves),
		info.SupportedPoints,
		withoutGrease(info.SignatureSchemes),
		withoutGrease(info.SupportedVersions),
		info.SupportedProtos,
	)
}

// startServer starts the HTTPS server and returns it with the path of a
// PEM file holding its certificate, for curl's --cacert.
func startServer(t *testing.T) (*httptest.Server, string) {
	var hellos sync.Map // remote address -> fingerprint
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hello, _ := hellos.Load(r.RemoteAddr)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(reply{Path: r.URL.Path, Headers: r.Header, Hello: fmt.Sprint(hello)})
	}))
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{
		GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
			hellos.Store(info.Conn.RemoteAddr().String(), helloFingerprint(info))
			return nil, nil
		},
	}
	server.StartTLS()
	t.Cleanup(server.Close)

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(caFile, certificate, 0o600); err != nil {
		t.Fatal(err)
	}
	return server, caFile
}

// run runs a command and parses its output as the server's reply.
func run(t *testing.T, env []string, name string, args ...string) reply {
	t.Helper()
	output := runOutput(t, env, name, args...)
	var r reply
	if err := json.Unmarshal(output, &r); err != nil {
		t.Fatalf("%s %s: output is not the server's reply: %v\n%s", name, strings.Join(args, " "), err, output)
	}
	return r
}

func runOutput(t *testing.T, env []string, name string, args ...string) []byte {
	t.Helper()
	command := exec.Command(name, args...)
	command.Env = env
	var stderr strings.Builder
	command.Stderr = &stderr
	output, err := command.Output()
	if err != nil {
		t.Fatalf("%s %s: %v\nstdout:\n%s\nstderr:\n%s", name, strings.Join(args, " "), err, output, stderr.String())
	}
	return output
}

func TestLatchkeyThroughTheRouter(t *testing.T) {
	shimsDir := os.Getenv("SHIMS_DIR")
	if shimsDir == "" {
		t.Fatal("SHIMS_DIR must name the directory holding latchkey-curl-router and curl-impersonate")
	}
	router := filepath.Join(shimsDir, "latchkey-curl-router")
	impersonator := filepath.Join(shimsDir, "curl-impersonate")
	latchkey := os.Getenv("LATCHKEY")
	if latchkey == "" {
		latchkey = "latchkey"
	}
	systemCurl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal(err)
	}

	server, caFile := startServer(t)
	base := os.Environ()

	// The two ClientHellos a request may arrive with.
	impersonated := run(t, base, impersonator, "-sS", "--cacert", caFile, "--impersonate", profile, server.URL+"/reference")
	plain := run(t, base, systemCurl, "-sS", "--cacert", caFile, server.URL+"/reference")
	if impersonated.Hello == plain.Hello {
		t.Fatalf("curl-impersonate and the system curl (%s) send the same ClientHello, so it cannot tell which one sent a request:\n%s",
			systemCurl, plain.Hello)
	}

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	env := append(base,
		"LATCHKEY_DIRECTORY="+t.TempDir(),
		"LATCHKEY_ENCRYPTION_KEY="+base64.StdEncoding.EncodeToString(key),
		"LATCHKEY_CURL="+router,
		"LATCHKEY_DIAGNOSTIC_HEADERS=1",
		"LATCHKEY_DISABLE_BROWSER=1",
		"LATCHKEY_DISABLE_COUNTING=1",
		"LATCHKEY_DESKTOP_PROXY_CONFIG=",
		"DATALIB_IMPERSONATE_PROFILE="+profile,
	)
	t.Logf("latchkey %s", strings.TrimSpace(string(runOutput(t, env, latchkey, "--version"))))

	credential := "Bearer canary-" + base64.RawURLEncoding.EncodeToString(key[:9])
	runOutput(t, env, latchkey, "services", "register", "testsvc", "--base-api-url="+server.URL+"/")
	runOutput(t, env, latchkey, "auth", "set", "testsvc", "-H", "Authorization: "+credential)

	checkCommon := func(t *testing.T, r reply) {
		t.Helper()
		if got := r.Headers.Get("Authorization"); got != credential {
			t.Errorf("Authorization = %q, want the credential latchkey stores, %q", got, credential)
		}
		for _, header := range []string{"X-Imbue-Impersonate", "X-Latchkey-Matched-Service"} {
			if values := r.Headers.Values(header); len(values) > 0 {
				t.Errorf("%s reached the server: %q", header, values)
			}
		}
	}

	t.Run("marked request is impersonated", func(t *testing.T) {
		r := run(t, env, latchkey, "curl", "-sS", "--cacert", caFile, "-H", "X-Imbue-Impersonate: 1", server.URL+"/marked")
		checkCommon(t, r)
		if r.Hello != impersonated.Hello {
			t.Errorf("ClientHello is not curl-impersonate's:\n got  %s\n want %s", r.Hello, impersonated.Hello)
		}
		if got := r.Headers.Get("User-Agent"); !strings.Contains(got, "Chrome/") {
			t.Errorf("User-Agent = %q, want Chrome's", got)
		}
		if r.Headers.Get("Sec-Ch-Ua") == "" {
			t.Error("sec-ch-ua is missing")
		}
	})

	t.Run("unmarked request goes to the system curl", func(t *testing.T) {
		r := run(t, env, latchkey, "curl", "-sS", "--cacert", caFile, server.URL+"/unmarked")
		checkCommon(t, r)
		if r.Hello != plain.Hello {
			t.Errorf("ClientHello is not the system curl's:\n got  %s\n want %s", r.Hello, plain.Hello)
		}
	})
}

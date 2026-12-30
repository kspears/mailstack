package main

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kspears/mailstack/internal/accountapi"
)

func TestSiteConfig(t *testing.T) {
	for _, tc := range []struct {
		name, wantErr string
		env           map[string]string
		wantOrigin    string
	}{
		{"complete", "", map[string]string{"MAILCTL_ADMIN_HOST": "Admin.Example.Test", "MAILCTL_TRUSTED_PROXY": "10.0.0.2"}, "https://admin.example.test"},
		{"dev", "", map[string]string{"MAILCTL_ADMIN_HOST": "localhost:8080", "MAILCTL_DEV": "1"}, "http://localhost:8080"},
		{"no host", "MAILCTL_ADMIN_HOST is not set", map[string]string{}, ""},
		{"proxy as a network", "is not one IP address", map[string]string{"MAILCTL_ADMIN_HOST": "admin.example.test", "MAILCTL_TRUSTED_PROXY": "10.0.0.0/24"}, ""},
	} {
		e := &env{getenv: func(k string) string { return tc.env[k] }}
		s, err := e.site()
		switch {
		case tc.wantErr == "" && err != nil:
			t.Errorf("%s: %v", tc.name, err)
		case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
			t.Errorf("%s: error %v, want it to contain %q", tc.name, err, tc.wantErr)
		case tc.wantErr == "" && s.origin() != tc.wantOrigin:
			t.Errorf("%s: origin %q, want %q", tc.name, s.origin(), tc.wantOrigin)
		}
	}
}

func TestDevModeNeedsLoopback(t *testing.T) {
	for listen, refused := range map[string]bool{"127.0.0.1:8080": false, "localhost:8080": false, "[::1]:8080": false, ":8080": true, "0.0.0.0:8080": true} {
		vars := map[string]string{"MAILCTL_ADMIN_HOST": "localhost:8080", "MAILCTL_DEV": "1", "MAILCTL_LISTEN": listen, "MAILCTL_STATE": t.TempDir()}
		if !refused {
			// A loopback listen would go on to serve; binding an unusable port ends it.
			vars["MAILCTL_LISTEN"] = strings.Replace(listen, "8080", "notaport", 1)
		}
		e := &env{getenv: func(k string) string { return vars[k] }, stdout: new(strings.Builder)}
		err := e.serve(nil)
		if got := err != nil && strings.Contains(err.Error(), "only allowed when MAILCTL_LISTEN is a loopback"); got != refused {
			t.Errorf("listen %s: error %v, want refused=%v", listen, err, refused)
		}
	}
}

// With MAILCTL_API_LISTEN set, serve refuses to start without a usable key file.
func TestServeNeedsAPIKey(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, tc := range []struct{ name, file, want string }{
		{"unset", "", "MAILCTL_API_KEY_FILE is not set"},
		{"missing", filepath.Join(dir, "nope"), "MAILCTL_API_KEY_FILE: open"},
		{"not base64", write("bad", "not-base64-at-all!\n"), "must hold the base64 text of at least 32 random bytes"},
		{"too short", write("short", base64.StdEncoding.EncodeToString(make([]byte, 31))+"\n"), "must hold the base64 text of at least 32 random bytes"},
		{"wrapped", write("wrapped", base64.StdEncoding.EncodeToString(make([]byte, 48))[:32]+"\n"+base64.StdEncoding.EncodeToString(make([]byte, 48))[32:]+"\n"), "on one line"},
	} {
		vars := map[string]string{"MAILCTL_ADMIN_HOST": "admin.example.test", "MAILCTL_TRUSTED_PROXY": "10.0.0.2",
			"MAILCTL_STATE": t.TempDir(), "MAILCTL_API_LISTEN": "127.0.0.1:0", "MAILCTL_API_KEY_FILE": tc.file}
		e := &env{getenv: func(k string) string { return vars[k] }, stdout: new(strings.Builder)}
		if err := e.serve(nil); err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "MAILCTL_API_KEY_FILE") {
			t.Errorf("%s: error %v, want one naming MAILCTL_API_KEY_FILE and containing %q", tc.name, err, tc.want)
		}
	}
	for _, listen := range []string{":8081", "0.0.0.0:8081", "[::]:8081", "8081"} {
		vars := map[string]string{"MAILCTL_ADMIN_HOST": "admin.example.test", "MAILCTL_TRUSTED_PROXY": "10.0.0.2",
			"MAILCTL_STATE": t.TempDir(), "MAILCTL_API_LISTEN": listen, "MAILCTL_API_KEY_FILE": write("ok", base64.StdEncoding.EncodeToString(make([]byte, 32)))}
		e := &env{getenv: func(k string) string { return vars[k] }, stdout: new(strings.Builder)}
		if err := e.serve(nil); err == nil || !strings.Contains(err.Error(), "MAILCTL_API_LISTEN must name one address") {
			t.Errorf("listen %q: error %v, want it refused", listen, err)
		}
	}
	key, err := accountapi.ReadKey("MAILCTL_API_KEY_FILE", write("good", "  "+base64.StdEncoding.EncodeToString(make([]byte, 32))+"\n"))
	if err != nil || key != base64.StdEncoding.EncodeToString(make([]byte, 32)) {
		t.Errorf("a good key file: %q, %v", key, err)
	}
}

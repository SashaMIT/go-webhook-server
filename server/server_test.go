package server

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestStartRequiresSecret(t *testing.T) {
	s := NewServer(&Config{
		Method:  "POST",
		Path:    "/hook",
		Port:    0,
		Command: "cat",
		Secret:  "",
	})
	if err := s.Start(); err == nil {
		t.Fatal("expected Start to require SECRET")
	}
}

func TestHandlerRejectsMissingOrBadSignature(t *testing.T) {
	s := NewServer(&Config{
		Method:  "POST",
		Path:    "/hook",
		Port:    8080,
		Command: "cat",
		Secret:  "test-secret",
	})

	body := []byte(`{"ok":true}`)

	req := httptest.NewRequest(http.MethodPost, "/hook", bytes.NewReader(body))
	rr := httptest.NewRecorder()
	s.Handler(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("missing sig: got %d want %d", rr.Code, http.StatusUnauthorized)
	}

	req = httptest.NewRequest(http.MethodPost, "/hook", bytes.NewReader(body))
	req.Header.Set("X-Hub-Signature-256", "sha256=deadbeef")
	rr = httptest.NewRecorder()
	s.Handler(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("bad sig: got %d want %d", rr.Code, http.StatusUnauthorized)
	}
}

func TestHandlerAcceptsValidSignature(t *testing.T) {
	secret := "test-secret"
	s := NewServer(&Config{
		Method:  "POST",
		Path:    "/hook",
		Port:    8080,
		Command: "cat",
		Secret:  secret,
	})

	body := []byte(`{"ok":true}`)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	sig := fmt.Sprintf("sha256=%x", mac.Sum(nil))

	req := httptest.NewRequest(http.MethodPost, "/hook", bytes.NewReader(body))
	req.Header.Set("X-Hub-Signature-256", sig)
	rr := httptest.NewRecorder()
	s.Handler(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("valid sig: got %d want %d body=%q", rr.Code, http.StatusOK, rr.Body.String())
	}
	if got := rr.Body.String(); got != string(body)+"\n" && got != string(body) {
		// `echo` adds a trailing newline; accept either exact body or body+"\n"
		if got != string(body)+"\n" {
			t.Fatalf("unexpected body %q", got)
		}
	}
}

package main

import (
	"bytes"
	"context"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLogoutReportsErrorWhenSessionDeletionFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	a := testApp(t, false)
	cookie := sessionCookieFrom(t, call(a, "POST", "/login", formType, "password=secret"))
	storeDir := filepath.Dir(a.store.path)
	if err := os.Chmod(storeDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(storeDir, 0o700) })

	res := call(a, "POST", "/logout", "", "", "Cookie", cookie)
	if res.status != http.StatusInternalServerError {
		t.Fatalf("expected 500 on logout store failure, got %d %q", res.status, res.body)
	}
	if len(res.header.Values("Set-Cookie")) != 0 {
		t.Fatalf("cookie should not be cleared when deletion fails: %v", res.header.Values("Set-Cookie"))
	}
	if len(a.store.data.Sessions) != 1 {
		t.Fatalf("session should remain in store after failed delete, got %d", len(a.store.data.Sessions))
	}
}

func TestOIDCCallbackReturns500OnStoreFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	a := testApp(t, true)
	if err := a.storePendingFlow("state-1", "flow-1", "nonce-1", "verifier-1", time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	storeDir := filepath.Dir(a.store.path)
	if err := os.Chmod(storeDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(storeDir, 0o700) })

	res := call(a, "GET", "/auth/oidc/callback?code=c1&state=state-1", "", "", "Cookie", flowCookie+"=flow-1")
	if res.status != http.StatusInternalServerError {
		t.Fatalf("expected 500 on callback store failure, got %d %q", res.status, res.body)
	}
}

func TestServeUntilSignalWaitsForActiveHandler(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-release
		io.WriteString(w, "ok")
	})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- serveUntilSignal(ctx, srv, ln) }()

	respCh := make(chan *http.Response, 1)
	errCh := make(chan error, 1)
	go func() {
		resp, err := http.Get("http://" + ln.Addr().String() + "/")
		if err != nil {
			errCh <- err
			return
		}
		respCh <- resp
	}()

	<-entered
	cancel()
	select {
	case err := <-done:
		t.Fatalf("serveUntilSignal returned before active handler completed: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)

	select {
	case err := <-errCh:
		t.Fatalf("in-flight request failed during shutdown: %v", err)
	case resp := <-respCh:
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || string(body) != "ok" {
			t.Fatalf("unexpected response: %d %q", resp.StatusCode, body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for in-flight response")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serveUntilSignal returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serveUntilSignal did not exit after handler completed")
	}
}

func TestOIDCOnlyAuthErrorLinksToErrorParam(t *testing.T) {
	oidcBody := authErrorBody("Organization login failed.", false)
	if !strings.Contains(oidcBody, `href="/login?error=1"`) {
		t.Fatalf("expected OIDC-only auth error link to /login?error=1, got %s", oidcBody)
	}
	mixedBody := authErrorBody("Organization login failed.", true)
	if !strings.Contains(mixedBody, `href="/login"`) {
		t.Fatalf("expected mixed-mode auth error link to /login, got %s", mixedBody)
	}
	a := testApp(t, true)
	a.auth = testOIDCOnly(t)
	res := call(a, "GET", "/login?error=1", "", "")
	if res.status != http.StatusOK || res.header.Get("Location") != "" {
		t.Fatalf("expected 200 without redirect for /login?error=1, got %d %q", res.status, res.header.Get("Location"))
	}
}

func TestNoteCreateRejectsIncompleteAndStoreFailure(t *testing.T) {
	a := testApp(t, false)
	cookie := sessionCookieFrom(t, call(a, "POST", "/login", formType, "password=secret"))

	// Truncated multipart after text field must be rejected, not saved.
	var truncated bytes.Buffer
	w := multipart.NewWriter(&truncated)
	w.WriteField("channel_id", "1")
	w.WriteField("body", "partial note")
	// Intentionally omit w.Close() to simulate a dropped upload.
	res := call(a, "POST", "/notes", w.FormDataContentType(), truncated.String(), "Cookie", cookie)
	if res.status != http.StatusBadRequest {
		t.Fatalf("expected 400 for truncated multipart upload, got %d %q", res.status, res.body)
	}
	if len(a.store.data.Notes) != 0 {
		t.Fatalf("incomplete note was saved: %+v", a.store.data.Notes)
	}

	// Truncated final boundary produces a wrapped io.EOF from NextRawPart;
	// it must also be rejected with 400 rather than treated as clean EOF.
	var cutBoundary bytes.Buffer
	cw := multipart.NewWriter(&cutBoundary)
	cw.WriteField("channel_id", "1")
	cw.WriteField("body", "cut boundary note")
	cw.WriteField("extra", "val")
	cw.Close()
	rawCut := strings.TrimSuffix(cutBoundary.String(), "\r\n")
	rawCut = rawCut[:len(rawCut)-1] // "--boundary-" instead of "--boundary--"
	cutRes := call(a, "POST", "/notes", cw.FormDataContentType(), rawCut, "Cookie", cookie)
	if cutRes.status != http.StatusBadRequest {
		t.Fatalf("expected 400 for truncated final boundary, got %d %q", cutRes.status, cutRes.body)
	}
	if len(a.store.data.Notes) != 0 {
		t.Fatalf("note with truncated final boundary was saved: %+v", a.store.data.Notes)
	}

	// Oversized multipart body after text field must return 413, not save partial note.
	var oversized bytes.Buffer
	ow := multipart.NewWriter(&oversized)
	ow.WriteField("channel_id", "1")
	ow.WriteField("body", "before big attachment")
	part, _ := ow.CreatePart(map[string][]string{
		"Content-Disposition": {`form-data; name="attachment"; filename="big.md"`},
		"Content-Type":        {"text/markdown"},
	})
	part.Write(bytes.Repeat([]byte("x"), maxBodyBytes+1024))
	ow.Close()
	bigRes := call(a, "POST", "/notes", ow.FormDataContentType(), oversized.String(), "Cookie", cookie)
	if bigRes.status != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized multipart upload, got %d %q", bigRes.status, bigRes.body)
	}
	if len(a.store.data.Notes) != 0 {
		t.Fatalf("oversized partial note was saved: %+v", a.store.data.Notes)
	}

	// Store failure must return 500, not redirect cleanly.
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	storeDir := filepath.Dir(a.store.path)
	if err := os.Chmod(storeDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(storeDir, 0o700) })
	var valid bytes.Buffer
	vw := multipart.NewWriter(&valid)
	vw.WriteField("channel_id", "1")
	vw.WriteField("body", "good note")
	vw.Close()
	failRes := call(a, "POST", "/notes", vw.FormDataContentType(), valid.String(), "Cookie", cookie)
	if failRes.status != http.StatusInternalServerError {
		t.Fatalf("expected 500 on note store failure, got %d %q", failRes.status, failRes.body)
	}
}

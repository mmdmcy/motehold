package main

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

// Carried over from the Rust tests: note policy and the listing's preview.

func TestMarkdownAttachmentAcceptsMDFilesAndTextTypes(t *testing.T) {
	if !isMarkdownAttachment(ptr("README.MD"), nil) || !isMarkdownAttachment(nil, ptr("text/markdown; charset=utf-8")) ||
		!isMarkdownAttachment(nil, ptr("text/plain")) {
		t.Fatal("markdown refused")
	}
	if isMarkdownAttachment(ptr("photo.png"), ptr("image/png")) {
		t.Fatal("image taken as markdown")
	}
}

func TestAttachmentFilenameIsSafeForResponseHeaders(t *testing.T) {
	if got := safeAttachmentFilename("../meeting notes.md"); got != "meeting_notes.md" {
		t.Fatal(got)
	}
	if got := safeAttachmentFilename("..."); got != "attachment.md" {
		t.Fatal(got)
	}
	if got := safeAttachmentFilename("é" + strings.Repeat("a", 200)); len(got) != 120 || got[0] != 'a' {
		t.Fatal(got)
	}
}

func TestNoteListingCapsAttachmentPreviewButPreservesFullDownload(t *testing.T) {
	a := testApp(t, false)
	attachment := strings.Repeat("é", maxAttachmentPreviewChars+64)
	if err := a.addNote(1, "", nil, nil, ptr("notes.md"), ptr("text/markdown; charset=utf-8"), []byte(attachment)); err != nil {
		t.Fatal(err)
	}
	var rows []noteRow
	a.store.view(func(d *storeData) { rows = a.listNotes(d, 1) })
	if len(rows) != 1 || utf8.RuneCountInString(*rows[0].attachmentPreview) != maxAttachmentPreviewChars || !rows[0].attachmentPreviewTruncated {
		t.Fatal(rows)
	}
	stored, err := a.store.readBlob(a.store.data.Notes[0].Attachment)
	if err != nil || string(stored) != attachment {
		t.Fatal(err)
	}
}

// New: a whole note with an image goes in through the form and comes back
// out byte for byte.

func TestANoteWithAnImageRoundTrips(t *testing.T) {
	a := testApp(t, false)
	cookie := sessionCookieFrom(t, call(a, "POST", "/login", formType, "password=secret"))
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	w.WriteField("channel_id", "1")
	w.WriteField("body", "  look  ")
	part, _ := w.CreatePart(map[string][]string{"Content-Disposition": {`form-data; name="attachment"; filename="a.png"`}, "Content-Type": {"image/png"}})
	part.Write([]byte("\x89PNG pixels"))
	w.Close()
	r := call(a, "POST", "/notes", w.FormDataContentType(), body.String(), "Cookie", cookie)
	if r.status != http.StatusSeeOther || r.header.Get("Location") != "/notes?channel=1" {
		t.Fatal(r.status, r.header)
	}
	image := call(a, "GET", "/notes/images/1", "", "", "Cookie", cookie)
	if image.status != http.StatusOK || image.body != "\x89PNG pixels" || image.header.Get("Content-Type") != "image/png" || image.header.Get("Cache-Control") != "no-store" {
		t.Fatal(image)
	}
	page := call(a, "GET", "/", "", "", "Cookie", cookie)
	if !strings.Contains(page.body, `<p class="message-text">look</p><img class="message-image" src="/notes/images/1" alt="Image attached in #general">`) {
		t.Fatal(page.body)
	}
}

func multipartNote(channelID, bodyText, fieldName, fileName, contentType string, fileData []byte) (string, string) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	w.WriteField("channel_id", channelID)
	w.WriteField("body", bodyText)
	if fieldName != "" {
		part, _ := w.CreatePart(map[string][]string{
			"Content-Disposition": {`form-data; name="` + fieldName + `"; filename="` + fileName + `"`},
			"Content-Type":        {contentType},
		})
		part.Write(fileData)
	}
	w.Close()
	return w.FormDataContentType(), buf.String()
}

func TestNoteCreateRejectsInvalidAttachmentsAndPreservesDraft(t *testing.T) {
	a := testApp(t, false)
	cookie := sessionCookieFrom(t, call(a, "POST", "/login", formType, "password=secret"))

	cases := []struct {
		name, fileName, contentType string
		data                        []byte
		wantMsg                     string
	}{
		{"unsupported", "evil.exe", "application/octet-stream", []byte("MZ"), "Unsupported file type"},
		{"oversized-md", "big.md", "text/markdown", bytes.Repeat([]byte("a"), maxAttachmentBytes+1), "512 KB"},
		{"oversized-img", "big.png", "image/png", bytes.Repeat([]byte("p"), maxImageBytes+1), "5 MB"},
		{"invalid-utf8-md", "bad.md", "text/markdown", []byte{0xff, 0xfe}, "valid UTF-8"},
		{"empty-file", "empty.md", "text/markdown", nil, "empty"},
	}
	for _, tc := range cases {
		ct, body := multipartNote("1", "keep this draft", "attachment", tc.fileName, tc.contentType, tc.data)
		res := call(a, "POST", "/notes", ct, body, "Cookie", cookie)
		if res.status != http.StatusBadRequest {
			t.Errorf("%s: expected 400, got %d", tc.name, res.status)
		}
		if !strings.Contains(res.body, tc.wantMsg) || !strings.Contains(res.body, "keep this draft") {
			t.Errorf("%s: missing error %q or draft in response", tc.name, tc.wantMsg)
		}
		if len(a.store.data.Notes) != 0 {
			t.Errorf("%s: note should not have been saved", tc.name)
		}
	}

	// Empty unselected browser file part should still allow text-only notes.
	ct, body := multipartNote("1", "text only note", "attachment", "", "application/octet-stream", nil)
	res := call(a, "POST", "/notes", ct, body, "Cookie", cookie)
	if res.status != http.StatusSeeOther || len(a.store.data.Notes) != 1 {
		t.Fatalf("text-only note with empty file input failed: %d notes=%d", res.status, len(a.store.data.Notes))
	}

	// Empty submission with no text and no file returns visible error.
	ct, body = multipartNote("1", "   ", "", "", "", nil)
	res = call(a, "POST", "/notes", ct, body, "Cookie", cookie)
	if res.status != http.StatusBadRequest || !strings.Contains(res.body, "Write a message or attach a file") {
		t.Fatalf("expected 400 for empty note, got %d", res.status)
	}
}

func TestMultibyteNoteMatchesCharacterLimitAndMissingChannelReturns409(t *testing.T) {
	a := testApp(t, false)
	cookie := sessionCookieFrom(t, call(a, "POST", "/login", formType, "password=secret"))

	// 131,073 2-byte runes (>256 KiB bytes, <=262,144 runes) must be accepted.
	multi := strings.Repeat("é", 131073)
	ct, body := multipartNote("1", multi, "", "", "", nil)
	res := call(a, "POST", "/notes", ct, body, "Cookie", cookie)
	if res.status != http.StatusSeeOther || len(a.store.data.Notes) != 1 {
		t.Fatalf("multibyte note within rune limit rejected: %d %d", res.status, len(a.store.data.Notes))
	}

	// Exceeding rune limit must return 400 and preserve draft.
	tooLong := strings.Repeat("a", maxNoteChars+1)
	ct, body = multipartNote("1", tooLong, "", "", "", nil)
	res = call(a, "POST", "/notes", ct, body, "Cookie", cookie)
	if res.status != http.StatusBadRequest || !strings.Contains(res.body, "Message is too long") {
		t.Fatalf("expected 400 for over-limit rune count, got %d", res.status)
	}

	// Posting to a missing/deleted channel returns 409, preserves draft, and shows selector.
	ct, body = multipartNote("999", "orphan draft", "", "", "", nil)
	res = call(a, "POST", "/notes", ct, body, "Cookie", cookie)
	if res.status != http.StatusConflict ||
		!strings.Contains(res.body, "no longer exists") ||
		!strings.Contains(res.body, "orphan draft") ||
		!strings.Contains(res.body, `<select id="channel-select" name="channel_id">`) {
		t.Fatalf("expected 409 with selector and draft, got %d %s", res.status, res.body)
	}
}

func TestChannelCreateAndDeleteValidationAndConfirmation(t *testing.T) {
	a := testApp(t, false)
	cookie := sessionCookieFrom(t, call(a, "POST", "/login", formType, "password=secret"))

	// Whitespace-only channel name returns 400 with visible error.
	bad := call(a, "POST", "/notes/channels", formType, "name=%20%20%20", "Cookie", cookie)
	if bad.status != http.StatusBadRequest || !strings.Contains(bad.body, "Channel name cannot be empty") || !strings.Contains(bad.body, " open>") {
		t.Fatalf("expected 400 for whitespace channel name, got %d", bad.status)
	}

	// Valid channel creation succeeds and renders confirmation link instead of instant delete POST.
	ok := call(a, "POST", "/notes/channels", formType, "name=work", "Cookie", cookie)
	if ok.status != http.StatusSeeOther || ok.header.Get("Location") != "/notes?channel=2" {
		t.Fatalf("expected redirect to channel 2, got %d %q", ok.status, ok.header.Get("Location"))
	}
	if err := a.addNote(2, "hello", nil, nil, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	page := call(a, "GET", "/notes?channel=2", "", "", "Cookie", cookie)
	for _, want := range []string{
		`href="/notes/channels/2/delete"`,
		`aria-current="page"`,
		`<h1># work</h1>`,
		`Create channel`,
		`<label for="channel-name">Channel name</label>`,
		`id="copy-status"`,
	} {
		if !strings.Contains(page.body, want) {
			t.Errorf("notes page missing %q", want)
		}
	}
	if strings.Contains(page.body, "maximum-scale=1") {
		t.Fatal("viewport should not restrict zoom")
	}

	// Confirmation page names channel, message count, Cancel, and delete button.
	confirm := call(a, "GET", "/notes/channels/2/delete", "", "", "Cookie", cookie)
	if confirm.status != http.StatusOK ||
		!strings.Contains(confirm.body, "Delete channel #work?") ||
		!strings.Contains(confirm.body, "1 message") ||
		!strings.Contains(confirm.body, "Cancel") ||
		!strings.Contains(confirm.body, `href="/notes?channel=2"`) {
		t.Fatalf("unexpected confirmation page: %d %s", confirm.status, confirm.body)
	}

	// Deleting the channel removes it and its notes.
	del := call(a, "POST", "/notes/channels/2/delete", "", "", "Cookie", cookie)
	if del.status != http.StatusSeeOther || len(a.store.data.Channels) != 1 || len(a.store.data.Notes) != 0 {
		t.Fatalf("channel delete failed: %d ch=%d notes=%d", del.status, len(a.store.data.Channels), len(a.store.data.Notes))
	}

	// Deleting the last remaining channel returns 409 error page instead of silent redirect.
	lastConfirm := call(a, "GET", "/notes/channels/1/delete", "", "", "Cookie", cookie)
	if lastConfirm.status != http.StatusConflict || !strings.Contains(lastConfirm.body, "last remaining channel") {
		t.Fatalf("expected 409 for last channel confirm, got %d", lastConfirm.status)
	}
	lastDel := call(a, "POST", "/notes/channels/1/delete", "", "", "Cookie", cookie)
	if lastDel.status != http.StatusConflict || !strings.Contains(lastDel.body, "last remaining channel") {
		t.Fatalf("expected 409 for last channel delete, got %d", lastDel.status)
	}
	// Missing channel returns 404.
	missDel := call(a, "POST", "/notes/channels/999/delete", "", "", "Cookie", cookie)
	if missDel.status != http.StatusNotFound {
		t.Fatalf("expected 404 for missing channel delete, got %d", missDel.status)
	}
}

func TestChannelCreateAndDeleteReportStoreFailures(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	a := testApp(t, false)
	cookie := sessionCookieFrom(t, call(a, "POST", "/login", formType, "password=secret"))
	if r := call(a, "POST", "/notes/channels", formType, "name=spare", "Cookie", cookie); r.status != http.StatusSeeOther {
		t.Fatalf("setup channel create failed: %d", r.status)
	}
	storeDir := filepath.Dir(a.store.path)
	if err := os.Chmod(storeDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(storeDir, 0o700) })

	createRes := call(a, "POST", "/notes/channels", formType, "name=blocked", "Cookie", cookie)
	if createRes.status != http.StatusInternalServerError ||
		!strings.Contains(createRes.body, "Could not create channel") ||
		!strings.Contains(createRes.body, `value="blocked"`) {
		t.Fatalf("expected 500 with preserved channel draft, got %d", createRes.status)
	}
	delRes := call(a, "POST", "/notes/channels/2/delete", "", "", "Cookie", cookie)
	if delRes.status != http.StatusInternalServerError || !strings.Contains(delRes.body, "Could not delete channel") {
		t.Fatalf("expected 500 on channel delete store failure, got %d", delRes.status)
	}
}

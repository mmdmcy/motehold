package main

import (
	_ "embed"
	"strconv"
	"strings"
)

// The pages, with accessibility, contrast, greyscale, and error-state fixes.

//go:embed page.css
var pageCSS string

var htmlEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;")

func htmlEscape(value string) string { return htmlEscaper.Replace(value) }

func page(title, body string) string {
	return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover, interactive-widget=resizes-content">
<title>` + htmlEscape(title) + `</title>
<style>
` + pageCSS + `
</style>
</head>
<body>` + body + `</body>
</html>`
}

// loginBody shows the organization login when OIDC is set and the password
// form when a local password is set.
func loginBody(oidcEnabled, localEnabled bool, message string) string {
	return loginPageBody(oidcEnabled, localEnabled, false, message)
}

func loginPageBody(oidcEnabled, localEnabled, loggedOut bool, message string) string {
	notice := ""
	if loggedOut {
		notice = `<p>You have been logged out.</p>`
	}
	organization := ""
	if oidcEnabled {
		label := "Organization login"
		if loggedOut {
			label = "Sign in again"
		}
		organization = `<a class="button" href="/auth/oidc/start">` + label + `</a>`
		if localEnabled {
			organization += `
  <p>Or use the local break-glass account:</p>`
		}
	}
	errorHTML := ""
	if message != "" {
		errorHTML = `<p class="error" role="alert">` + message + `</p>`
	}
	form := ""
	if localEnabled {
		form = `<form action="/login" method="post">
    <label for="password">Local password</label>
    <input id="password" name="password" type="password" autocomplete="current-password" autofocus required>
    <button type="submit">Local login</button>
  </form>`
	}
	if notice != "" {
		return `
<main class="login">
  <h1>Motehold</h1>
  ` + notice + `
  ` + organization + `
  ` + errorHTML + `
  ` + form + `
</main>
`
	}
	return `
<main class="login">
  <h1>Motehold</h1>
  ` + organization + `
  ` + errorHTML + `
  ` + form + `
</main>
`
}

func authErrorBody(message string, localEnabled bool) string {
	href := "/login?error=1"
	back := "Back to login"
	if localEnabled {
		href = "/login"
		back = "Use local break-glass login"
	}
	return `<main class="login"><h1>Motehold</h1><p class="error" role="alert">` + message +
		`</p><p><a class="button ghost" href="` + href + `">` + back + `</a></p></main>`
}

func statusErrorPage(heading, message, backHref, backLabel string) string {
	return page(heading, `
<nav><a class="brand" href="/">Motehold</a><a class="nav-link" href="/notes">Notes</a><form action="/logout" method="post"><button class="ghost" type="submit">Log out</button></form></nav>
<main class="status-page">
  <section class="confirm-card">
    <h1>`+htmlEscape(heading)+`</h1>
    <p class="error" role="alert">`+htmlEscape(message)+`</p>
    <div class="confirm-actions">
      <a class="button ghost" href="`+htmlEscape(backHref)+`">`+htmlEscape(backLabel)+`</a>
    </div>
  </section>
</main>
`)
}

func channelDeleteConfirmPage(ch channel, messageCount int) string {
	id := strconv.FormatInt(ch.ID, 10)
	name := htmlEscape(ch.Name)
	countLabel := strconv.Itoa(messageCount) + " messages"
	if messageCount == 1 {
		countLabel = "1 message"
	}
	return page("Delete channel #"+ch.Name, `
<nav><a class="brand" href="/">Motehold</a><a class="nav-link" href="/notes?channel=`+id+`">Notes</a><form action="/logout" method="post"><button class="ghost" type="submit">Log out</button></form></nav>
<main class="status-page">
  <section class="confirm-card">
    <h1>Delete channel #`+name+`?</h1>
    <p>This will permanently delete channel <strong>#`+name+`</strong> and <strong>`+countLabel+`</strong>, including any attachments used only in this channel. This cannot be undone.</p>
    <div class="confirm-actions">
      <form action="/notes/channels/`+id+`/delete" method="post">
        <button type="submit" class="danger-button">Delete channel #`+name+`</button>
      </form>
      <a class="button ghost" href="/notes?channel=`+id+`">Cancel</a>
    </div>
  </section>
</main>
`)
}

// noteRow is one listed note, as the listing query returned it.
type noteRow struct {
	id                         int64
	channel, body              string
	hasImage, hasAttachment    bool
	attachmentName             *string
	attachmentType             *string
	attachmentPreview          *string
	attachmentPreviewTruncated bool
}

// pageState carries validation errors and preserved user drafts across form posts.
type pageState struct {
	noteError         string
	draftBody         string
	channelError      string
	channelDraft      string
	openChannelAdd    bool
	showChannelSelect bool
}

func notesPage(channels []channel, activeID int64, activeName string, notes []noteRow) string {
	return notesPageWithState(channels, activeID, activeName, notes, pageState{})
}

func notesPageWithState(channels []channel, activeID int64, activeName string, notes []noteRow, state pageState) string {
	var rail strings.Builder
	for _, c := range channels {
		activeClass := ""
		currentAttr := ""
		if c.ID == activeID {
			activeClass = " active"
			currentAttr = ` aria-current="page"`
		}
		name := htmlEscape(c.Name)
		id := strconv.FormatInt(c.ID, 10)
		remove := ""
		if len(channels) > 1 {
			remove = `<a class="icon danger-icon channel-delete" href="/notes/channels/` + id + `/delete" aria-label="Delete channel ` + name + `" title="Delete channel ` + name + `">×</a>`
		}
		rail.WriteString(`<div class="channel-row` + activeClass + `"><a class="channel-link" href="/notes?channel=` + id + `"` + currentAttr + `><span class="channel-hash" aria-hidden="true">#</span><span class="channel-name">` + name + `</span></a>` + remove + `</div>`)
	}
	activeLabel := htmlEscape(activeName)
	var messages strings.Builder
	if len(notes) == 0 {
		messages.WriteString(`<p class="empty">No messages in #` + activeLabel + ` yet.</p>`)
	}
	for i := len(notes) - 1; i >= 0; i-- {
		messages.WriteString(noteHTML(notes[i]))
	}
	activeIDText := strconv.FormatInt(activeID, 10)
	addOpen := ""
	if state.openChannelAdd {
		addOpen = " open"
	}
	channelErrorHTML := ""
	channelInputAttrs := ""
	if state.channelError != "" {
		channelErrorHTML = `<p id="channel-error" class="error channel-add-error" role="alert">` + htmlEscape(state.channelError) + `</p>`
		channelInputAttrs = ` aria-invalid="true" aria-describedby="channel-error"`
	}
	channelValueAttr := ""
	if state.channelDraft != "" {
		channelValueAttr = ` value="` + htmlEscape(state.channelDraft) + `"`
	}
	noteErrorHTML := ""
	bodyAttrs := ""
	if state.noteError != "" {
		noteErrorHTML = `<p id="composer-error" class="error composer-error" role="alert">` + htmlEscape(state.noteError) + `</p>`
		bodyAttrs = ` aria-invalid="true" aria-describedby="composer-error"`
	}
	channelField := `<input name="channel_id" type="hidden" value="` + activeIDText + `">`
	if state.showChannelSelect && len(channels) > 0 {
		var options strings.Builder
		for _, c := range channels {
			id := strconv.FormatInt(c.ID, 10)
			selected := ""
			if c.ID == activeID {
				selected = " selected"
			}
			options.WriteString(`<option value="` + id + `"` + selected + `>#` + htmlEscape(c.Name) + `</option>`)
		}
		channelField = `<div class="composer-channel"><label for="channel-select">Channel</label><select id="channel-select" name="channel_id">` + options.String() + `</select></div>`
	}
	return page("Notes", `
<nav><a class="brand" href="/">Motehold</a><strong>Notes</strong><form action="/logout" method="post"><button class="ghost" type="submit">Log out</button></form></nav>
<main class="chat-shell">
  <aside class="channel-rail" aria-label="Channels">
    <div class="rail-title">Channels</div>
    <div class="channel-list">`+rail.String()+`</div>
    <details class="channel-add"`+addOpen+`>
      <summary>Add channel</summary>
      <form action="/notes/channels" method="post" class="channel-form">
        <label for="channel-name">Channel name</label>
        <input id="channel-name" name="name" maxlength="`+strconv.Itoa(maxChannelChars)+`" placeholder="Channel name"`+channelValueAttr+channelInputAttrs+` required>
        `+channelErrorHTML+`
        <button type="submit">Create channel</button>
      </form>
    </details>
  </aside>
  <section class="chat-pane">
    <header class="chat-head"><h1># `+activeLabel+`</h1><span>`+strconv.Itoa(len(notes))+` messages</span></header>
    <div class="message-list">`+messages.String()+`</div>
    <p id="copy-status" class="sr-only" role="status" aria-live="polite"></p>
    <form action="/notes" method="post" enctype="multipart/form-data" class="composer">
      `+channelField+`
      `+noteErrorHTML+`
      <label for="message-body" class="sr-only">Message for #`+activeLabel+`</label>
      <textarea id="message-body" name="body" maxlength="`+strconv.Itoa(maxNoteChars)+`" placeholder="Message #`+activeLabel+`"`+bodyAttrs+`>`+htmlEscape(state.draftBody)+`</textarea>
      <label class="file-pill"><input name="attachment" type="file" accept="image/png,image/jpeg,image/gif,image/webp,.md,.markdown,text/markdown,text/plain" aria-label="Attach file (images up to 5 MB, Markdown or text up to 512 KB)"><span>Attach file</span></label>
      <button type="submit">Send</button>
    </form>
  </section>
</main>
<script>
const messages = document.querySelector(".message-list");
if (messages) {
  const scrollToLatest = () => {
    messages.scrollTop = messages.scrollHeight;
  };
  requestAnimationFrame(scrollToLatest);
  window.addEventListener("load", scrollToLatest);
}
const attachmentInput = document.querySelector(".file-pill input");
const attachmentLabel = document.querySelector(".file-pill span");
if (attachmentInput && attachmentLabel) {
  const defaultLabel = attachmentLabel.textContent;
  attachmentInput.addEventListener("change", () => {
    const file = attachmentInput.files && attachmentInput.files[0];
    attachmentLabel.textContent = file ? file.name : defaultLabel;
  });
}
const copyStatus = document.getElementById("copy-status");
function announceCopy(msg) {
  if (copyStatus) copyStatus.textContent = msg;
}
function showManualCopy(message, text) {
  const body = message?.querySelector(".message-body");
  if (!body) return;
  let box = body.querySelector(".manual-copy");
  if (box) box.remove();
  box = document.createElement("div");
  box.className = "manual-copy";
  const area = document.createElement("textarea");
  area.readOnly = true;
  area.value = text;
  area.setAttribute("aria-label", "Selectable message text");
  const close = document.createElement("button");
  close.type = "button";
  close.className = "ghost copy-button";
  close.textContent = "Close";
  close.addEventListener("click", () => box.remove());
  box.appendChild(area);
  box.appendChild(close);
  body.appendChild(box);
  area.focus();
  area.select();
}
function copyWithFallback(text) {
  const fallback = document.createElement("textarea");
  fallback.value = text;
  fallback.setAttribute("readonly", "");
  fallback.style.position = "fixed";
  fallback.style.opacity = "0";
  document.body.appendChild(fallback);
  fallback.select();
  let ok = false;
  try { ok = document.execCommand("copy"); } catch (_) {}
  fallback.remove();
  return ok;
}
document.querySelectorAll("[data-copy-note]").forEach((button) => {
  button.addEventListener("click", async () => {
    const originalLabel = button.textContent;
    let copied = false;
    let text = "";
    const message = button.closest(".message");
    button.disabled = true;
    try {
      const body = message?.querySelector(".message-text")?.textContent || "";
      const attachmentUrl = button.getAttribute("data-copy-attachment") || "";
      let attachment = "";
      if (attachmentUrl) {
        const response = await fetch(attachmentUrl, {cache: "no-store"});
        if (!response.ok) throw new Error("attachment fetch failed");
        attachment = await response.text();
      }
      text = [body, attachment].filter((value) => value.length > 0).join("\n\n");
      if (navigator.clipboard && window.isSecureContext) {
        try {
          await navigator.clipboard.writeText(text);
          copied = true;
        } catch (_) {
          copied = copyWithFallback(text);
        }
      } else {
        copied = copyWithFallback(text);
      }
    } catch (_) {}
    if (copied) {
      button.textContent = "Copied";
      announceCopy("Copied message to clipboard.");
    } else {
      button.textContent = "Copy failed";
      announceCopy("Copy failed. Text is ready to copy manually.");
      if (text) showManualCopy(message, text);
    }
    window.setTimeout(() => {
      button.textContent = originalLabel;
      button.disabled = false;
    }, 2000);
  });
});
</script>
`)
}

func noteHTML(n noteRow) string {
	id := strconv.FormatInt(n.id, 10)
	body := ""
	if strings.TrimSpace(n.body) != "" {
		body = `<p class="message-text">` + htmlEscape(n.body) + `</p>`
	}
	image := ""
	if n.hasImage {
		image = `<img class="message-image" src="/notes/images/` + id + `" alt="Image attached in #` + htmlEscape(n.channel) + `">`
	}
	attachment := ""
	if n.hasAttachment {
		name := "attachment.md"
		if n.attachmentName != nil {
			name = *n.attachmentName
		}
		kind := "File"
		if n.attachmentType != nil && strings.HasPrefix(*n.attachmentType, "text/") {
			kind = "Markdown"
		}
		notice := ""
		if n.attachmentPreviewTruncated {
			notice = `<p class="attachment-preview-note">Preview truncated. Download the file to read the rest.</p>`
		}
		previewHTML := ""
		if n.attachmentPreview != nil {
			previewHTML = `<details class="attachment-preview"><summary>Preview file</summary><pre>` + htmlEscape(*n.attachmentPreview) + `</pre>` + notice + `</details>`
		}
		attachment = `<div class="message-attachment"><a class="attachment-link" href="/notes/attachments/` + id + `" download><span class="attachment-name">` + htmlEscape(name) + `</span><span class="attachment-kind">` + kind + ` · download</span></a>` + previewHTML + `</div>`
	}
	copyButton := ""
	if strings.TrimSpace(n.body) != "" || n.hasAttachment {
		attribute := ""
		if n.hasAttachment {
			attribute = ` data-copy-attachment="/notes/attachments/` + id + `"`
		}
		copyButton = `<button type="button" class="ghost copy-button" data-copy-note` + attribute + `>Copy</button>`
	}
	return `<article class="message">
  <div class="message-avatar" aria-hidden="true">#</div>
  <div class="message-body">
    <div class="message-meta"><strong>` + htmlEscape(n.channel) + `</strong><div class="message-actions">` + copyButton + `<form action="/notes/` + id + `/delete" method="post"><button class="icon danger-icon" type="submit" aria-label="Delete message" title="Delete message">×</button></form></div></div>
    ` + body + image + attachment + `
  </div>
</article>`
}

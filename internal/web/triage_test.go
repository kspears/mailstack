package web

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/kspears/mailstack/internal/store"
)

func TestTriageSection(t *testing.T) {
	u := newUI(t)
	u.addAlice()
	const alice, page = "alice@example.test", "/mailboxes/edit?address=alice@example.test&tab=triage"
	if strings.Contains(u.get(page).body, "Daily triage") {
		t.Error("offered with nothing to run it")
	}
	h, err := New(Config{Admin: u.admin, Auth: u.auth, AdminHost: adminHost, Triage: true, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	plain := u.h
	u.h = h
	form := func() url.Values { return url.Values{"address": {alice}} }

	if body := u.get(page).body; !strings.Contains(body, `action="/mailboxes/triage/on"`) || strings.Contains(body, "/triage/run") {
		t.Errorf("off:\n%s", body)
	}
	r := u.post("/mailboxes/triage/on", form())
	wantFlash(t, r, "ok: daily triage is on for "+alice)
	if !strings.Contains(r.body, "No run yet.") || !strings.Contains(r.body, `action="/mailboxes/triage/off"`) || strings.Contains(r.body, "waiting to start") {
		t.Errorf("on:\n%s", r.body)
	}
	r = u.post("/mailboxes/triage/run", form())
	if !strings.Contains(r.body, "A run is waiting to start.") {
		t.Errorf("after run now:\n%s", r.body)
	}
	at := u.snapshot().Triage[0].Requested
	if err := u.admin.ReportTriage(alice, store.TriageReport{Time: at, Moved: 7, Kept: 2, Problem: "mailbox_full"}); err != nil {
		t.Fatal(err)
	}
	body := u.get(page).body
	if !strings.Contains(body, "<td>9 messages sorted: 7 moved, 2 kept</td><td class=\"wrap bad\">The mailbox is full") || strings.Contains(body, "No run yet.") || strings.Contains(body, "waiting to start") {
		t.Errorf("after a run:\n%s", body)
	}
	if err := u.admin.ReportTriage(alice, store.TriageReport{Time: at.Add(time.Hour), Moved: 1}); err != nil {
		t.Fatal(err)
	}
	body = u.get(page).body
	if done, full := strings.Index(body, `<td class="wrap">Done</td>`), strings.Index(body, "The mailbox is full"); done < 0 || done > full {
		t.Errorf("a clean run is not listed first:\n%s", body)
	}
	// Still on when nothing runs it any more: the way to switch it off stays.
	u.h = plain
	if !strings.Contains(u.get(page).body, `action="/mailboxes/triage/off"`) {
		t.Error("no way to switch it off")
	}
	wantFlash(t, u.post("/mailboxes/triage/off", form()), "ok: daily triage is off for "+alice)
	if body := u.get(page).body; !strings.Contains(body, "Recent runs") || strings.Contains(body, "/triage/on") {
		t.Errorf("switched off with nothing to run it:\n%s", body)
	}
	u.h = h
	if body := u.get(page).body; !strings.Contains(body, "Recent runs") || !strings.Contains(body, `action="/mailboxes/triage/on"`) {
		t.Errorf("switched off, the runs are gone:\n%s", body)
	}
	entries, _ := u.admin.Log()
	if last := entries[len(entries)-1]; last.Actor != adminEmail || last.Action != "triage.off" {
		t.Errorf("last log entry = %+v", last)
	}
}

func TestTriageInstructions(t *testing.T) {
	u := newUI(t)
	u.addAlice()
	const alice, page = "alice@example.test", "/mailboxes/edit?address=alice@example.test&tab=triage"
	var err error
	if u.h, err = New(Config{Admin: u.admin, Auth: u.auth, AdminHost: adminHost, Triage: true, Logf: t.Logf}); err != nil {
		t.Fatal(err)
	}
	form := func(version, text string) url.Values {
		return url.Values{"address": {alice}, "version": {version}, "text": {text}}
	}
	if body := u.get(page).body; !strings.Contains(body, "None saved yet") || !strings.Contains(body, "Keep mail from people") {
		t.Errorf("none saved:\n%s", body)
	}
	r := u.post("/mailboxes/triage/instructions", form("0", "- <b>Receipts</b> to Receipts\r\n- Ads to Trash\r\n"))
	wantFlash(t, r, "ok: saved the cleanup instructions of "+alice)
	if !strings.Contains(r.body, "- &lt;b&gt;Receipts&lt;/b&gt; to Receipts\n- Ads to Trash</textarea>") || !strings.Contains(r.body, "by "+adminEmail) {
		t.Errorf("saved:\n%s", r.body)
	}
	// A save based on what was there before is refused, and what was typed is not lost.
	refused := func(version, text string) resp {
		t.Helper()
		f := form(version, text)
		f.Set("csrf", u.token())
		return u.do("POST", "/mailboxes/triage/instructions", f, nil)
	}
	r = refused("0", "my long text")
	if !strings.Contains(r.body, "error: the instructions changed meanwhile") || !strings.Contains(r.body, "my long text</textarea>") || !strings.Contains(r.body, `name="version" value="1"`) || !strings.Contains(r.body, "- Ads to Trash</pre>") {
		t.Errorf("stale save:\n%s", r.body)
	}
	r = refused("1", strings.Repeat("x", 5001))
	if !strings.Contains(r.body, "error: instructions can be at most 5000 characters") {
		t.Errorf("too long:\n%s", r.body)
	}

	if err := u.admin.SuggestInstructions("triage", alice, "- Donations to Giving"); err != nil {
		t.Fatal(err)
	}
	if body := u.get(page).body; !strings.Contains(body, "- Donations to Giving</textarea>") || !strings.Contains(body, "- Ads to Trash</textarea>") {
		t.Errorf("suggestion:\n%s", body)
	}
	if r = u.post("/mailboxes/triage/discard", form("2", "")); strings.Contains(r.body, "Donations") {
		t.Errorf("discarded:\n%s", r.body)
	}
	if err := u.admin.SuggestInstructions("triage", alice, "- Donations to Giving"); err != nil {
		t.Fatal(err)
	}
	r = u.post("/mailboxes/triage/instructions", form("4", "- Donations to Giving"))
	if !strings.Contains(r.body, "- Donations to Giving</textarea>") || strings.Contains(r.body, "Claude suggests") {
		t.Errorf("accepted:\n%s", r.body)
	}
	// Sent twice, as by a double click, it is saved once and not refused.
	r = u.post("/mailboxes/triage/instructions", form("4", "- Donations to Giving"))
	wantFlash(t, r, "ok: saved the cleanup instructions of "+alice)
	if in, _ := u.admin.Instructions(alice); in.Version != 5 {
		t.Errorf("version %d after a double click", in.Version)
	}
	// What cannot be seen is not kept, but for what emoji need.
	r = u.post("/mailboxes/triage/instructions", form("5", "a\u200bb\u202ec \U0001F468\u200d\U0001F469"))
	if in, _ := u.admin.Instructions(alice); in.Text != "abc \U0001F468\u200d\U0001F469" {
		t.Errorf("saved %q", in.Text)
	}
	if r = u.post("/mailboxes/triage/instructions", form("6", "")); strings.Contains(r.body, "Keep mail from people") || !strings.Contains(r.body, "They are empty") {
		t.Errorf("emptied:\n%s", r.body)
	}
	if u.h, err = New(Config{Admin: u.admin, Auth: u.auth, AdminHost: adminHost, Logf: t.Logf}); err != nil {
		t.Fatal(err)
	}
	if body := u.get(page).body; strings.Contains(body, "Cleanup instructions") {
		t.Error("the editor shows where nothing reads the text")
	}
}

func TestSortedCounts(t *testing.T) {
	for _, c := range []struct {
		moved, kept int
		want        string
	}{
		{0, 0, "No messages sorted"},
		{1, 0, "1 message sorted: 1 moved, 0 kept"},
		{5, 0, "5 messages sorted: 5 moved, 0 kept"},
	} {
		if got := sortedCounts(c.moved, c.kept); got != c.want {
			t.Errorf("sortedCounts(%d, %d) = %q, want %q", c.moved, c.kept, got, c.want)
		}
	}
}

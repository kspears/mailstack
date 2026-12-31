package web

import (
	"cmp"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/kspears/mailstack/internal/generate"
	"github.com/kspears/mailstack/internal/store"
)

// triageView is the mailbox page's "Daily triage" tab. It is left out when the switch is
// off, nothing is there to run it and no run is kept.
type triageView struct {
	store.Triage
	On, Offered, Waiting bool
	Runs                 []triageRun
	Instructions         store.Instructions
	Author               string // who last changed them, for people
	Box                  string // what the instructions box starts with
	Refused              bool   // Box is what a refused save held, not what is saved
}

// starterInstructions fills the box of a mailbox with none. They name no folder: a run files only
// into folders that exist. Postbox offers the same text.
const starterInstructions = `- Keep mail from people, and anything that needs a reply or an action from me.
- Keep bills, receipts, appointments, travel and security alerts.
- Move ads and marketing to Trash, and unsubscribe from them.
- Move shipping updates and social media notifications to Trash.
- Move political and campaign mail I did not sign up for to Junk. Never unsubscribe from it.`

type triageRun struct {
	store.TriageReport
	Problem string // what an admin is told, or ""
}

func (s *server) triageView(snap store.Snapshot, address string) (triageView, error) {
	v := triageView{Offered: s.cfg.Triage}
	v.Triage, v.On = snap.TriageOf(address)
	v.Waiting = v.Requested.After(v.Report.Time)
	var err error
	if v.Instructions, err = s.admin.Instructions(address); err != nil {
		return v, err
	}
	switch v.Author = v.Instructions.ChangedBy; v.Author {
	case "owner:" + address:
		v.Author = "the owner"
	case generate.CopiedFrom + address:
		v.Author = "the message that held them in the mailbox"
	}
	v.Box = v.Instructions.Text
	if v.Instructions.Changed.IsZero() {
		v.Box = starterInstructions
	}
	runs, err := s.admin.TriageRuns(address)
	for _, r := range runs {
		run := triageRun{TriageReport: r}
		if r.Problem != "" {
			run.Problem = cmp.Or(store.TriageProblems[r.Problem], "Unknown problem.")
		}
		v.Runs = append(v.Runs, run)
	}
	return v, err
}

// triage runs one of the switch's operations and returns to the triage section.
func (s *server) triage(op func(actor, address string) (string, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		addr := r.PostFormValue("address")
		s.do(w, r, mailboxSection(addr, tabTriage), func(actor string) (string, error) { return op(actor, addr) })
	}
}

// triageInstructions saves the box's text. A refused save shows the page again with the text still
// in the box, since it may be long.
func (s *server) triageInstructions(w http.ResponseWriter, r *http.Request) {
	addr, text := r.PostFormValue("address"), r.PostFormValue("text")
	version, err := strconv.Atoi(r.PostFormValue("version"))
	if err != nil {
		http.Error(w, "bad version", http.StatusBadRequest)
		return
	}
	summary, err := s.admin.SaveInstructions(actorOf(r), addr, text, version)
	if err == nil {
		s.flash(w, r, mailboxSection(addr, tabTriage), "ok: "+summary)
		return
	}
	s.showMailbox(w, r, addr, tabTriage, func(v *triageView) { v.Box, v.Refused = strings.TrimSpace(text), true }, "error: "+err.Error())
}

func (s *server) triageDiscard(w http.ResponseWriter, r *http.Request) {
	addr := r.PostFormValue("address")
	version, err := strconv.Atoi(r.PostFormValue("version"))
	if err != nil {
		http.Error(w, "bad version", http.StatusBadRequest)
		return
	}
	s.do(w, r, mailboxSection(addr, tabTriage), func(actor string) (string, error) { return s.admin.DiscardSuggestion(actor, addr, version) })
}

// sortedCounts words a run's counts. It names the total first, because "0 left in the Inbox" reads
// as an empty Inbox, while a run counts only the mail it sorted.
func sortedCounts(moved, kept int) string {
	switch n := moved + kept; n {
	case 0:
		return "No messages sorted"
	case 1:
		return fmt.Sprintf("1 message sorted: %d moved, %d kept", moved, kept)
	default:
		return fmt.Sprintf("%d messages sorted: %d moved, %d kept", n, moved, kept)
	}
}

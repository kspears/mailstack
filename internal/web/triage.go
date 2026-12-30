package web

import (
	"cmp"
	"net/http"

	"github.com/kspears/mailstack/internal/store"
)

// triageView is the mailbox page's "Daily triage" section. It is left out when the switch is
// off, nothing is there to run it and no run is kept.
type triageView struct {
	store.Triage
	On, Offered, Waiting bool
	Runs                 []triageRun
}

type triageRun struct {
	store.TriageReport
	Problem string // what an admin is told, or ""
}

func (s *server) triageView(snap store.Snapshot, address string) (triageView, error) {
	v := triageView{Offered: s.cfg.Triage}
	v.Triage, v.On = snap.TriageOf(address)
	v.Waiting = v.Requested.After(v.Report.Time)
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

// triage runs one of the switch's operations and returns to the mailbox's page.
func (s *server) triage(op func(actor, address string) (string, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		addr := r.PostFormValue("address")
		s.do(w, r, mailboxPage(addr), func(actor string) (string, error) { return op(actor, addr) })
	}
}

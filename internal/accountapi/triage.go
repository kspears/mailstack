package accountapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/kspears/mailstack/internal/generate"
	"github.com/kspears/mailstack/internal/store"
)

// The triage calls are postbox-mcp's (docs/specs/mailbox-cleanup.md in kspears/postbox). Nobody is
// signed in when a daily run starts, so they carry the triage key alone. That key therefore opens
// every mailbox whose triage is on, to read, move and delete mail but not to send, and no other.

// triageActor is who the change log says made a run's app password.
const triageActor = "triage"

type triageRequest struct {
	Address string    `json:"address"`
	Time    time.Time `json:"time"`
	Moved   int       `json:"moved"`
	Kept    int       `json:"kept"`
	Problem string    `json:"problem"`
}

// triageItem is one mailbox whose triage is on. Requested and LastRun are absent for never.
type triageItem struct {
	Address   string     `json:"address"`
	Since     time.Time  `json:"since"`
	Requested *time.Time `json:"requested,omitempty"`
	LastRun   *time.Time `json:"last_run,omitempty"`
}

func (s *server) serveTriage(w http.ResponseWriter, r *http.Request) int {
	h, ok := map[string]func(triageRequest) (any, error){
		"/v1/triage/list":     s.triageList,
		"/v1/triage/password": s.triagePassword,
		"/v1/triage/report":   s.triageReport,
	}[r.URL.Path]
	if !ok {
		return reply(w, nil, errNotFound)
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		return reply(w, nil, apiError{http.StatusMethodNotAllowed, "method_not_allowed"})
	}
	var req triageRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.Decode(&struct{}{}) != io.EOF {
		return reply(w, nil, errBadRequest)
	}
	body, err := h(req)
	switch {
	case errors.Is(err, store.ErrTriageOff):
		err = apiError{http.StatusConflict, "not_enabled"}
	case errors.Is(err, generate.ErrTooManyIssued):
		err = apiError{http.StatusTooManyRequests, "too_many_issued"}
	}
	return reply(w, body, s.mapError(err))
}

type runItem struct {
	Time    time.Time `json:"time"`
	Moved   int       `json:"moved"`
	Kept    int       `json:"kept"`
	Problem string    `json:"problem"`
}

// ownTriage and setOwnTriage are an owner's calls, with the shared key and the mailbox's own
// password. The newest run is given also when triage is off.
func (s *server) ownTriage(o owner, _ request) (any, error) {
	snap, err := s.admin.Snapshot()
	if err != nil {
		return nil, err
	}
	runs, err := s.admin.TriageRuns(o.address)
	if err != nil {
		return nil, err
	}
	var out struct {
		On      bool     `json:"on"`
		LastRun *runItem `json:"last_run,omitempty"`
	}
	_, out.On = snap.TriageOf(o.address)
	if len(runs) > 0 {
		r := runs[0]
		out.LastRun = &runItem{r.Time, r.Moved, r.Kept, r.Problem}
	}
	return out, nil
}

// setOwnTriage succeeds when triage is already as asked, so a repeated click is not an error.
func (s *server) setOwnTriage(o owner, req request) (any, error) {
	if req.On == nil {
		return nil, errBadRequest
	}
	op := s.changer(o).StopTriage
	if *req.On {
		op = s.changer(o).StartTriage
	}
	if _, err := op(actor(o), o.address); err != nil && !errors.Is(err, generate.ErrTriageUnchanged) {
		return nil, err
	}
	return struct{}{}, nil
}

func (s *server) triageList(triageRequest) (any, error) {
	list, err := s.admin.TriageToRun()
	if err != nil {
		return nil, err
	}
	optional := func(t time.Time) *time.Time {
		if t.IsZero() {
			return nil
		}
		return &t
	}
	items := make([]triageItem, len(list))
	for i, t := range list {
		items[i] = triageItem{t.Mailbox, t.Since, optional(t.Requested), optional(t.Report.Time)}
	}
	return map[string][]triageItem{"mailboxes": items}, nil
}

func (s *server) triagePassword(req triageRequest) (any, error) {
	secret, err := s.admin.WithDeadline(time.Now().Add(s.timeout)).IssueTriagePassword(triageActor, req.Address)
	if err != nil {
		return nil, err
	}
	return map[string]string{"secret": secret}, nil
}

// A run's time may be this far from now. One far in the future would push every real run out of
// the list, and one past the year 9999 could not be read back, which fails every account page.
const (
	maxReportAge  = 30 * 24 * time.Hour // a report waits in postbox-mcp until it is taken
	maxReportSkew = 5 * time.Minute
)

// triageReport takes a time, counts and one of a fixed set of problems, so nothing from a message
// can reach the admin UI.
func (s *server) triageReport(req triageRequest) (any, error) {
	if _, known := store.TriageProblems[req.Problem]; req.Problem != "" && !known || req.Moved < 0 || req.Kept < 0 {
		return nil, errBadRequest
	}
	if now := s.now(); req.Time.Before(now.Add(-maxReportAge)) || req.Time.After(now.Add(maxReportSkew)) {
		return nil, errBadRequest
	}
	return struct{}{}, s.admin.ReportTriage(req.Address, store.TriageReport{Time: req.Time, Moved: req.Moved, Kept: req.Kept, Problem: req.Problem})
}

package accountapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/kspears/mailstack/internal/generate"
	"github.com/kspears/mailstack/internal/store"
	"github.com/kspears/mailstack/internal/validate"
)

// Triage has calls of two kinds (docs/specs/mailbox-cleanup.md in kspears/postbox). The owner's, in
// server.routes, carry the shared key and the mailbox's password. postbox-mcp's, here, carry the
// triage key alone, because nobody is signed in when a daily run starts. That key therefore opens
// every mailbox whose triage is on, to read, move and delete mail but not to send, and no other. It
// also reads any active mailbox's instructions and suggests new ones, but replaces none.

// triageActor is who the change log says made a run's app password.
const triageActor = "triage"

type triageRequest struct {
	Address string    `json:"address"`
	Time    time.Time `json:"time"`
	Moved   int       `json:"moved"`
	Kept    int       `json:"kept"`
	Problem string    `json:"problem"`

	Text       string     `json:"text"`
	Changed    time.Time  `json:"changed"`
	Suggestion string     `json:"suggestion"`
	Suggested  *time.Time `json:"suggested"`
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

		"/v1/triage/instructions/read":    s.readInstructions,
		"/v1/triage/instructions/suggest": s.suggestInstructions,
		"/v1/triage/instructions/copy":    s.copyInstructions,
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
		err = errNotEnabled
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

type instructionsItem struct {
	Version   int        `json:"version"`
	Text      string     `json:"text"`
	Changed   *time.Time `json:"changed,omitempty"`
	ChangedBy string     `json:"changed_by,omitempty"`
}

type suggestionItem struct {
	Text string    `json:"text"`
	Time time.Time `json:"time"`
}

// ownTriage gives the newest run also when triage is off.
func (s *server) ownTriage(o owner, _ request) (any, error) {
	snap, err := s.admin.Snapshot()
	if err != nil {
		return nil, err
	}
	runs, err := s.admin.TriageRuns(o.address)
	if err != nil {
		return nil, err
	}
	in, err := s.admin.Instructions(o.address)
	if err != nil {
		return nil, err
	}
	var out struct {
		On           bool             `json:"on"`
		LastRun      *runItem         `json:"last_run,omitempty"`
		Instructions instructionsItem `json:"instructions"`
		Suggestion   *suggestionItem  `json:"suggestion,omitempty"`
	}
	out.Instructions = instructionsItem{in.Version, in.Text, optional(in.Changed), in.ChangedBy}
	if !in.Suggested.IsZero() {
		out.Suggestion = &suggestionItem{in.Suggestion, in.Suggested}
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

func (s *server) saveInstructions(o owner, req request) (any, error) {
	_, err := s.changer(o).SaveInstructions(actor(o), o.address, req.Text, req.Version)
	return struct{}{}, err
}

func (s *server) discardSuggestion(o owner, req request) (any, error) {
	_, err := s.changer(o).DiscardSuggestion(actor(o), o.address, req.Version)
	return struct{}{}, err
}

// activeMailbox refuses an address the triage key has no business with. The answer is not not_found:
// that is an older mailctl's for these paths, on which postbox-mcp turns to the mailbox itself.
func (s *server) activeMailbox(address string) (string, error) {
	snap, err := s.admin.Snapshot()
	if err != nil {
		return "", err
	}
	addr, err := validate.Address(address)
	if err != nil {
		return "", errNotEnabled
	}
	if _, ok := generate.ActiveMailbox(snap, addr); !ok {
		return "", errNotEnabled
	}
	return addr, nil
}

// readInstructions says when a suggestion was made and never what it says: a message may have
// prompted it, so only a person reads it.
func (s *server) readInstructions(req triageRequest) (any, error) {
	addr, err := s.activeMailbox(req.Address)
	if err != nil {
		return nil, err
	}
	in, err := s.admin.Instructions(addr)
	if err != nil {
		return nil, err
	}
	return struct {
		Known     bool       `json:"known"`
		Text      string     `json:"text"`
		Changed   *time.Time `json:"changed,omitempty"`
		ChangedBy string     `json:"changed_by,omitempty"`
		Suggested *time.Time `json:"suggested,omitempty"`
	}{in.Version > 0, in.Text, optional(in.Changed), in.ChangedBy, optional(in.Suggested)}, nil
}

func (s *server) suggestInstructions(req triageRequest) (any, error) {
	addr, err := s.activeMailbox(req.Address)
	if err != nil {
		return nil, err
	}
	return struct{}{}, s.admin.SuggestInstructions(triageActor, addr, req.Text)
}

// copyInstructions takes the text the mailbox held, which its owner had put in force there. A
// time that could not be read back would fail every page that shows it.
func (s *server) copyInstructions(req triageRequest) (any, error) {
	addr, err := s.activeMailbox(req.Address)
	if err != nil {
		return nil, err
	}
	sane := func(t time.Time) bool { return t.Year() >= 2000 && !t.After(s.now().Add(maxReportSkew)) }
	in := store.Instructions{Text: req.Text, Changed: req.Changed, ChangedBy: generate.CopiedFrom + addr, Suggestion: req.Suggestion}
	if req.Suggested != nil {
		in.Suggested = *req.Suggested
	}
	switch {
	case req.Changed.IsZero() && req.Text == "":
		in.ChangedBy = ""
	case !sane(req.Changed):
		return nil, errBadRequest
	}
	if req.Suggested != nil && !sane(in.Suggested) || req.Suggested == nil && req.Suggestion != "" {
		return nil, errBadRequest
	}
	return struct{}{}, s.admin.CopyInstructions(triageActor, addr, in)
}

func optional(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func (s *server) triageList(triageRequest) (any, error) {
	list, err := s.admin.TriageToRun()
	if err != nil {
		return nil, err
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

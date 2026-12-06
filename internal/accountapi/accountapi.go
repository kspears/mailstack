// Package accountapi is the account API: what a mailbox owner may do to their own
// account, given its password. Postbox is the only client. It is served on its own
// listener, apart from the admin UI, and every call carries a shared key and the
// mailbox's account password.
package accountapi

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kspears/mailstack/internal/auth"
	"github.com/kspears/mailstack/internal/generate"
	"github.com/kspears/mailstack/internal/store"
	"github.com/kspears/mailstack/internal/validate"
)

const (
	maxBody = 64 << 10
	minKey  = 32 // bytes of key, decoded

	// The wrong-password limit, per address: Postbox's own figures.
	failureLimit  = 5
	failureWindow = 15 * time.Minute
	blockFor      = 15 * time.Minute
	// The failure table is in memory and anyone holding the key may fill it with made-up
	// addresses, so it is bounded; when full, the entry touched longest ago goes first.
	maxTracked = 10000
	// The longest address kept as a key in the failure table. A valid one is shorter.
	maxAddressKey = 320
)

// ReadKey reads the shared key file: the base64 text of at least 32 random bytes,
// surrounding whitespace ignored. It returns that text, which is what clients send.
func ReadKey(path string) (string, error) {
	if path == "" {
		return "", errors.New("MAILCTL_API_KEY_FILE is not set; it is the file holding the account API's shared key (openssl rand -base64 32)")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("MAILCTL_API_KEY_FILE: %w", err)
	}
	key := strings.TrimSpace(string(b))
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(raw) < minKey {
		return "", fmt.Errorf("MAILCTL_API_KEY_FILE %s must hold the base64 text of at least %d random bytes, as openssl rand -base64 32 prints", path, minKey)
	}
	return key, nil
}

// Config is what the API needs. Now and Logf may be nil.
type Config struct {
	Admin *generate.Admin
	Key   string // as ReadKey returns it
	Now   func() time.Time
	Logf  func(format string, args ...any)
}

type server struct {
	admin   *generate.Admin
	keyHash [sha256.Size]byte
	now     func() time.Time
	logf    func(format string, args ...any)
	timeout time.Duration
	fake    string // checked against for an address that is not an active mailbox

	// mu covers checking an address's block, verifying its password and recording the
	// result, so parallel guesses cannot slip past the limit, and bcrypt runs one at a time.
	mu       sync.Mutex
	failures map[string]*failures
}

type failures struct {
	times   []time.Time // wrong passwords within the window
	blocked time.Time   // until when every call is refused
	touched time.Time
}

// New returns the API's handler.
func New(cfg Config) (http.Handler, error) {
	if cfg.Admin == nil || cfg.Key == "" {
		return nil, errors.New("the account API needs the admin and the shared key")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	fake, err := store.HashPassword(rand.Text())
	if err != nil {
		return nil, err
	}
	return &server{
		admin: cfg.Admin, keyHash: sha256.Sum256([]byte(cfg.Key)), now: cfg.Now,
		logf: auth.SingleLine(cfg.Logf), timeout: cfg.Admin.Config().Timeout, fake: fake,
		failures: map[string]*failures{},
	}, nil
}

// request is every field any path takes; each path reads the ones it needs.
type request struct {
	Address            string `json:"address"`
	Password           string `json:"password"`
	Name               string `json:"name"`
	CanSend            bool   `json:"can_send"`
	CanDelete          bool   `json:"can_delete"`
	ID                 string `json:"id"`
	NewPassword        string `json:"new_password"`
	RevokeAppPasswords bool   `json:"revoke_app_passwords"`
}

// owner is a caller whose password checked out: the canonical address and the hash it
// matched, which every change it makes is pinned to.
type owner struct{ address, hash string }

type apiError struct {
	status int
	code   string
}

func (e apiError) Error() string { return e.code }

var (
	errBadRequest   = apiError{http.StatusBadRequest, "bad_request"}
	errWrong        = apiError{http.StatusForbidden, "wrong_password"}
	errBlocked      = apiError{http.StatusTooManyRequests, "too_many_attempts"}
	errNotFound     = apiError{http.StatusNotFound, "not_found"}
	errUnavailable  = apiError{http.StatusServiceUnavailable, "unavailable"}
	errInternal     = apiError{http.StatusInternalServerError, "internal"}
	errUnauthorized = apiError{http.StatusUnauthorized, "unauthorized"}
)

type handler func(o owner, req request) (any, error)

func (s *server) routes() map[string]handler {
	return map[string]handler{
		"/v1/app-passwords/list":   s.list,
		"/v1/app-passwords/create": s.create,
		"/v1/app-passwords/revoke": s.revoke,
		"/v1/password/change":      s.change,
	}
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	status := s.serve(w, r)
	s.logf("account api: %s %q %d %s", r.Method, r.URL.Path, status, time.Since(start).Round(time.Millisecond))
}

func (s *server) serve(w http.ResponseWriter, r *http.Request) int {
	// The key is checked before anything else, and before the body is read.
	got := sha256.Sum256([]byte(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")))
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") || subtle.ConstantTimeCompare(got[:], s.keyHash[:]) != 1 {
		return reply(w, nil, errUnauthorized)
	}
	h, ok := s.routes()[r.URL.Path]
	if !ok {
		return reply(w, nil, errNotFound)
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		return reply(w, nil, apiError{http.StatusMethodNotAllowed, "method_not_allowed"})
	}
	var req request
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.Decode(&struct{}{}) != io.EOF || req.Address == "" || req.Password == "" {
		return reply(w, nil, errBadRequest)
	}
	o, err := s.verify(req.Address, req.Password)
	if err != nil {
		return reply(w, nil, err)
	}
	body, err := h(o, req)
	return reply(w, body, s.mapError(err))
}

func reply(w http.ResponseWriter, body any, err error) int {
	status := http.StatusOK
	if err != nil {
		var e apiError
		if !errors.As(err, &e) {
			e = errInternal
		}
		status, body = e.status, map[string]string{"error": e.code}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(body)
	return status
}

// verify checks an address and its account password under the wrong-password limit.
// Every refusal costs one bcrypt check, whether or not the address is a mailbox.
func (s *server) verify(address, password string) (owner, error) {
	addr, addrErr := validate.Address(address)
	key := addr
	if addrErr != nil {
		key = strings.ToLower(strings.TrimSpace(address))
		key = key[:min(len(key), maxAddressKey)]
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	f := s.track(key, now)
	if now.Before(f.blocked) {
		return owner{}, errBlocked
	}
	snap, err := s.admin.Snapshot()
	if err != nil {
		return owner{}, err
	}
	hash, usable := s.fake, false
	if i := slices.IndexFunc(snap.Mailboxes, func(m store.Mailbox) bool { return m.Address == addr }); addrErr == nil && i >= 0 && snap.Mailboxes[i].State == store.Active {
		hash, usable = snap.Mailboxes[i].Hash, true
	}
	if store.CheckPassword(hash, password) && usable {
		delete(s.failures, key)
		return owner{addr, hash}, nil
	}
	f.times = append(f.times, now)
	s.logf("account api: wrong password for address=%q", key)
	if len(f.times) >= failureLimit {
		f.blocked, f.times = now.Add(blockFor), nil
		s.logf("account api: blocked address=%q for %s after %d wrong passwords", key, blockFor, failureLimit)
	}
	return owner{}, errWrong
}

// track returns the failure record for key, dropping failures older than the window, and
// makes room for a new record by forgetting the one touched longest ago.
func (s *server) track(key string, now time.Time) *failures {
	f, ok := s.failures[key]
	if !ok {
		if len(s.failures) >= maxTracked {
			var oldest string
			for k, v := range s.failures {
				if oldest == "" || v.touched.Before(s.failures[oldest].touched) {
					oldest = k
				}
			}
			delete(s.failures, oldest)
		}
		f = &failures{}
		s.failures[key] = f
	}
	f.touched = now
	recent := f.times[:0]
	for _, t := range f.times {
		if now.Sub(t) < failureWindow {
			recent = append(recent, t)
		}
	}
	f.times = recent
	return f
}

// mapError turns an error from an operation into the API's codes. Anything unexpected is
// logged and answered as internal.
func (s *server) mapError(err error) error {
	var e apiError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &e):
		return e
	case errors.Is(err, generate.ErrWrongPassword):
		return errWrong
	case errors.Is(err, generate.ErrUnavailable):
		s.logf("account api: unavailable: %v", err)
		return errUnavailable
	case errors.Is(err, generate.ErrInvalidName):
		return apiError{http.StatusBadRequest, "invalid_name"}
	case errors.Is(err, generate.ErrNameTaken):
		return apiError{http.StatusConflict, "name_taken"}
	case errors.Is(err, generate.ErrLimitReached):
		return apiError{http.StatusConflict, "limit_reached"}
	case errors.Is(err, generate.ErrNoAppPassword):
		return errNotFound
	}
	s.logf("account api: internal error: %v", err)
	return errInternal
}

// changer is the admin for one owner's change: pinned to the password it checked, and
// bounded by the apply timeout, lock wait included.
func (s *server) changer(o owner) *generate.Admin {
	return s.admin.WithDeadline(time.Now().Add(s.timeout)).Pinned(o.address, o.hash)
}

func actor(o owner) string { return "owner:" + o.address }

type item struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	CanSend   bool   `json:"can_send"`
	CanDelete bool   `json:"can_delete"`
	Created   string `json:"created"`
}

func itemOf(p store.AppPassword) item {
	return item{p.ID, p.Name, p.CanSend, p.CanDelete, p.Created.UTC().Format(time.RFC3339)}
}

func (s *server) list(o owner, _ request) (any, error) {
	list, err := s.admin.AppPasswords(o.address)
	if err != nil {
		return nil, err
	}
	items := make([]item, len(list))
	for i, p := range list {
		items[i] = itemOf(p)
	}
	return map[string][]item{"app_passwords": items}, nil
}

func (s *server) create(o owner, req request) (any, error) {
	_, secret, err := s.changer(o).AddAppPassword(actor(o), o.address, req.Name, req.CanSend, req.CanDelete)
	if err != nil {
		return nil, err
	}
	list, err := s.admin.AppPasswords(o.address)
	if err != nil {
		return nil, err
	}
	// The name is unique in the mailbox, so it finds the one just made.
	name, _ := validate.AppPasswordName(req.Name)
	for _, p := range list {
		if store.NameKey(p.Name) == store.NameKey(name) {
			return struct {
				item
				Secret string `json:"secret"`
			}{itemOf(p), secret}, nil
		}
	}
	return nil, errors.New("the new app password is not in the store")
}

func (s *server) revoke(o owner, req request) (any, error) {
	if _, err := s.changer(o).RevokeAppPasswordByID(actor(o), o.address, req.ID); err != nil {
		return nil, err
	}
	return struct{}{}, nil
}

func (s *server) change(o owner, req request) (any, error) {
	pw := req.NewPassword
	switch {
	case len(pw) < validate.MinPasswordLen:
		return nil, apiError{http.StatusBadRequest, "password_too_short"}
	case len(pw) > validate.MaxPasswordLen:
		return nil, apiError{http.StatusBadRequest, "password_too_long"}
	case validate.IsAppPasswordForm(pw):
		return nil, apiError{http.StatusBadRequest, "password_not_allowed"}
	}
	n, err := s.changer(o).ChangeOwnPassword(actor(o), o.address, pw, req.RevokeAppPasswords)
	if err != nil {
		return nil, err
	}
	return map[string]int{"revoked": n}, nil
}

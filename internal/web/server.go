// Package web is the server-rendered admin UI. It is a second front end over
// the same operations the CLI uses, and works without JavaScript.
package web

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kspears/mailstack/internal/auth"
	"github.com/kspears/mailstack/internal/generate"
	"github.com/kspears/mailstack/internal/status"
	"github.com/kspears/mailstack/internal/store"
	"github.com/kspears/mailstack/internal/validate"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

const (
	maxBody     = 64 << 10
	flashCookie = "flash"
	// Every page has the icon, so every page may load an image from here.
	csp = "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
	// Only the pages that offer a passkey carry a script, and only from here.
	cspScript = csp + "; script-src 'self'; connect-src 'self'"
)

// Config wires the server. Logf receives one line per request plus the reason
// for each refusal; it never receives query strings, bodies or tokens.
type Config struct {
	Admin *generate.Admin
	Auth  *auth.Service
	// AdminHost is the only Host the UI answers to. RspamdHost, if set, is the
	// hostname whose requests the proxy checks against /_mailstack/check.
	AdminHost  string
	RspamdHost string
	// Insecure is for local development over plain HTTP: cookies lose the
	// Secure flag and the __Host- prefix, and links use http.
	Insecure bool
	// TrustedProxy is the one address whose ClientAddrHeader is believed.
	TrustedProxy     netip.Addr
	ClientAddrHeader string
	Logf             func(format string, args ...any)
	// Triage says that something is there to run daily triage, so the switch is offered.
	Triage bool
}

type server struct {
	cfg       Config
	admin     *generate.Admin
	auth      *auth.Service
	logf      func(string, ...any)
	csrfKey   []byte
	templates *template.Template
	mail      *status.Cache // mail scans for the Status and Mailboxes pages
}

type ctxKey struct{}

// New returns the handler for the whole UI. Every request passes through guard.
func New(cfg Config) (http.Handler, error) {
	cfg.AdminHost, cfg.RspamdHost = strings.ToLower(cfg.AdminHost), strings.ToLower(cfg.RspamdHost)
	if cfg.AdminHost == "" {
		return nil, fmt.Errorf("the admin UI needs the hostname it is served on")
	}
	if cfg.Admin == nil {
		return nil, fmt.Errorf("the admin UI needs the account store")
	}
	s := &server{cfg: cfg, admin: cfg.Admin, auth: cfg.Auth, logf: auth.SingleLine(cfg.Logf), csrfKey: make([]byte, 32),
		mail: status.NewCache(time.Minute, cfg.Admin.Config().Now, status.ScanMailbox)}
	if _, err := rand.Read(s.csrfKey); err != nil {
		return nil, fmt.Errorf("generate CSRF key: %w", err)
	}
	t, err := template.New("").Funcs(template.FuncMap{"stamp": status.Stamp, "join": strings.Join, "aliasLink": aliasLink,
		"sorted": sortedCounts, "stateWord": stateWord, "actionWords": actionWords,
		// soft lets a comma-joined target list wrap between addresses instead of inside one.
		"soft": func(s string) string { return strings.ReplaceAll(s, ",", ",\u200b") },
		"capitalize": func(s string) string {
			if s == "" {
				return s
			}
			return strings.ToUpper(s[:1]) + s[1:]
		}}).ParseFS(templateFS, "templates/*.html")
	if err != nil {
		return nil, err
	}
	s.templates = t
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		return nil, err
	}
	static := http.StripPrefix("/static/", http.FileServerFS(sub))

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/status", http.StatusSeeOther) })
	mux.HandleFunc("GET /status", s.statusPage)
	mux.Handle("GET /static/", static)
	mux.HandleFunc("GET /mailboxes", s.mailboxes)
	mux.HandleFunc("GET /mailboxes/edit", s.mailboxEdit)
	mux.HandleFunc("GET /mailboxes/remove", s.mailboxRemoveConfirm)
	mux.HandleFunc("POST /mailboxes/add", s.mailboxAdd)
	mux.HandleFunc("POST /mailboxes/password", s.mailboxPassword)
	mux.HandleFunc("POST /mailboxes/state", s.mailboxState)
	mux.HandleFunc("POST /mailboxes/remove", s.mailboxRemove)
	mux.HandleFunc("POST /mailboxes/app-passwords/revoke", s.appPasswordRevoke)
	mux.HandleFunc("POST /mailboxes/app-passwords/revoke-all", s.appPasswordRevokeAll)
	mux.HandleFunc("POST /mailboxes/triage/on", s.triage(s.admin.StartTriage))
	mux.HandleFunc("POST /mailboxes/triage/off", s.triage(s.admin.StopTriage))
	mux.HandleFunc("POST /mailboxes/triage/run", s.triage(s.admin.RequestTriage))
	mux.HandleFunc("POST /mailboxes/triage/instructions", s.triageInstructions)
	mux.HandleFunc("POST /mailboxes/triage/discard", s.triageDiscard)
	mux.HandleFunc("GET /aliases", s.aliases)
	mux.HandleFunc("GET /aliases/edit", s.aliasEdit)
	mux.HandleFunc("POST /aliases/add", s.aliasAdd)
	mux.HandleFunc("POST /aliases/targets", s.aliasTargets)
	mux.HandleFunc("POST /aliases/remove", s.aliasRemove)
	mux.HandleFunc("GET /groups", s.groups)
	mux.HandleFunc("GET /groups/edit", s.groupEdit)
	mux.HandleFunc("POST /groups/add", s.groupAdd)
	mux.HandleFunc("POST /groups/set", s.groupSet)
	mux.HandleFunc("POST /groups/remove", s.groupRemove)
	mux.HandleFunc("GET /domains", s.list("domains", "Domains", func(snap store.Snapshot) any { return snap.Domains }))
	mux.HandleFunc("GET /sendas", s.list("sendas", "Send-as grants", func(snap store.Snapshot) any { return snap }))
	mux.HandleFunc("POST /sendas/add", s.sendAsAdd)
	mux.HandleFunc("POST /sendas/remove", s.sendAsRemove)
	mux.HandleFunc("GET /log", s.changeLog)
	s.authRoutes(mux)
	return s.guard(mux), nil
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

// guard is the one place every request passes, and the one place that decides
// whether it may proceed: the right hostname, a session where one is needed,
// and for anything that is not a plain read, proof that one of this origin's
// own pages sent it. Handlers behind it check none of that themselves, so a
// new one cannot forget to.
func (s *server) guard(mux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		h := sw.Header()
		h.Set("Content-Security-Policy", cspFor(r.URL.Path))
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")

		path, actor := r.URL.Path, "-"
		hostOK, signedIn := s.hostAllowed(r), false
		// Static files and the rspamd gate never act for an admin, so they are
		// spared the lookup: the gate runs before every request to rspamd's UI.
		if hostOK && !strings.HasPrefix(path, "/static/") && !strings.HasPrefix(path, gatePrefix) {
			var sess store.Session
			if sess, signedIn = s.auth.Session(s.cookie(r, sessionCookie), store.AdminSession); signedIn {
				actor = sess.Admin
				r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, sess))
			}
		}
		r.Body = http.MaxBytesReader(sw, r.Body, maxBody)
		read := r.Method == http.MethodGet || r.Method == http.MethodHead
		_, route := mux.Handler(r)
		switch {
		case !hostOK:
			s.logf("refused %s %q: host %q is not served here", r.Method, path, r.Host)
			http.Error(sw, "misdirected request", http.StatusMisdirectedRequest)
		case !signedIn && !public(path) && read && route == "":
			// Browsers ask for icons on every page; no page of ours is behind them.
			http.NotFound(sw, r)
		case !signedIn && !public(path) && read:
			http.Redirect(sw, r, "/signin", http.StatusSeeOther)
		case !signedIn && !public(path):
			http.Error(sw, "forbidden", http.StatusForbidden)
		case signedIn && path == "/signin":
			// Also a sign-in form left open in one tab and submitted after signing
			// in from another: its token is the signed-out one, and there is
			// nothing left for it to do.
			http.Redirect(sw, r, "/status", http.StatusSeeOther)
		case !read && s.refuseChange(sw, r):
		default:
			mux.ServeHTTP(sw, r)
		}
		// rspamd's UI polls, and the proxy asks about every request it makes. Those
		// lines would bury the failures that bans are made from.
		if path == gatePrefix+"check" && sw.status == http.StatusNoContent {
			return
		}
		// The path is the visitor's to choose, so it is quoted: it must not be able
		// to make this line read as a failed sign-in from an address of the
		// visitor's choosing.
		s.logf("%s %q %d %s %s", r.Method, path, sw.status, actor, time.Since(start).Round(time.Millisecond))
	})
}

// token is the CSRF token for key: the session for a signed-in admin, the
// pre-session cookie for the sign-in and enrolment forms.
func (s *server) token(key string) string {
	m := hmac.New(sha256.New, s.csrfKey)
	m.Write([]byte(key))
	return hex.EncodeToString(m.Sum(nil))
}

// checkChange decides whether a request that changes something may proceed.
// The browser must say that one of this origin's own pages made it:
// Sec-Fetch-Site is set by the browser and cannot be forged by a page, and
// sibling hostnames under one domain count as "same-site", so nothing served
// from them passes. It must also carry the CSRF token, in the X-CSRF header
// (the passkey script, whose bodies are JSON) or the form's csrf field.
func (s *server) checkChange(r *http.Request) error {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "same-origin" {
		return fmt.Errorf("Sec-Fetch-Site is %q, not same-origin", site)
	}
	got := r.Header.Get("X-CSRF")
	if got == "" {
		if err := r.ParseForm(); err != nil {
			return fmt.Errorf("read form: %w", err)
		}
		got = r.PostFormValue("csrf")
	}
	if !hmac.Equal([]byte(got), []byte(s.token(s.csrfKeyOf(r)))) {
		return fmt.Errorf("bad or missing CSRF token")
	}
	return nil
}

// refuseChange answers 403 and reports true unless the request passes checkChange.
func (s *server) refuseChange(w http.ResponseWriter, r *http.Request) bool {
	err := s.checkChange(r)
	if err != nil {
		s.logf("refused %s %q: %v", r.Method, r.URL.Path, err)
		http.Error(w, "forbidden", http.StatusForbidden)
	}
	return err != nil
}

// do runs a change and redirects to the page with the exact CLI line as a flash.
func (s *server) do(w http.ResponseWriter, r *http.Request, back string, op func(actor string) (string, error)) {
	line := ""
	if summary, err := op(actorOf(r)); err != nil {
		line = "error: " + err.Error()
	} else {
		line = "ok: " + summary
	}
	s.flash(w, r, back, line)
}

// setFlash leaves a line for the next page to show once.
func (s *server) setFlash(w http.ResponseWriter, line string) {
	s.setCookie(w, flashCookie, base64.RawURLEncoding.EncodeToString([]byte(line)), 60, http.SameSiteStrictMode)
}

func (s *server) flash(w http.ResponseWriter, r *http.Request, back, line string) {
	s.setFlash(w, line)
	http.Redirect(w, r, back, http.StatusSeeOther)
}

type page struct {
	Title  string
	Nav    string
	CSRF   string
	Flash  string
	IsErr  bool
	Actor  string
	Rspamd string // link to the spam filter's own UI, if it is published
	Script bool   // this page offers a passkey
	Up     *link  // the list this page was opened from, if it is not in the menu itself
	Data   any
}

type link struct{ URL, Label string }

// ups are the pages opened from a list, each with the way back to it.
var ups = map[string]*link{
	"mailbox_edit": {"/mailboxes", "Mailboxes"},
	"alias_edit":   {"/aliases", "Aliases"},
	"group_edit":   {"/groups", "Groups"},
}

func (s *server) render(w http.ResponseWriter, r *http.Request, name, nav, title string, data any) {
	s.renderPage(w, r, name, page{Title: title, Nav: nav, Data: data})
}

func (s *server) renderPage(w http.ResponseWriter, r *http.Request, name string, p page) {
	p.CSRF, p.Actor, p.Up = s.token(s.csrfKeyOf(r)), actorOf(r), ups[name]
	p.Script = strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src")
	if p.Actor != "" && s.cfg.RspamdHost != "" {
		p.Rspamd = s.origin(s.cfg.RspamdHost) + "/"
	}
	if v := s.cookie(r, flashCookie); v != "" && p.Flash == "" {
		if b, err := base64.RawURLEncoding.DecodeString(v); err == nil {
			p.Flash = string(b)
			p.IsErr = strings.HasPrefix(p.Flash, "error:")
		}
		s.setCookie(w, flashCookie, "", -1, http.SameSiteStrictMode)
	}
	var buf bytes.Buffer
	if err := s.templates.ExecuteTemplate(&buf, name, p); err != nil {
		s.logf("render %s: %v", name, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(buf.Bytes())
}

func (s *server) fail(w http.ResponseWriter, what string, err error) {
	s.logf("%s: %v", what, err)
	http.Error(w, "internal error", http.StatusInternalServerError)
}

// list serves one of the account list pages: the template is name, which is
// also its nav entry, and pick chooses the rows.
func (s *server) list(name, title string, pick func(store.Snapshot) any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		snap, err := s.admin.Snapshot()
		if err != nil {
			s.fail(w, "snapshot", err)
			return
		}
		s.render(w, r, name, name, title, pick(snap))
	}
}

// find answers the request itself (500 or 404) and reports false unless pick's
// rows hold the one whose address is want.
func find[T any](s *server, w http.ResponseWriter, r *http.Request, want string, pick func(store.Snapshot) []T, address func(T) string) (T, bool) {
	var zero T
	snap, err := s.admin.Snapshot()
	if err != nil {
		s.fail(w, "snapshot", err)
		return zero, false
	}
	rows := pick(snap)
	i := slices.IndexFunc(rows, func(row T) bool { return address(row) == want })
	if i < 0 {
		http.NotFound(w, r)
		return zero, false
	}
	return rows[i], true
}

func (s *server) mailbox(w http.ResponseWriter, r *http.Request) (store.Mailbox, bool) {
	return find(s, w, r, r.URL.Query().Get("address"), func(snap store.Snapshot) []store.Mailbox { return snap.Mailboxes }, func(m store.Mailbox) string { return m.Address })
}

func (s *server) mailboxEdit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	s.showMailbox(w, r, q.Get("address"), q.Get("tab"), nil, "")
}

// The mailbox page shows one section at a time, named by the tab query parameter. tabAccount
// is the one without a name, and what an unknown name shows.
const (
	tabAccount      = ""
	tabAddresses    = "addresses"
	tabAppPasswords = "app-passwords"
	tabTriage       = "triage"
)

type mailboxTab struct {
	Key, Label string
	Note       string // a word beside the label
}

// showMailbox shows a section of a mailbox's page: edit, when given, changes the triage section,
// and line is shown at the top.
func (s *server) showMailbox(w http.ResponseWriter, r *http.Request, address, tab string, edit func(*triageView), line string) {
	m, ok := find(s, w, r, address, func(snap store.Snapshot) []store.Mailbox { return snap.Mailboxes }, func(m store.Mailbox) string { return m.Address })
	if !ok {
		return
	}
	list, err := s.admin.AppPasswords(m.Address)
	if err != nil {
		s.fail(w, "app passwords", err)
		return
	}
	snap, err := s.admin.Snapshot()
	if err != nil {
		s.fail(w, "snapshot", err)
		return
	}
	triage, err := s.triageView(snap, m.Address)
	if err != nil {
		s.fail(w, "triage", err)
		return
	}
	if edit != nil {
		edit(&triage)
	}
	aliases := mailboxAliases(snap, m.Address)
	tabs := []mailboxTab{{tabAccount, "Account", ""}, {tabAddresses, "Addresses", count(len(aliases))}, {tabAppPasswords, "App passwords", count(len(list))}}
	if triage.On || triage.Offered || len(triage.Runs) > 0 {
		note := ""
		if triage.Offered && !triage.Instructions.Suggested.IsZero() {
			note = "suggestion"
		}
		tabs = append(tabs, mailboxTab{tabTriage, "Daily triage", note})
	}
	if !slices.ContainsFunc(tabs, func(t mailboxTab) bool { return t.Key == tab }) {
		tab = tabAccount
	}
	s.renderPage(w, r, "mailbox_edit", page{Title: m.Address, Nav: "mailboxes", Flash: line, IsErr: line != "", Data: struct {
		store.Mailbox
		Tab          string
		Tabs         []mailboxTab
		AppPasswords []store.AppPassword
		Aliases      []store.Alias
		Triage       triageView
	}{m, tab, tabs, list, aliases, triage}})
}

// count is n as text, or "" for none.
func count(n int) string {
	if n == 0 {
		return ""
	}
	return strconv.Itoa(n)
}

// stateWord is a login state as the pages name it.
func stateWord(st store.State) string {
	switch st {
	case store.Active:
		return "Active"
	case store.ReceiveOnly:
		return "Receive only"
	case store.Disabled:
		return "Disabled"
	}
	return string(st)
}

func (s *server) mailboxRemoveConfirm(w http.ResponseWriter, r *http.Request) {
	if m, ok := s.mailbox(w, r); ok {
		s.render(w, r, "mailbox_remove", "mailboxes", "Remove "+m.Address, m)
	}
}

func (s *server) mailboxAdd(w http.ResponseWriter, r *http.Request) {
	s.withPassword(w, r, "/mailboxes", "", func(actor, pw string) (string, error) {
		return s.admin.AddMailbox(actor, r.PostFormValue("address"), strings.TrimSpace(r.PostFormValue("name")), pw, false)
	})
}

func (s *server) mailboxPassword(w http.ResponseWriter, r *http.Request) {
	addr := r.PostFormValue("address")
	s.withPassword(w, r, mailboxPage(addr), addr, func(actor, pw string) (string, error) {
		return s.admin.SetPassword(actor, addr, pw, r.PostFormValue("revoke") != "")
	})
}

// withPassword runs a change that sets a password. The typed pair is used unless
// the form's "generate" button was pressed; a generated password is shown once,
// in the response to this POST, and is never put in a cookie or a redirect. back is the
// page to return to; reset is the mailbox whose password this replaces, if it does.
func (s *server) withPassword(w http.ResponseWriter, r *http.Request, back, reset string, op func(actor, pw string) (string, error)) {
	if r.PostFormValue("generate") == "" {
		s.do(w, r, back, func(actor string) (string, error) {
			pw, err := samePassword(r)
			if err != nil {
				return "", err
			}
			return op(actor, pw)
		})
		return
	}
	pw := newPassword()
	summary, err := op(actorOf(r), pw)
	if err != nil {
		s.flash(w, r, back, "error: "+err.Error())
		return
	}
	s.render(w, r, "password_once", "mailboxes", "New password", struct{ Summary, Password, Back, Reset string }{summary, pw, back, reset})
}

// rand32 returns 160 random bits as text, for cookies that are not sessions.
func rand32() string { return rand.Text() + rand.Text()[:6] }

// newPassword returns 100 random bits as four groups of five base32 characters.
func newPassword() string {
	t := strings.ToLower(rand.Text())
	return t[0:5] + "-" + t[5:10] + "-" + t[10:15] + "-" + t[15:20]
}

func (s *server) mailboxState(w http.ResponseWriter, r *http.Request) {
	addr := r.PostFormValue("address")
	s.do(w, r, mailboxPage(addr), func(actor string) (string, error) {
		return s.admin.SetMailboxState(actor, addr, store.State(r.PostFormValue("state")))
	})
}

func (s *server) mailboxRemove(w http.ResponseWriter, r *http.Request) {
	s.do(w, r, "/mailboxes", func(actor string) (string, error) {
		return s.admin.RemoveMailbox(actor, r.PostFormValue("address"))
	})
}

// appPasswordRevoke and appPasswordRevokeAll return to the mailbox page's list of them.
func (s *server) appPasswordRevoke(w http.ResponseWriter, r *http.Request) {
	addr := r.PostFormValue("address")
	s.do(w, r, mailboxSection(addr, tabAppPasswords), func(actor string) (string, error) {
		return s.admin.RevokeAppPasswordByID(actor, addr, r.PostFormValue("id"))
	})
}

func (s *server) appPasswordRevokeAll(w http.ResponseWriter, r *http.Request) {
	addr := r.PostFormValue("address")
	s.do(w, r, mailboxSection(addr, tabAppPasswords), func(actor string) (string, error) {
		return s.admin.RevokeAllAppPasswords(actor, addr)
	})
}

func mailboxPage(addr string) string { return "/mailboxes/edit?address=" + url.QueryEscape(addr) }

// mailboxSection is a mailbox's page, open at one of its tabs.
func mailboxSection(addr, tab string) string { return mailboxPage(addr) + "&tab=" + tab }

func samePassword(r *http.Request) (string, error) {
	return validate.SamePassword(r.PostFormValue("password"), r.PostFormValue("password2"))
}

func (s *server) aliasEdit(w http.ResponseWriter, r *http.Request) {
	a, ok := find(s, w, r, r.URL.Query().Get("address"), func(snap store.Snapshot) []store.Alias { return snap.Aliases }, func(a store.Alias) string { return a.Address })
	if ok {
		s.render(w, r, "alias_edit", "aliases", a.Address, a)
	}
}

func formTargets(r *http.Request) []string {
	return strings.FieldsFunc(r.PostFormValue("targets"), func(c rune) bool { return c == ',' || c == ' ' || c == '\n' || c == '\r' || c == '\t' })
}

func (s *server) aliasAdd(w http.ResponseWriter, r *http.Request) {
	s.do(w, r, "/aliases", func(actor string) (string, error) {
		return s.admin.AddAlias(actor, r.PostFormValue("address"), formTargets(r))
	})
}

func (s *server) aliasTargets(w http.ResponseWriter, r *http.Request) {
	s.do(w, r, "/aliases", func(actor string) (string, error) {
		return s.admin.SetAliasTargets(actor, r.PostFormValue("address"), formTargets(r))
	})
}

func (s *server) aliasRemove(w http.ResponseWriter, r *http.Request) {
	s.do(w, r, "/aliases", func(actor string) (string, error) {
		return s.admin.RemoveAlias(actor, r.PostFormValue("address"))
	})
}

func (s *server) sendAsAdd(w http.ResponseWriter, r *http.Request) {
	s.do(w, r, "/sendas", func(actor string) (string, error) {
		return s.admin.AddSendAs(actor, r.PostFormValue("mailbox"), r.PostFormValue("address"))
	})
}

func (s *server) sendAsRemove(w http.ResponseWriter, r *http.Request) {
	s.do(w, r, "/sendas", func(actor string) (string, error) {
		return s.admin.RemoveSendAs(actor, r.PostFormValue("mailbox"), r.PostFormValue("address"))
	})
}

// logPage is how many changes the Log page shows unless it is asked for all of them.
const logPage = 100

func (s *server) changeLog(w http.ResponseWriter, r *http.Request) {
	entries, err := s.admin.Log()
	if err != nil {
		s.fail(w, "log", err)
		return
	}
	slices.Reverse(entries)
	total := len(entries)
	if r.URL.Query().Get("all") == "" {
		entries = entries[:min(total, logPage)]
	}
	s.render(w, r, "log", "log", "Change log", struct {
		Entries []store.LogEntry
		Total   int
	}{entries, total})
}

// logWords says what each action in the change log did.
var logWords = map[string]string{
	"admin.add":            "Added admin",
	"admin.authenticator":  "Replaced own authenticator",
	"admin.enrol":          "Set up admin sign-in",
	"admin.passkey.add":    "Added passkey",
	"admin.passkey.remove": "Removed passkey",
	"admin.password":       "Changed own admin password",
	"admin.remove":         "Removed admin",
	"admin.reset":          "Reset admin sign-in",
	"alias.add":            "Added alias",
	"alias.remove":         "Removed alias",
	"alias.set":            "Changed alias",
	"apppassword.add":      "Added app password",
	"apppassword.revoke":   "Revoked app password",
	"domain.add":           "Added domain",
	"domain.remove":        "Removed domain",
	"group.add":            "Added group",
	"group.remove":         "Removed group",
	"group.set":            "Changed group",
	"mailbox.add":          "Added mailbox",
	"mailbox.passwd":       "Changed mailbox password",
	"mailbox.purge":        "Deleted removed mailbox's mail",
	"mailbox.remove":       "Removed mailbox",
	"mailbox.state":        "Changed login state",
	"sendas.add":           "Added send-as grant",
	"sendas.remove":        "Removed send-as grant",
	"triage.copy":          "Copied cleanup instructions",
	"triage.discard":       "Discarded suggested instructions",
	"triage.instructions":  "Saved cleanup instructions",
	"triage.off":           "Turned off daily triage",
	"triage.on":            "Turned on daily triage",
	"triage.password":      "Issued daily triage password",
	"triage.run":           "Asked for a triage run",
	"triage.suggest":       "Suggested cleanup instructions",
}

// actionWords is logWords' text for action, or the action itself for one it does not know.
func actionWords(action string) string { return cmp.Or(logWords[action], action) }

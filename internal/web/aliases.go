package web

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/kspears/mailstack/internal/store"
	"github.com/kspears/mailstack/internal/validate"
)

// aliasView is what the Aliases page shows and how: a search, one recipient to narrow
// to, and an order. It lives in the query string, so a view can be reloaded and
// bookmarked, and the page needs no script.
type aliasView struct {
	Query string // part of an address, a target or a recipient's display name
	To    string // a recipient the alias reaches, directly or through another alias
	Sort  string // a key of aliasSorts
}

const (
	byAlias, byAliasDesc   = "alias", "-alias"
	byTarget, byTargetDesc = "to", "-to"
)

type sortChoice struct{ Key, Label string }

var aliasSorts = []sortChoice{
	{byAlias, "Alias, A to Z"}, {byAliasDesc, "Alias, Z to A"},
	{byTarget, "Delivers to, A to Z"}, {byTargetDesc, "Delivers to, Z to A"},
}

func aliasViewOf(q url.Values) aliasView {
	v := aliasView{Query: strings.TrimSpace(q.Get("q")), To: q.Get("to"), Sort: q.Get("sort")}
	if !slices.ContainsFunc(aliasSorts, func(c sortChoice) bool { return c.Key == v.Sort }) {
		v.Sort = byAlias
	}
	return v
}

// Narrowed reports whether the view may hide any alias.
func (v aliasView) Narrowed() bool { return v.Query != "" || v.To != "" }

// ByAlias and ByTarget are where the column headings lead: sort by that column, or turn
// the order round when it is the one in use.
func (v aliasView) ByAlias() string  { return v.sorted(byAlias, byAliasDesc) }
func (v aliasView) ByTarget() string { return v.sorted(byTarget, byTargetDesc) }

func (v aliasView) sorted(up, down string) string {
	q := url.Values{"sort": {up}}
	if v.Sort == up {
		q.Set("sort", down)
	}
	if v.Query != "" {
		q.Set("q", v.Query)
	}
	if v.To != "" {
		q.Set("to", v.To)
	}
	return "/aliases?" + q.Encode()
}

// AliasOrder and TargetOrder are the columns' aria-sort values.
func (v aliasView) AliasOrder() string  { return v.order(byAlias, byAliasDesc) }
func (v aliasView) TargetOrder() string { return v.order(byTarget, byTargetDesc) }

func (v aliasView) order(up, down string) string {
	switch v.Sort {
	case up:
		return "ascending"
	case down:
		return "descending"
	}
	return "none"
}

// apply returns the aliases of snap the view shows, in its order.
func (v aliasView) apply(snap store.Snapshot) []store.Alias {
	rows := slices.Clone(snap.Aliases)
	if v.To != "" {
		rows = validate.AliasesReaching(snap, v.To)
	}
	if v.Query != "" {
		names := map[string]string{}
		for _, m := range snap.Mailboxes {
			names[m.Address] = m.Name
		}
		query := strings.ToLower(v.Query)
		holds := func(s string) bool { return strings.Contains(strings.ToLower(s), query) }
		rows = slices.DeleteFunc(rows, func(a store.Alias) bool {
			return !holds(a.Address) && !slices.ContainsFunc(a.Targets, func(t string) bool { return holds(t) || holds(names[t]) })
		})
	}
	// rows are in address order already, which is what breaks ties between equal targets.
	switch v.Sort {
	case byAliasDesc:
		slices.Reverse(rows)
	case byTarget:
		slices.SortStableFunc(rows, func(a, b store.Alias) int { return slices.Compare(a.Targets, b.Targets) })
	case byTargetDesc:
		slices.SortStableFunc(rows, func(a, b store.Alias) int { return slices.Compare(b.Targets, a.Targets) })
	}
	return rows
}

// recipients lists every address an alias finally delivers to: the targets that are not
// aliases themselves.
func recipients(snap store.Snapshot) []string {
	aliases := map[string]bool{}
	for _, a := range snap.Aliases {
		aliases[a.Address] = true
	}
	var out []string
	for _, a := range snap.Aliases {
		for _, t := range a.Targets {
			if !aliases[t] {
				out = append(out, t)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (s *server) aliases(w http.ResponseWriter, r *http.Request) {
	snap, err := s.admin.Snapshot()
	if err != nil {
		s.fail(w, "snapshot", err)
		return
	}
	view := aliasViewOf(r.URL.Query())
	people := recipients(snap)
	if view.To != "" && !slices.Contains(people, view.To) {
		people = append(people, view.To) // so the form shows what the page is narrowed to
	}
	s.render(w, r, "aliases", "aliases", "Aliases", struct {
		aliasView
		Rows   []store.Alias
		Total  int
		People []string
		Sorts  []sortChoice
	}{view, view.apply(snap), len(snap.Aliases), people, aliasSorts})
}

// --- groups --------------------------------------------------------------------

type memberChoice struct {
	Address, Name string
	Member        bool
}

// groupForm is what the add and edit forms share: a box for every mailbox that can
// receive mail, and the members that are not mailboxes, as text.
type groupForm struct {
	Address    string // empty when adding
	Mailboxes  []memberChoice
	Others     string
	MemberSend bool
}

func groupFormOf(snap store.Snapshot, g store.Alias) groupForm {
	f := groupForm{Address: g.Address, MemberSend: g.Address != "" && !g.NoMemberSend}
	mailboxes := map[string]bool{}
	for _, m := range snap.Mailboxes {
		mailboxes[m.Address] = true
		if m.State != store.Disabled {
			f.Mailboxes = append(f.Mailboxes, memberChoice{m.Address, m.Name, slices.Contains(g.Targets, m.Address)})
		}
	}
	f.Others = strings.Join(slices.DeleteFunc(slices.Clone(g.Targets), func(t string) bool { return mailboxes[t] }), ", ")
	return f
}

func (s *server) groups(w http.ResponseWriter, r *http.Request) {
	snap, err := s.admin.Snapshot()
	if err != nil {
		s.fail(w, "snapshot", err)
		return
	}
	s.render(w, r, "groups", "groups", "Groups", struct {
		Groups []store.Alias
		Form   groupForm
	}{slices.DeleteFunc(slices.Clone(snap.Aliases), func(a store.Alias) bool { return !a.Group }), groupFormOf(snap, store.Alias{})})
}

// groupEdit also opens an ordinary alias, which saving turns into a group.
func (s *server) groupEdit(w http.ResponseWriter, r *http.Request) {
	snap, err := s.admin.Snapshot()
	if err != nil {
		s.fail(w, "snapshot", err)
		return
	}
	i := slices.IndexFunc(snap.Aliases, func(a store.Alias) bool { return a.Address == r.URL.Query().Get("address") })
	if i < 0 {
		http.NotFound(w, r)
		return
	}
	a := snap.Aliases[i]
	s.render(w, r, "group_edit", "groups", a.Address, struct {
		Form  groupForm
		Group bool
	}{groupFormOf(snap, a), a.Group})
}

// formMembers is the ticked mailboxes, then the other addresses typed. One both ticked
// and typed counts once.
func formMembers(r *http.Request) []string {
	var out []string
	for _, m := range slices.Concat(r.PostForm["member"], formTargets(r)) {
		if m = strings.ToLower(m); !slices.Contains(out, m) {
			out = append(out, m)
		}
	}
	return out
}

func (s *server) groupAdd(w http.ResponseWriter, r *http.Request) {
	s.do(w, r, "/groups", func(actor string) (string, error) {
		return s.admin.AddGroup(actor, r.PostFormValue("address"), formMembers(r), r.PostFormValue("member_send") != "")
	})
}

func (s *server) groupSet(w http.ResponseWriter, r *http.Request) {
	s.do(w, r, "/groups", func(actor string) (string, error) {
		return s.admin.SetGroup(actor, r.PostFormValue("address"), formMembers(r), r.PostFormValue("member_send") != "")
	})
}

func (s *server) groupRemove(w http.ResponseWriter, r *http.Request) {
	s.do(w, r, "/groups", func(actor string) (string, error) {
		return s.admin.RemoveAlias(actor, r.PostFormValue("address"))
	})
}

// aliasLink is the page that edits a: its own for a group, whose settings the alias
// page does not show.
func aliasLink(a store.Alias) string {
	page := "/aliases/edit?address="
	if a.Group {
		page = "/groups/edit?address="
	}
	return page + url.QueryEscape(a.Address)
}

// mailboxAliases lists what else delivers to a mailbox, groups first.
func mailboxAliases(snap store.Snapshot, address string) []store.Alias {
	rows := validate.AliasesReaching(snap, address)
	slices.SortStableFunc(rows, func(a, b store.Alias) int { return cmp.Compare(groupRank(a), groupRank(b)) })
	return rows
}

func groupRank(a store.Alias) int {
	if a.Group {
		return 0
	}
	return 1
}

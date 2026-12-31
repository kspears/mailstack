package web

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/kspears/mailstack/internal/store"
)

func listed(body string) []string {
	var out []string
	for _, m := range regexp.MustCompile(`<tr><td><a href="[^"]*">([^<]+)</a>`).FindAllStringSubmatch(body, -1) {
		out = append(out, m[1])
	}
	return out
}

func (u *ui) must(_ string, err error) {
	u.t.Helper()
	if err != nil {
		u.t.Fatal(err)
	}
}

const alice, bob = "alice@example.test", "bob@example.test"

func (u *ui) addFamily() {
	u.t.Helper()
	u.addAlice()
	u.must(u.admin.AddMailbox("cli:test", bob, "Robert", pw, false))
}

func TestAliasSearchFilterAndSort(t *testing.T) {
	u := newUI(t)
	u.addFamily()
	u.must(u.admin.AddAlias("cli:test", "bank@example.test", []string{bob}))
	u.must(u.admin.AddAlias("cli:test", "shop@example.test", []string{alice}))
	u.must(u.admin.AddAlias("cli:test", "sales@example.test", []string{"shop@example.test"}))
	u.must(u.admin.AddGroup("cli:test", "family@example.test", []string{alice, bob}, false))
	for _, tc := range []struct {
		query string
		want  []string
	}{
		{"", []string{"bank", "family", "sales", "shop"}},
		{"?sort=-alias", []string{"shop", "sales", "family", "bank"}},
		{"?sort=to", []string{"shop", "family", "bank", "sales"}},
		{"?sort=-to", []string{"sales", "bank", "family", "shop"}},
		{"?sort=nonsense", []string{"bank", "family", "sales", "shop"}},
		{"?q=SHOP", []string{"sales", "shop"}},
		{"?q=robert", []string{"bank", "family"}},
		{"?to=" + alice, []string{"family", "sales", "shop"}}, // sales reaches her through shop
		{"?to=" + bob + "&q=bank", []string{"bank"}},
		{"?q=nothing-like-it", nil},
		{"?to=nobody@example.test", nil},
	} {
		body := u.get("/aliases" + tc.query).body
		var want []string
		for _, w := range tc.want {
			want = append(want, w+"@example.test")
		}
		if got := listed(body); !slices.Equal(got, want) {
			t.Errorf("/aliases%s lists %v, want %v", tc.query, got, want)
		}
		if tc.want == nil && !strings.Contains(body, "No alias matches.") {
			t.Errorf("/aliases%s does not say nothing matched", tc.query)
		}
	}
	body := u.get("/aliases?q=%22%3E%3Cb%3E&to=" + alice + "&sort=to").body
	if strings.Contains(body, `"><b>`) {
		t.Error("the search is not escaped")
	}
	if !strings.Contains(body, `aria-sort="ascending"`) && strings.Contains(body, "<thead>") {
		t.Error("the column in use is not marked")
	}
	// A heading keeps the search and turns the order round.
	if body := u.get("/aliases?q=shop&sort=to").body; !strings.Contains(body, `href="/aliases?q=shop&amp;sort=-to"`) || !strings.Contains(body, `href="/aliases?q=shop&amp;sort=alias"`) {
		t.Errorf("headings lose the view:\n%s", body)
	}
}

func TestGroupLifecycle(t *testing.T) {
	u := newUI(t)
	u.addFamily()
	const family = "family@example.test"
	r := u.post("/groups/add", url.Values{"address": {family}, "member": {alice, bob}, "targets": {"Bob@example.test, aunt@example.net"}})
	wantFlash(t, r, "ok: added group "+family+" -> "+alice+","+bob+",aunt@example.net")
	g := u.snapshot().Aliases[0]
	if !g.Group || !g.NoMemberSend {
		t.Fatalf("group = %+v", g)
	}
	if got := listed(r.body); !slices.Equal(got, []string{family}) {
		t.Errorf("groups listed: %v", got)
	}
	edit := u.get("/groups/edit?address=" + family).body
	if strings.Count(edit, " checked") != 2 || !strings.Contains(edit, `name="targets" value="aunt@example.net"`) {
		t.Errorf("edit form does not hold the members:\n%s", edit)
	}
	if body := u.get("/aliases").body; !strings.Contains(body, `href="/groups/edit?address=family%40example.test"`) {
		t.Errorf("the alias list does not lead to the group:\n%s", body)
	}
	if body := u.get("/mailboxes/edit?address=" + alice + "&tab=addresses").body; !strings.Contains(body, `href="/groups/edit?address=family%40example.test"`) {
		t.Errorf("the mailbox page does not show the group:\n%s", body)
	}
	r = u.post("/groups/set", url.Values{"address": {family}, "member": {bob}, "member_send": {"1"}})
	wantFlash(t, r, "ok: group "+family+" now delivers to "+bob)
	if g := u.snapshot().Aliases[0]; g.NoMemberSend || !slices.Equal(g.Targets, []string{bob}) {
		t.Errorf("group after edit = %+v", g)
	}
	r = u.post("/groups/set", url.Values{"address": {family}})
	wantFlash(t, r, "error: group "+family+" needs at least one member")
	wantFlash(t, u.post("/groups/remove", url.Values{"address": {family}}), "ok: removed group "+family)

	u.must(u.admin.AddAlias("cli:test", "info@example.test", []string{alice}))
	if body := u.get("/groups/edit?address=info@example.test").body; !strings.Contains(body, "ordinary alias") || !strings.Contains(body, `name="member_send" value="1" checked`) {
		t.Errorf("turning an alias into a group does not start from how it works now:\n%s", body)
	}
	if r := u.get("/groups/edit?address=nobody@example.test"); r.code != 404 {
		t.Errorf("edit of an unknown group: %d", r.code)
	}
}

func TestResetAndLock(t *testing.T) {
	u := newUI(t)
	u.addAlice()
	const page = "/mailboxes/edit?address=" + alice
	if strings.Contains(u.get(page).body, `name="revoke"`) {
		t.Error("the revoke box shows with nothing to revoke")
	}
	if _, _, _, err := u.admin.AddAppPassword("cli:test", alice, "Phone", true, true); err != nil {
		t.Fatal(err)
	}
	if body := u.get(page).body; !strings.Contains(body, "Also revoke all app passwords (1)") || !strings.Contains(body, "doveadm kick "+alice) {
		t.Errorf("the page does not say what a reset leaves working:\n%s", body)
	}
	r := u.post("/mailboxes/password", url.Values{"address": {alice}, "password": {pw + "2"}, "password2": {pw + "2"}})
	wantFlash(t, r, "ok: changed password for "+alice+"; not revoked: 1 app password")
	form := url.Values{"address": {alice}, "generate": {"1"}, "revoke": {"1"}, "csrf": {u.token()}}
	if body := u.do("POST", "/mailboxes/password", form, nil).body; !strings.Contains(body, "revoked 1 app password") || !strings.Contains(body, "doveadm kick "+alice) {
		t.Errorf("a generated reset does not say what it did:\n%s", body)
	}
	if n := len(u.snapshot().AppPasswords); n != 0 {
		t.Errorf("%d app passwords left", n)
	}

	u.must(u.admin.AddAlias("cli:test", "info@example.test", []string{alice}))
	if !strings.Contains(u.get(page).body, "Lock sign-in</button>") {
		t.Error("no lock on an active mailbox")
	}
	r = u.post("/mailboxes/state", url.Values{"address": {alice}, "state": {"receive-only"}})
	if u.snapshot().Mailboxes[0].State != store.ReceiveOnly || !strings.Contains(r.body, "Unlock sign-in</button>") {
		t.Errorf("lock did not land on a page that offers to unlock:\n%s", r.body)
	}
}

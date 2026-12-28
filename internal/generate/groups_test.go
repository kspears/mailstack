package generate

import (
	"strings"
	"testing"

	"github.com/kspears/mailstack/internal/store"
)

func senders(t *testing.T, a *Admin) string {
	t.Helper()
	snap, err := a.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	return Render(snap)[FileSenderLogin]
}

// A group's members send as it only when it says so, and an alias that delivers through
// it does not hand them the right either. An explicit grant still works.
func TestGroupSending(t *testing.T) {
	a := newAdmin(t, false)
	const alice, bob = "alice@example.test", "bob@example.test"
	withMailboxes(t, a, alice, bob)
	do := func(_ string, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	do(a.AddGroup("t", "family@example.test", []string{alice, bob}, false))
	do(a.AddAlias("t", "all@example.test", []string{"family@example.test"}))
	if s := senders(t, a); strings.Contains(s, "family@") || strings.Contains(s, "all@") {
		t.Errorf("members may send as a group that says they may not:\n%s", s)
	}
	do(a.AddSendAs("t", bob, "family@example.test"))
	if s := senders(t, a); !strings.Contains(s, "family@example.test "+bob+"\n") {
		t.Errorf("a grant for the group does not work:\n%s", s)
	}
	do(a.SetGroup("t", "family@example.test", []string{alice, bob}, true))
	if s := senders(t, a); !strings.Contains(s, "family@example.test "+alice+","+bob+"\n") || !strings.Contains(s, "all@example.test "+alice+","+bob+"\n") {
		t.Errorf("members may not send as a group that says they may:\n%s", s)
	}
}

// Changing targets keeps a group's settings, and an ordinary alias can become a group.
func TestGroupSettingsSurviveATargetChange(t *testing.T) {
	a := newAdmin(t, false)
	const alice, bob = "alice@example.test", "bob@example.test"
	withMailboxes(t, a, alice, bob)
	if _, err := a.AddAlias("t", "info@example.test", []string{alice}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.SetGroup("t", "info@example.test", []string{alice, bob}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := a.SetAliasTargets("t", "info@example.test", []string{bob}); err != nil {
		t.Fatal(err)
	}
	snap, err := a.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if g := snap.Aliases[0]; !g.Group || !g.NoMemberSend || len(g.Targets) != 1 || g.Targets[0] != bob {
		t.Errorf("group after a target change: %+v", g)
	}
	if _, err := a.SetGroup("t", "info@example.test", nil, false); err == nil || !strings.Contains(err.Error(), "group info@example.test needs at least one member") {
		t.Errorf("an empty group: %v", err)
	}
	if _, err := a.SetGroup("t", "nobody@example.test", []string{bob}, false); err == nil {
		t.Error("a group that does not exist was set")
	}
}

func TestSetPasswordSaysWhatHappenedToAppPasswords(t *testing.T) {
	a := newAdmin(t, false)
	const alice = "alice@example.test"
	withMailboxes(t, a, alice)
	for _, name := range []string{"Phone", "Laptop"} {
		if _, _, _, err := a.AddAppPassword("t", alice, name, false, false); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		revoke bool
		want   string
	}{
		{false, "changed password for " + alice + "; not revoked: 2 app passwords"},
		{true, "changed password for " + alice + "; revoked 2 app passwords"},
		{true, "changed password for " + alice},
	} {
		if got, err := a.SetPassword("t", alice, "another password here", tc.revoke); err != nil || got != tc.want {
			t.Errorf("SetPassword(revoke %v) = %q, %v; want %q", tc.revoke, got, err, tc.want)
		}
	}
}

func TestDisableOfATargetedMailboxNamesTheWayOut(t *testing.T) {
	a := newAdmin(t, false)
	const alice = "alice@example.test"
	withMailboxes(t, a, alice)
	if _, err := a.AddAlias("t", "info@example.test", []string{alice}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.SetMailboxState("t", alice, store.Disabled); err == nil || !strings.Contains(err.Error(), "info@example.test") || !strings.Contains(err.Error(), "receive-only") {
		t.Errorf("disabling a mailbox an alias delivers to: %v", err)
	}
}

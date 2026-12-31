package generate

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/kspears/mailstack/internal/store"
	"github.com/kspears/mailstack/internal/validate"
)

// MaxInstructions is how many characters a mailbox's instructions may have.
const MaxInstructions = 5000

// CopiedFrom and the mailbox's address stand in ChangedBy for text taken over from the mailbox: who
// wrote it there is not known.
const CopiedFrom = "mailbox:"

var (
	// ErrInstructionsChanged is wrapped when a save or a discard was based on an older version.
	ErrInstructionsChanged = errors.New("the instructions changed meanwhile")
	ErrInstructionsTooLong = fmt.Errorf("instructions can be at most %d characters", MaxInstructions)
	// ErrNoMailbox is wrapped when the address is not a mailbox, or for the triage key's calls not
	// an active one.
	ErrNoMailbox = errors.New("no such mailbox")
)

// Instructions returns what a mailbox's triage follows.
func (a *Admin) Instructions(address string) (store.Instructions, error) {
	return a.st.Instructions(address)
}

// SaveInstructions puts text in force and drops the suggestion, which the person saving has seen
// when version is current.
func (a *Admin) SaveInstructions(actor, address, text string, version int) (string, error) {
	text, err := cleanInstructions(text)
	if err != nil {
		return "", err
	}
	return "saved the cleanup instructions of " + address, a.editInstructions(actor, "triage.instructions", address, func(in *store.Instructions) error {
		if in.Text == text && in.ChangedBy == actor && in.Suggested.IsZero() {
			return errNothingToDo // the form was sent twice
		}
		if in.Version != version {
			return ErrInstructionsChanged
		}
		*in = store.Instructions{Version: version, Text: text, Changed: a.cfg.Now(), ChangedBy: actor}
		return nil
	})
}

// DiscardSuggestion drops the text Claude suggested.
func (a *Admin) DiscardSuggestion(actor, address string, version int) (string, error) {
	return "discarded the suggested instructions of " + address, a.editInstructions(actor, "triage.discard", address, func(in *store.Instructions) error {
		if in.Version != version || in.Suggested.IsZero() {
			return ErrInstructionsChanged
		}
		in.Suggestion, in.Suggested = "", time.Time{}
		return nil
	})
}

// SuggestInstructions leaves text for a person to accept, in place of an earlier suggestion.
func (a *Admin) SuggestInstructions(actor, address, text string) error {
	text, err := cleanInstructions(text)
	if err != nil {
		return err
	}
	return a.editInstructions(actor, "triage.suggest", address, func(in *store.Instructions) error {
		in.Suggestion, in.Suggested = text, a.cfg.Now()
		return nil
	})
}

// CopyInstructions takes over what the mailbox itself held before the store did. It does nothing
// once the store holds anything, so it never replaces what a person saved.
func (a *Admin) CopyInstructions(actor, address string, from store.Instructions) error {
	var err error
	if from.Text, err = cleanInstructions(from.Text); err != nil {
		return err
	}
	if from.Suggestion, err = cleanInstructions(from.Suggestion); err != nil {
		return err
	}
	return a.editInstructions(actor, "triage.copy", address, func(in *store.Instructions) error {
		if in.Version != 0 {
			return errNothingToDo
		}
		*in = from
		return nil
	})
}

// errNothingToDo ends an edit that is to change nothing, successfully.
var errNothingToDo = errors.New("nothing to do")

// editInstructions changes a mailbox's instructions. They are in no generated file, so no
// generation is applied. The change log names the mailbox and never the text.
func (a *Admin) editInstructions(actor, action, address string, edit func(*store.Instructions) error) error {
	addr, err := validate.Address(address)
	if err != nil {
		return kindError{ErrNoMailbox, err.Error()}
	}
	tx, err := a.st.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	snap, err := tx.Snapshot()
	if err != nil {
		return err
	}
	if !hasMailbox(snap, addr) {
		return kindError{ErrNoMailbox, "no mailbox " + addr}
	}
	if err := a.checkPin(snap); err != nil {
		return err
	}
	in, err := tx.Instructions(addr)
	if err != nil {
		return err
	}
	if err := edit(&in); errors.Is(err, errNothingToDo) {
		return nil
	} else if err != nil {
		return err
	}
	in.Version++
	if err := tx.SetInstructions(addr, in); err != nil {
		return err
	}
	if err := tx.Log(a.cfg.Now(), actor, action, addr); err != nil {
		return err
	}
	return tx.Commit()
}

// cleanInstructions gives text one kind of line end and drops control characters and invisible ones,
// which could make it read otherwise than it is. The joiner and
// the emoji selector stay: many emoji need them.
func cleanInstructions(text string) (string, error) {
	if !utf8.ValidString(text) {
		text = strings.ToValidUTF8(text, "\uFFFD")
	}
	text = strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(text)
	text = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\n' && r != '\t' || unicode.In(r, unicode.Cf, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point) && r != '\u200d' && r != '\ufe0f' {
			return -1
		}
		return r
	}, text))
	if utf8.RuneCountInString(text) > MaxInstructions {
		return "", ErrInstructionsTooLong
	}
	return text, nil
}

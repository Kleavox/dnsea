package web

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/Kleavox/dnsea/internal/enroll"
	"github.com/Kleavox/dnsea/internal/oidc"
	"github.com/Kleavox/dnsea/internal/store"
)

const (
	notAnswering = "AdGuard is not answering, so your address cannot be shown right now."
	noServerName = "AdGuard has no server name set, so there is no address to show yet."
	notSetUp     = "Sign-in is not set up yet. Ask the admin."
)

func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	state, ok := s.state(w)
	if !ok {
		return
	}
	if s.needsSetup(state) {
		http.Redirect(w, r, "/setup", http.StatusFound)
		return
	}
	if session, found := s.read(r, sessionCookie); found && !ended(state, session.Issuer, session.Sub, session.SID, time.Unix(session.Made, 0)) {
		index := slices.IndexFunc(state.People, func(person store.Person) bool { return person.ID == session.Person })
		if index >= 0 {
			s.personPage(w, r, state.People[index])
			return
		}
	}
	s.render(w, http.StatusOK, page{View: "signin", HasProvider: state.Provider != nil, Button: button(state.Provider)})
}

func (s *Server) personPage(w http.ResponseWriter, r *http.Request, person store.Person) {
	data := page{View: "person", Email: person.Email, Status: string(person.Status)}
	if data.Email == "" {
		data.Email = person.Name
	}
	if person.Status == store.Active && len(person.ClientIDs) > 0 {
		data.ClientID = person.ClientIDs[0]
		encryption, err := s.AdGuard.Encryption(r.Context())
		switch {
		case err != nil:
			s.Log("read AdGuard's encryption settings: %v", err)
			data.Unavailable = notAnswering
		case encryption.DoH(data.ClientID) == "":
			data.Unavailable = noServerName
		default:
			data.Address = encryption.DoH(data.ClientID)
			data.AddressQR = qrOf(data.Address)
			data.Hostname = encryption.DoT(data.ClientID, s.Now())
		}
		if data.Address != "" {
			logged, err := s.AdGuard.QueryLog(r.Context())
			if err != nil {
				s.Log("read AdGuard's query log setting: %v", err)
			}
			data.LogNote = logged || err != nil
		}
	}
	s.render(w, http.StatusOK, data)
}

func (s *Server) begin(w http.ResponseWriter, r *http.Request, provider store.Provider, flow sealed) {
	flow = sealed{
		Purpose:  flow.Purpose,
		Invite:   flow.Invite,
		Pending:  flow.Pending,
		Epoch:    flow.Epoch,
		Started:  s.Now().Unix(),
		Issuer:   provider.Issuer,
		ClientID: provider.ClientID,
		State:    oidc.Random(),
		Nonce:    oidc.Random(),
		Verifier: oidc.Random(),
	}
	address, err := s.connect(provider).AuthorizeURL(r.Context(), flow.State, flow.Nonce, oidc.Challenge(flow.Verifier), flow.Purpose != "person")
	if err != nil {
		s.Log("sign-in: %v", err)
		s.message(w, http.StatusBadGateway, "Sign-In Is Not Answering", "The sign-in provider is not answering right now. Try again in a moment.")
		return
	}
	s.keep(w, signinCookie, flow, signinFor)
	http.Redirect(w, r, address, http.StatusFound)
}

func (s *Server) signin(w http.ResponseWriter, r *http.Request) {
	state, ok := s.state(w)
	if !ok {
		return
	}
	if state.Provider == nil {
		s.message(w, http.StatusServiceUnavailable, "Not Set Up Yet", notSetUp)
		return
	}
	s.begin(w, r, *state.Provider, sealed{Purpose: "person"})
}

func (s *Server) invitePage(w http.ResponseWriter, r *http.Request) {
	state, ok := s.state(w)
	if !ok {
		return
	}
	if !s.Service.ValidInvite(r.PathValue("code")) {
		s.message(w, http.StatusNotFound, "This Invite Is Gone", "This invite has expired or was already used. Ask for a new one.")
		return
	}
	if state.Provider == nil {
		s.message(w, http.StatusServiceUnavailable, "Not Set Up Yet", notSetUp)
		return
	}
	s.render(w, http.StatusOK, page{View: "invite", Code: r.PathValue("code"), Button: button(state.Provider)})
}

func (s *Server) inviteSignIn(w http.ResponseWriter, r *http.Request) {
	state, ok := s.state(w)
	if !ok {
		return
	}
	code := r.PathValue("code")
	if !s.Service.ValidInvite(code) {
		s.message(w, http.StatusNotFound, "This Invite Is Gone", "This invite has expired or was already used. Ask for a new one.")
		return
	}
	if state.Provider == nil {
		s.message(w, http.StatusServiceUnavailable, "Not Set Up Yet", notSetUp)
		return
	}
	s.begin(w, r, *state.Provider, sealed{Purpose: "invite", Invite: code})
}

var notFresh = map[string]string{
	"invite": "This provider did not confirm a fresh sign-in, so the invite was not used.",
	"link":   "This provider did not confirm a fresh sign-in, so nothing was linked.",
}

func freshEnough(person oidc.Person, started int64) bool {
	return !person.AuthTime.IsZero() && person.AuthTime.Unix() >= started-60
}

var cancelledTo = map[string][2]string{
	"admin": {"/admin/login", "Back to Admin Sign-In"},
	"link":  {"/admin/settings", "Back to Settings"},
	"fresh": {"/admin/settings", "Back to Settings"},
}

func (s *Server) cancelled(w http.ResponseWriter, purpose string) {
	back, found := cancelledTo[purpose]
	if !found {
		s.message(w, http.StatusUnauthorized, "Sign-In Was Cancelled", "It was cancelled, so nothing was shared.")
		return
	}
	s.render(w, http.StatusUnauthorized, page{View: "message", Heading: "Sign-In Was Cancelled", Message: "It was cancelled, so nothing changed.", Next: back[0], Back: back[1]})
}

func (s *Server) expired(w http.ResponseWriter, flow sealed) {
	again := "/"
	if back, found := cancelledTo[flow.Purpose]; found {
		again = back[0]
	} else if flow.Purpose == "invite" && flow.Invite != "" {
		again = "/invite/" + url.PathEscape(flow.Invite)
	}
	s.render(w, http.StatusBadRequest, page{View: "message", Heading: "This Sign-In Has Expired", Message: "It expired, or it was started in another tab. Start again.", Again: again})
}

func (s *Server) callback(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	flow, found := s.read(r, signinCookie)
	forget(w, signinCookie)
	if query.Get("error") != "" {
		s.cancelled(w, flow.Purpose)
		return
	}
	state, ok := s.state(w)
	if !ok {
		return
	}
	settings := state.Provider
	if flow.Pending {
		settings = state.Pending
	}
	if !found || flow.Purpose == "" || query.Get("state") == "" || query.Get("state") != flow.State || settings == nil || settings.Issuer != flow.Issuer || settings.ClientID != flow.ClientID {
		s.expired(w, flow)
		return
	}
	provider := s.connect(*settings)
	if err := provider.CheckIssuer(r.Context(), query.Get("iss")); err != nil {
		s.Log("sign-in: %v", err)
		s.expired(w, flow)
		return
	}
	who, err := provider.Exchange(r.Context(), query.Get("code"), flow.Verifier, flow.Nonce)
	if err != nil {
		s.Log("sign-in: %v", err)
		s.message(w, http.StatusUnauthorized, "Sign-In Did Not Work", "The provider did not confirm who you are. Nothing was shared.")
		return
	}
	if flow.Purpose != "person" && !freshEnough(who, flow.Started) {
		s.Log("sign-in refused: the provider did not confirm a fresh sign-in")
		if flow.Purpose == "admin" || flow.Purpose == "fresh" {
			s.failed(r)
			s.Log("admin sign-in refused")
		}
		message, found := notFresh[flow.Purpose]
		if !found {
			message = "This provider did not confirm a fresh sign-in, so nothing changed."
		}
		s.message(w, http.StatusUnauthorized, "Sign In Again", message)
		return
	}
	s.finish(w, r, flow, who)
}

func (s *Server) finish(w http.ResponseWriter, r *http.Request, flow sealed, who oidc.Person) {
	var person store.Person
	var err error
	switch flow.Purpose {
	case "person":
		person, err = s.Service.SignIn(flow.Issuer, who)
	case "invite":
		person, err = s.Service.Join(r.Context(), flow.Issuer, who, flow.Invite)
	case "admin":
		s.finishAdmin(w, r, flow, who)
		return
	case "link":
		s.finishLink(w, r, flow, who)
		return
	case "fresh":
		s.finishFresh(w, r, flow, who)
		return
	default:
		s.expired(w, flow)
		return
	}
	switch {
	case errors.Is(err, enroll.ErrNotInvited):
		s.message(w, http.StatusForbidden, "Not Invited", "You haven't been invited. Ask the admin for an invite link.")
		return
	case errors.Is(err, enroll.ErrState):
		s.message(w, http.StatusForbidden, "No Access", "The admin has not given you access. Ask them if this is a mistake.")
		return
	case errors.Is(err, enroll.ErrInvite):
		s.message(w, http.StatusGone, "This Invite Is Gone", "This invite has expired or was already used. Ask for a new one.")
		return
	case errors.Is(err, enroll.ErrForOther):
		s.Log("an invite was refused: it is for another account")
		s.message(w, http.StatusForbidden, "Another Account", "This invite is for another account. Sign in with the account it was sent to, or ask the admin for a new one.")
		return
	case err != nil:
		s.Log("sign-in: %v", err)
		s.message(w, http.StatusBadGateway, "Not Ready Yet", "AdGuard did not take your new address. Try again in a moment; the invite still works.")
		return
	}
	if flow.Purpose == "invite" {
		s.Log("a person joined")
	}
	s.keep(w, sessionCookie, sealed{Person: person.ID, Issuer: flow.Issuer, Sub: who.Sub, SID: who.SID, Made: s.Now().Unix()}, sessionFor)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func left(d time.Duration) string {
	count, unit := int(d/time.Minute), "minute"
	switch {
	case d >= 48*time.Hour:
		count, unit = int(d/(24*time.Hour)), "day"
	case d >= time.Hour:
		count, unit = int(d/time.Hour), "hour"
	}
	count = max(count, 1)
	if count != 1 {
		unit += "s"
	}
	return fmt.Sprintf("Expires in %d %s", count, unit)
}

func (s *Server) signout(w http.ResponseWriter, r *http.Request) {
	forget(w, sessionCookie)
	s.message(w, http.StatusOK, "Signed Out", "You are signed out of dnsea. Your devices keep working.")
}

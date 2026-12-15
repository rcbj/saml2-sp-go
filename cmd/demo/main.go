// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/rcbj/saml2-sp-go"
)

// Browsers do not separate cookies by port, so two demos on one host must not share a cookie
// name: each of this demo's is named after the repository.
const (
	sessionCookie = "saml2_sp_go_sid"
	pendingCookie = "saml2_sp_go_pending"
)

const sessionMS = 8 * time.Hour

var (
	port           = 3000
	publicURL      string
	publicGiven    bool
	configPath     string
	secret         []byte
	secureCookies  = true
	signalsOff     bool
	ssfTransmitter string
	ssfPollMS      int
	// receiverMu guards receiver and receiverState: the receiver starts on
	// its own goroutine while requests read both.
	receiverMu    sync.Mutex
	receiver      *saml.SignalsReceiver
	receiverState = "not configured (no ssf block in the configuration file)"
	spOnce        sync.Once
	spValue       *saml.ServiceProvider
	spErr         error
	sessionsMu    sync.Mutex
	sessions      = map[string]*held{}
	eventsMu      sync.Mutex
	events        []seen
)

const sessionRevoked = "https://schemas.openid.net/secevent/caep/event-type/session-revoked"

// seen is one accepted Shared Signals event, as GET /live-status reports it.
type seen struct {
	Type string `json:"type"`
	JTI  string `json:"jti"`
}

type held struct {
	login   *saml.SamlLogin
	expires time.Time
}

func main() {
	if err := configure(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(1)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", route)
	server := &http.Server{Addr: "0.0.0.0:" + strconv.Itoa(port), Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(1)
	}
	fmt.Printf("saml2-sp demo on port %d, configuration %s\n", port, configPath)
	go func() { _ = server.Serve(listener) }()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop
	if current := currentReceiver(); current != nil {
		current.Stop()
	}
	if spValue != nil {
		spValue.StopPep()
	}
	_ = server.Close()
}

func configure(argv []string) error {
	if raw := os.Getenv("PORT"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("PORT is not a port")
		}
		port = n
	}
	publicURL = strings.TrimRight(os.Getenv("PUBLIC_URL"), "/")
	publicGiven = os.Getenv("PUBLIC_URL") != ""
	configPath = os.Getenv("SAML_CONFIG")
	for i := 0; i < len(argv); i++ {
		switch argv[i] {
		case "--public-url":
			if i+1 >= len(argv) {
				return fmt.Errorf("--public-url needs a value")
			}
			i++
			publicURL = strings.TrimRight(argv[i], "/")
			publicGiven = true
		case "--config":
			if i+1 >= len(argv) {
				return fmt.Errorf("--config needs a value")
			}
			i++
			configPath = argv[i]
		default:
			return fmt.Errorf("Unknown argument %s", argv[i])
		}
	}
	if publicGiven && publicURL == "" {
		return fmt.Errorf("--public-url is empty")
	}
	if configPath == "" {
		configPath = "demo/saml.json"
	}
	if !filepath.IsAbs(configPath) {
		configPath, _ = filepath.Abs(configPath)
	}
	if raw := os.Getenv("SESSION_SECRET"); raw != "" {
		secret = []byte(raw)
	} else {
		secret = make([]byte, 32)
		_, _ = rand.Read(secret)
	}
	file := readFile()
	if file["signals"] == false {
		signalsOff = true
		receiverState = "not configured (signals are off)"
	}
	if ssf, ok := file["ssf"].(map[string]any); ok && !signalsOff {
		ssfTransmitter, _ = ssf["transmitter"].(string)
		if n, ok := ssf["pollIntervalMs"].(float64); ok {
			ssfPollMS = int(n)
		}
	}
	if signalsOff || ssfTransmitter == "" {
		if !signalsOff && ssfTransmitter == "" {
			receiverState = "not configured (no ssf block in the configuration file)"
		}
	}
	secureCookies = secureFrom(portOverrides())
	return nil
}

func readFile() map[string]any {
	raw, err := os.ReadFile(configPath)
	if err != nil {
		return map[string]any{}
	}
	var parsed any
	if json.Unmarshal(raw, &parsed) != nil {
		return map[string]any{}
	}
	obj, _ := parsed.(map[string]any)
	if obj == nil {
		return map[string]any{}
	}
	return obj
}

func portOverrides() map[string]any {
	file := readFile()
	entity, _ := file["entityId"].(string)
	acs, _ := file["acsUrl"].(string)
	if entity == "" || acs == "" {
		return map[string]any{}
	}
	entity, acs = endpoints(entity, acs)
	return map[string]any{"entityId": entity, "acsUrl": acs}
}

func endpoints(entity, acs string) (string, string) {
	if publicGiven && publicURL != "" {
		return replaceOrigin(entity, publicURL), replaceOrigin(acs, publicURL)
	}
	return onPort(entity, port), onPort(acs, port)
}

func replaceOrigin(value, public string) string {
	base, err := url.Parse(public)
	if err != nil {
		return value
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return value
	}
	parsed.Scheme = base.Scheme
	parsed.Host = base.Host
	return parsed.String()
}

func onPort(raw string, number int) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	host := parsed.Hostname()
	if host != "localhost" && host != "127.0.0.1" && host != "::1" {
		return raw
	}
	if strings.Contains(host, ":") {
		parsed.Host = fmt.Sprintf("[%s]:%d", host, number)
	} else {
		parsed.Host = fmt.Sprintf("%s:%d", host, number)
	}
	return parsed.String()
}

func secureFrom(overrides map[string]any) bool {
	acs, _ := overrides["acsUrl"].(string)
	if acs == "" {
		acs = fmt.Sprintf("http://localhost:%d/", port)
	}
	parsed, err := url.Parse(acs)
	if err != nil {
		return true
	}
	return parsed.Scheme == "https" || parsed.Hostname() == "localhost" || parsed.Hostname() == "127.0.0.1"
}

var (
	ssfWaitDeadline time.Time
	ssfWaitSet      bool
)

// waitForSsfClientFiles polls until the receiver's certificate files are
// readable. One deadline per process. A file that never appears is left for
// FromFile, which reports it. This function does not return its own error.
func waitForSsfClientFiles() {
	rawBytes, err := os.ReadFile(configPath)
	if err != nil {
		return
	}
	var raw map[string]any
	if json.Unmarshal(rawBytes, &raw) != nil {
		return
	}
	if signals, ok := raw["signals"].(bool); ok && !signals {
		return
	}
	ssf, _ := raw["ssf"].(map[string]any)
	if ssf == nil {
		return
	}
	base := filepath.Dir(configPath)
	var paths []string
	for _, member := range []string{"clientKey", "clientCertificate"} {
		value, _ := ssf[member].(string)
		if value == "" {
			continue
		}
		text := strings.TrimPrefix(value, "file:")
		if text == "" || strings.Contains(text, "-----BEGIN") || strings.HasPrefix(text, "env:") {
			continue
		}
		path := text
		if !filepath.IsAbs(path) {
			path = filepath.Join(base, path)
		}
		paths = append(paths, path)
	}
	if len(paths) == 0 {
		return
	}
	if !ssfWaitSet {
		seconds := 30.0
		if env := os.Getenv("SSF_CLIENT_WAIT_SECONDS"); env != "" {
			if parsed, convErr := strconv.ParseFloat(env, 64); convErr == nil {
				seconds = parsed
			}
		}
		if seconds < 0 || seconds != seconds {
			seconds = 0
		}
		ssfWaitDeadline = time.Now().Add(time.Duration(seconds * float64(time.Second)))
		ssfWaitSet = true
	}
	for _, path := range paths {
		for {
			info, statErr := os.Stat(path)
			if statErr == nil && info.Mode().IsRegular() && info.Size() > 0 {
				break
			}
			if !time.Now().Before(ssfWaitDeadline) {
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
}

func provider() (*saml.ServiceProvider, error) {
	spOnce.Do(func() {
		waitForSsfClientFiles()
		spValue, spErr = saml.FromFile(configPath, portOverrides(), nil)
		if spErr != nil {
			return
		}
		startReceiver(spValue)
	})
	return spValue, spErr
}

// currentReceiver is the running receiver, or nil.
func currentReceiver() *saml.SignalsReceiver {
	receiverMu.Lock()
	defer receiverMu.Unlock()
	return receiver
}

// receiverStatus is what the pages say about Shared Signals.
func receiverStatus() string {
	receiverMu.Lock()
	defer receiverMu.Unlock()
	return receiverState
}

func setReceiverState(state string) {
	receiverMu.Lock()
	receiverState = state
	receiverMu.Unlock()
}

// endSessionsOf ends the local sessions whose person or email is the
// event's subject, and no one else's, and answers their ids.
func endSessionsOf(subject map[string]string) []string {
	person := subject["person"]
	email := strings.ToLower(subject["email"])
	if person == "" && email == "" {
		return nil
	}
	sessionsMu.Lock()
	defer sessionsMu.Unlock()
	var ended []string
	for sid, item := range sessions {
		record := saml.TrackedFrom(sid, item.login, "", nil)
		if (person != "" && record.Person == person) || (email != "" && strings.ToLower(record.Email) == email) {
			delete(sessions, sid)
			ended = append(ended, sid)
		}
	}
	return ended
}

func startReceiver(sp *saml.ServiceProvider) {
	if sp.Config.Signals != nil && !*sp.Config.Signals {
		setReceiverState("not configured (signals are off)")
		return
	}
	if ssfTransmitter == "" || currentReceiver() != nil {
		return
	}
	cert := sp.Config.CertificatePEM
	key := sp.Config.PrivateKeyPEM
	if sp.Config.SsfClientCertificate != "" && sp.Config.SsfClientKey != "" {
		cert = sp.Config.SsfClientCertificate
		key = sp.Config.SsfClientKey
	}
	tls := &saml.TLSOptions{Cert: cert, Key: key}
	if sp.Config.IdpCA != "" {
		tls.CA = sp.Config.IdpCA
	}
	built, err := saml.NewSignalsReceiver(saml.ReceiverOptions{
		Transmitter:    ssfTransmitter,
		TLS:            tls,
		Description:    "saml2-sp demo (" + sp.Config.EntityID + ")",
		PollIntervalMS: ssfPollMS,
		OnEndSessions: func(ids []string, event *saml.SignalEvent) error {
			sessionsMu.Lock()
			defer sessionsMu.Unlock()
			for _, id := range ids {
				delete(sessions, id)
			}
			fmt.Printf("ssf: ended %d local session(s)\n", len(ids))
			return nil
		},
	})
	if err != nil {
		setReceiverState("not running: " + err.Error())
		return
	}
	built.On("*", func(event *saml.SignalEvent) error {
		eventsMu.Lock()
		events = append(events, seen{Type: event.Type, JTI: event.JTI})
		eventsMu.Unlock()
		// The assertion SessionIndex may be the assertion id rather than the
		// sign-on session the CAEP event names, so nothing matched. This demo
		// then ends the sessions of the person the event names, and only
		// theirs. Every signed-in user still sees every event. Demo code,
		// not the library.
		if event.Type != sessionRevoked || event.Ended {
			return nil
		}
		ended := endSessionsOf(event.Subject)
		for _, sid := range ended {
			built.Untrack(sid)
		}
		if len(ended) > 0 {
			fmt.Printf("ssf: the assertion SessionIndex is not the CAEP session id; ended %d session(s) of the named person\n", len(ended))
		}
		return nil
	})
	attachPep(built, sp)
	if ssf, ok := readFile()["ssf"].(map[string]any); ok {
		on, err := saml.AddSubjectsSetting(ssf)
		if err != nil {
			setReceiverState("not running: " + err.Error())
			return
		}
		built.SetAddSubjects(on)
	}
	receiverMu.Lock()
	receiver = built
	receiverMu.Unlock()
	go func() {
		if err := built.Start(); err != nil {
			fmt.Printf("ssf: the receiver did not start: %s\n", err.Error())
			receiverMu.Lock()
			receiverState = "not running: " + err.Error()
			if receiver == built {
				receiver = nil
			}
			receiverMu.Unlock()
			return
		}
		setReceiverState(fmt.Sprintf("polling stream %s at %s", stringOf(built.Stream()["stream_id"]), ssfTransmitter))
	}()
}

func stringOf(value any) string {
	text, _ := value.(string)
	return text
}

func route(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		w.Header().Set("content-type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
		return
	}
	if r.URL.Path == "/live-status" && r.Method == http.MethodGet {
		liveStatus(w, r)
		return
	}
	if r.URL.Path == "/attribute-protected" {
		protect(w, r, "attribute-protected", "attr1")
		return
	}
	if strings.HasPrefix(r.URL.Path, "/orders/") {
		id := strings.TrimPrefix(r.URL.Path, "/orders/")
		if id != "" && !strings.Contains(id, "/") {
			protect(w, r, "order", id)
			return
		}
	}
	if r.URL.Path == "/pep-status" && r.Method == http.MethodGet {
		pepStatus(w, r)
		return
	}
	if r.URL.Path == "/signals/verify" && r.Method == http.MethodPost {
		verifySignals(w, r)
		return
	}
	switch r.URL.Path {
	case "/styles.css":
		http.ServeFile(w, r, "demo/public/styles.css")
		return
	case "/app.js":
		http.ServeFile(w, r, "demo/public/app.js")
		return
	case "/saml/metadata":
		sp, err := provider()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("content-type", "application/samlmetadata+xml")
		_, _ = io.WriteString(w, sp.Metadata())
		return
	case "/login":
		if r.Method == http.MethodGet {
			login(w, r)
			return
		}
	case "/saml/acs":
		if r.Method == http.MethodGet || r.Method == http.MethodPost {
			acs(w, r)
			return
		}
	case "/logout":
		if r.Method == http.MethodPost {
			logout(w, r)
			return
		}
	case "/":
		if r.Method == http.MethodGet {
			page(w, r)
			return
		}
	}
	http.NotFound(w, r)
}

// liveStatus answers the live test: whether the CALLER is signed in, their
// subject, the receiver state, and each accepted event's type and jti.
// Never an assertion, and never another user's session.
func liveStatus(w http.ResponseWriter, r *http.Request) {
	signedIn := false
	var subject any
	if current := currentSession(r); current != nil {
		signedIn = true
		if name := displayName(current.login); name != "" {
			subject = name
		}
	}
	eventsMu.Lock()
	list := append([]seen{}, events...)
	eventsMu.Unlock()
	payload := map[string]any{
		"signedIn": signedIn, "subject": subject, "receiver": receiverStatus(), "events": list,
	}
	if _, ok := readFile()["pep"].(map[string]any); ok {
		payload["pep"] = pepStatusMap()
	}
	body, _ := json.Marshal(payload)
	w.Header().Set("content-type", "application/json")
	w.Header().Set("cache-control", "no-store")
	_, _ = w.Write(body)
}

func page(w http.ResponseWriter, r *http.Request) {
	var problem string
	sp, err := provider()
	if err != nil {
		problem = "The service provider is not configured yet: " + err.Error() + ". Run the setup script (python scripts/configure_iya_sts.py)."
	}
	_ = sp
	current := currentSession(r)
	body := `<h1>SAML service provider</h1>`
	if problem != "" && current == nil {
		body += `<p class="problem">` + html.EscapeString(problem) + `</p>`
	}
	if current != nil {
		tab := r.URL.Query().Get("tab")
		if tab != "events" && tab != "pep" {
			tab = "identity"
		}
		identity := `<p>Signed in as <strong>` + html.EscapeString(displayName(current.login)) + `</strong> (` + html.EscapeString(current.login.Binding) + `).</p>` +
			`<form method="post" action="/logout"><button type="submit">Log out</button></form>`
		content := identity
		if tab == "events" {
			content = eventsPanel(r.URL.Query().Get("verify"))
		} else if tab == "pep" {
			content = samlPolicyPanel(sp, problem)
		}
		body += sectionTabs(tab) + `<div role="tabpanel" id="panel">` + content + `</div>`
	} else {
		body += `<p>Shared Signals: ` + html.EscapeString(receiverStatus()) + `</p>`
		if problem == "" {
			body += `<p><a href="/login">Sign in</a></p>`
		}
		if _, ok := readFile()["pep"].(map[string]any); ok {
			body += samlPolicyPanel(sp, problem)
		}
	}
	writePage(w, "saml2-sp", body, http.StatusOK)
}

func samlPolicyPanel(sp *saml.ServiceProvider, problem string) string {
	if _, ok := readFile()["pep"].(map[string]any); !ok {
		return policyFragment(nil)
	}
	if status := pepObject(sp); status != nil {
		return policyFragment(status)
	}
	if problem != "" {
		return "<h2>Policy enforcement</h2>" + `<details class="card pane" id="pep-problems" open><summary><h2>Problems</h2></summary><p class="problem">` + html.EscapeString(problem) + `</p></details>`
	}
	return policyFragment(nil)
}

func sectionTabs(active string) string {
	return `<nav class="page-tabs" role="tablist" aria-label="Sections">` +
		tabLink("identity", "Identity", active) +
		tabLink("events", "CAEP &amp; RISC events", active) +
		tabLink("pep", "Policy enforcement", active) +
		`</nav>`
}

func tabLink(id, label, active string) string {
	selected := "false"
	current := ""
	if id == active {
		selected = "true"
		current = ` aria-current="page"`
	}
	return `<a class="page-tab" role="tab" href="/?tab=` + id + `" aria-selected="` + selected + `"` + current + `>` + label + `</a>`
}

func eventsPanel(verify string) string {
	eventsMu.Lock()
	list := append([]seen{}, events...)
	eventsMu.Unlock()
	notice := ""
	switch verify {
	case "sent":
		notice = `<p class="notice">A verification event was requested; it appears below when the transmitter sends it.</p>`
	case "refused":
		notice = `<p class="problem">The transmitter refused the verification request.</p>`
	}
	items := ""
	for i := len(list) - 1; i >= 0; i-- {
		class := ""
		if strings.Contains(strings.ToLower(list[i].Type), "verification") {
			class = ` class="log-item"`
		}
		items += "<li" + class + "><p>" + html.EscapeString(list[i].Type) + "</p></li>"
	}
	if items == "" {
		items = `<li class="empty">No CAEP or RISC event yet.</li>`
	}
	return notice + "<p><small>Shared Signals: " + html.EscapeString(receiverStatus()) + "</small></p>" +
		`<form id="verify-form" method="post" action="/signals/verify"><button type="submit">Ask for a verification event</button></form>` +
		`<ul class="log" id="log">` + items + `</ul>`
}

func verificationCount(list []seen) int {
	count := 0
	for _, event := range list {
		if strings.Contains(strings.ToLower(event.Type), "verification") {
			count++
		}
	}
	return count
}

func verifySignals(w http.ResponseWriter, r *http.Request) {
	if currentSession(r) == nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	eventsMu.Lock()
	before := verificationCount(events)
	eventsMu.Unlock()
	outcome := "refused"
	if current := currentReceiver(); current != nil {
		if err := current.Verify(fmt.Sprintf("demo-%d", time.Now().UnixNano())); err != nil {
			fmt.Fprintf(os.Stderr, "ssf: verification request refused: %v\n", err)
		} else {
			outcome = "sent"
		}
	}
	if outcome == "sent" {
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			eventsMu.Lock()
			got := verificationCount(events)
			eventsMu.Unlock()
			if got > before {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	http.Redirect(w, r, "/?tab=events&verify="+outcome, http.StatusSeeOther)
}

func login(w http.ResponseWriter, r *http.Request) {
	sp, err := provider()
	if err != nil {
		writePage(w, "Sign-in", `<h1>Sign-in is not available</h1><p class="problem">`+html.EscapeString(err.Error())+`</p>`, http.StatusInternalServerError)
		return
	}
	asked := r.URL.Query().Get("binding")
	responseBinding := ""
	if asked == "post" || asked == "redirect" || asked == "artifact" {
		responseBinding = asked
	}
	nonce := base64.RawURLEncoding.EncodeToString(random(16))
	relay := "/"
	req, err := sp.Login(saml.LoginOptions{RelayState: &relay, Nonce: nonce, ResponseBinding: responseBinding})
	if err != nil {
		writePage(w, "Sign-in", `<h1>Sign-in failed</h1><p class="problem">`+html.EscapeString(err.Error())+`</p>`, http.StatusBadRequest)
		return
	}
	pending := map[string]any{"ids": []string{req.ID}}
	http.SetCookie(w, makeCookie(pendingCookie, seal(pending), acsPath(sp), 600, "None"))
	if req.Binding == "redirect" {
		w.Header().Set("referrer-policy", "no-referrer")
		http.Redirect(w, r, req.URL, http.StatusFound)
		return
	}
	origin, _ := url.Parse(req.URL)
	w.Header().Set("content-security-policy", fmt.Sprintf("default-src 'none'; script-src 'nonce-%s'; form-action %s://%s; frame-ancestors 'none'; base-uri 'none'", nonce, origin.Scheme, origin.Host))
	w.Header().Set("content-type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, req.HTML)
}

func acs(w http.ResponseWriter, r *http.Request) {
	sp, err := provider()
	if err != nil {
		writePage(w, "Sign-in failed", `<h1>Sign-in failed</h1><p class="problem">`+html.EscapeString(err.Error())+`</p>`, http.StatusBadRequest)
		return
	}
	var body any
	if r.Method == http.MethodPost {
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 512*1024))
		body = string(raw)
	}
	pending := unseal(cookieValue(r, pendingCookie))
	var ids []string
	if list, ok := pending["ids"].([]any); ok {
		for _, item := range list {
			if text, ok := item.(string); ok {
				ids = append(ids, text)
			}
		}
	}
	login, err := sp.Acs(r.Method, r.URL.RequestURI(), body, ids)
	clear := makeCookie(pendingCookie, "", acsPath(sp), 0, "None")
	if err != nil {
		http.SetCookie(w, clear)
		writePage(w, "Sign-in failed", `<h1>Sign-in failed</h1><p class="problem">`+html.EscapeString(err.Error())+`</p><p><a href="/">Start again</a></p>`, http.StatusBadRequest)
		return
	}
	sid := base64.RawURLEncoding.EncodeToString(random(32))
	until := time.Now().Add(sessionMS)
	if login.SessionNotOnOrAfter != nil && login.SessionNotOnOrAfter.Before(until) {
		until = *login.SessionNotOnOrAfter
	}
	sessionsMu.Lock()
	sessions[sid] = &held{login: login, expires: until}
	sessionsMu.Unlock()
	if current := currentReceiver(); current != nil {
		current.Track(sid, login, &until)
	}
	fmt.Printf("signed in %s by %s (assertion %s)\n", login.NameID, login.Binding, login.AssertionID)
	http.SetCookie(w, clear)
	http.SetCookie(w, makeCookie(sessionCookie, sid, "/", int(time.Until(until).Seconds()), "Lax"))
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func logout(w http.ResponseWriter, r *http.Request) {
	if sid := cookieValue(r, sessionCookie); sid != "" {
		sessionsMu.Lock()
		delete(sessions, sid)
		sessionsMu.Unlock()
		if current := currentReceiver(); current != nil {
			current.Untrack(sid)
		}
	}
	http.SetCookie(w, makeCookie(sessionCookie, "", "/", 0, "Lax"))
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func currentSession(r *http.Request) *held {
	sid := cookieValue(r, sessionCookie)
	if sid == "" {
		return nil
	}
	sessionsMu.Lock()
	defer sessionsMu.Unlock()
	found := sessions[sid]
	if found == nil || time.Now().After(found.expires) {
		delete(sessions, sid)
		return nil
	}
	return found
}

func acsPath(sp *saml.ServiceProvider) string {
	parsed, err := url.Parse(sp.Config.AcsURL)
	if err != nil || parsed.Path == "" {
		return "/"
	}
	return parsed.Path
}

func cookieValue(r *http.Request, name string) string {
	c, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return c.Value
}

func makeCookie(name, value, path string, maxAge int, sameSite string) *http.Cookie {
	site := http.SameSiteLaxMode
	if sameSite == "None" {
		site = http.SameSiteNoneMode
	}
	return &http.Cookie{
		Name: name, Value: value, Path: path, MaxAge: maxAge, HttpOnly: true, Secure: secureCookies, SameSite: site,
	}
}

func seal(value map[string]any) string {
	raw, _ := json.Marshal(value)
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(raw)
	return base64.RawURLEncoding.EncodeToString(raw) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func unseal(value string) map[string]any {
	parts := strings.Split(value, ".")
	if len(parts) != 2 {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(raw)
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return nil
	}
	var out map[string]any
	if json.Unmarshal(raw, &out) != nil {
		return nil
	}
	return out
}

func random(n int) []byte {
	buf := make([]byte, n)
	_, _ = rand.Read(buf)
	return buf
}

func displayName(login *saml.SamlLogin) string {
	if login == nil {
		return ""
	}
	if name := login.Username(); name != "" {
		return name
	}
	return login.NameID
}

func protect(w http.ResponseWriter, r *http.Request, resourceType, resourceID string) {
	action := "write"
	if r.Method == http.MethodGet {
		action = "read"
	}
	current := currentSession(r)
	if current == nil {
		writePage(w, "Sign in first",
			`<h1>Sign in first</h1><p><a class="button primary" href="/login">Sign in</a></p>`,
			http.StatusUnauthorized)
		return
	}
	sp, err := provider()
	if err != nil || sp == nil {
		writePage(w, "Forbidden",
			`<h1>No decision</h1><p class="problem">No decision could be asked for: the service provider is not configured</p>`,
			http.StatusForbidden)
		return
	}
	title, body, status := decideAccess(sp, currentReceiver(), cookieValue(r, sessionCookie), current.login, action, resourceType, resourceID)
	writePage(w, title, body, status)
}

func pepStatus(w http.ResponseWriter, r *http.Request) {
	if currentSession(r) == nil {
		w.Header().Set("content-type", "application/json")
		w.Header().Set("cache-control", "no-store")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"signedIn":false}`)
		return
	}
	raw, _ := json.Marshal(map[string]any{"pep": pepStatusMap()})
	w.Header().Set("content-type", "application/json")
	w.Header().Set("cache-control", "no-store")
	_, _ = w.Write(raw)
}

// pepStatusMap is the embedded PEP's status. It calls the service provider
// only when the file has a pep object, and it holds no secret.
func pepStatusMap() map[string]any {
	if _, ok := readFile()["pep"].(map[string]any); !ok {
		return map[string]any{}
	}
	sp, err := provider()
	if err != nil || sp == nil {
		text := "the service provider is not configured"
		if err != nil {
			text = err.Error()
		}
		return map[string]any{"running": false, "lastError": text}
	}
	return pepStatusOf(sp)
}

func policyFragment(status any) string {
	if status == nil {
		return "<h2>Policy enforcement</h2><p>No policy enforcement point is configured.</p>"
	}
	raw, err := json.Marshal(status)
	if err != nil {
		return "<h2>Policy enforcement</h2><p>The policy enforcement point did not report its status.</p>"
	}
	var doc map[string]any
	if json.Unmarshal(raw, &doc) != nil {
		return "<h2>Policy enforcement</h2><p>The policy enforcement point did not report its status.</p>"
	}
	local := false
	if mode, ok := doc["Mode"].(string); ok && mode == "local" {
		local = true
	}
	decisions := pepRow("Decisions", pepText(doc["Decisions"])) +
		pepRow("Allowed", pepText(doc["Allowed"])) +
		pepRow("Denied", pepText(doc["Refused"])) +
		pepRow("Unavailable (no decision; refused)", pepText(doc["Unavailable"])) +
		pepRow("Stopped by an obligation", pepText(doc["Undischargeable"])) +
		pepRow("Mean time per decision", pepMicros(doc["MeanDecisionMicros"])) +
		pepRow("Slowest decision", pepMicros(doc["MaxDecisionMicros"]))
	if !local {
		decisions += pepRow("Permit cache", pepText(doc["PermitCacheEntries"])+" held, "+pepText(doc["PermitCacheHits"])+" answered from it")
	}
	held := "— (central mode: iya-sts decides)"
	if local {
		held = pepText(doc["PolicyCount"])
	}
	policy := pepRow("Policies held", held) +
		pepRow("Last policy update", pepWhen(doc["SincePolicyUpdate"], true)) +
		pepRow("Last pull (changed or not)", pepWhen(doc["SinceLastPull"], true)) +
		pepRow("Next scheduled pull", pepWhen(doc["UntilNextPull"], false)) +
		pepRow("Pulls", pepText(doc["Pulls"])+" ("+pepText(doc["PullsChanged"])+" brought changes, "+pepText(doc["PullFailures"])+" failed)") +
		pepRow("Policy-change events", pepText(doc["EventsReceived"])+" acted on, "+pepText(doc["EventsIgnored"])+" for another PEP; last "+pepWhen(doc["SinceLastEvent"], true)) +
		pepRow("Catalogue claims sent", pepText(doc["CatalogueSubjectProperties"]))
	if local {
		policy += pepRow("Policy set version", pepText(doc["SyncToken"]))
	}
	policy += pepRow("Catalogue version", pepText(doc["CatalogueToken"]))
	up := strings.TrimPrefix(pepWhen(doc["Uptime"], false), "in ")
	thePEP := pepRow("Name", pepText(doc["Name"])) +
		pepRow("Mode", pepText(doc["Mode"])) +
		pepRow("Application", pepText(doc["Application"])) +
		pepRow("iya-sts", pepText(doc["PDPURL"])) +
		pepRow("Registered", pepText(doc["Registered"])) +
		pepRow("Running", pepText(doc["Running"])+" (up "+up+")") +
		pepRow("Policy-change events on the stream", pepText(doc["EventStream"])) +
		pepRow("Protocol version", pepText(doc["ProtocolVersion"])) +
		pepRow("Key thumbprint", pepText(doc["KeyThumbprint"]))
	control := pepRow("Heartbeats", pepText(doc["Heartbeats"])+" ("+pepText(doc["HeartbeatFailures"])+" failed)") +
		pepRow("Last heartbeat", pepWhen(doc["SinceLastHeartbeat"], true)) +
		pepRow("Next heartbeat", pepWhen(doc["UntilNextHeartbeat"], false)) +
		pepRow("Registrations", pepText(doc["Registrations"])) +
		pepRow("Decision records", pepText(doc["RecordsQueued"])+" queued, "+pepText(doc["RecordsShipped"])+" sent, "+pepText(doc["RecordsDropped"])+" dropped")
	out := "<h2>Policy enforcement</h2>"
	if text, ok := doc["LastError"].(string); ok && text != "" {
		out += `<details class="card pane" id="pep-problems" open><summary><h2>Problems</h2></summary><p class="problem">` + html.EscapeString(text) + `</p></details>`
	}
	out += pepPane("pep-decisions", "Decisions", decisions)
	out += pepPane("pep-cached-policy", "Cached policy", policy)
	out += pepPane("pep-the-pep", "The PEP", thePEP)
	out += pepPane("pep-control-plane", "Control plane", control)
	return out
}

func pepPane(id, title, rows string) string {
	return `<details class="card pane" id="` + id + `" open><summary><h2>` + html.EscapeString(title) + `</h2></summary><table class="facts">` + rows + `</table></details>`
}

func pepRow(label, value string) string {
	return "<tr><th>" + html.EscapeString(label) + "</th><td>" + html.EscapeString(value) + "</td></tr>"
}

func pepText(value any) string {
	switch v := value.(type) {
	case nil:
		return "—"
	case string:
		if v == "" {
			return "—"
		}
		return v
	case bool:
		if v {
			return "yes"
		}
		return "no"
	case float64:
		if v == float64(int64(v)) {
			return fmt.Sprintf("%d", int64(v))
		}
		return fmt.Sprint(v)
	case int:
		return fmt.Sprintf("%d", v)
	case int64:
		return fmt.Sprintf("%d", v)
	case json.Number:
		return v.String()
	default:
		return fmt.Sprint(v)
	}
}

func pepNumber(value any) (int64, bool) {
	switch n := value.(type) {
	case float64:
		return int64(n), true
	case int:
		return int64(n), true
	case int64:
		return n, true
	case json.Number:
		i, err := n.Int64()
		if err != nil {
			return 0, false
		}
		return i, true
	default:
		return 0, false
	}
}

func pepWhen(value any, ago bool) string {
	n, ok := pepNumber(value)
	if !ok {
		return "—"
	}
	seconds := n / 1000
	if seconds == 0 {
		if ago {
			return "just now"
		}
		return "now"
	}
	var text string
	if seconds < 120 {
		text = fmt.Sprintf("%d s", seconds)
	} else if seconds < 7200 {
		text = fmt.Sprintf("%d min %d s", seconds/60, seconds%60)
	} else {
		text = fmt.Sprintf("%d h %d min", seconds/3600, (seconds%3600)/60)
	}
	if ago {
		return text + " ago"
	}
	return "in " + text
}

func pepMicros(value any) string {
	n, ok := pepNumber(value)
	if !ok {
		return "—"
	}
	if n >= 1000 {
		return fmt.Sprintf("%.1f ms", float64(n)/1000)
	}
	return fmt.Sprintf("%d µs", n)
}

func writePage(w http.ResponseWriter, title, body string, status int) {
	nav := `<header><nav class="site-nav" aria-label="Demo pages">` +
		`<a href="/">Demo home</a>` +
		`<a href="/attribute-protected">Attribute-protected</a>` +
		`<a href="/orders/42">Order 42</a>` +
		`</nav></header>`
	w.Header().Set("content-type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>"+
		html.EscapeString(title)+`</title><link rel="stylesheet" href="/styles.css"></head><body>`+
		nav+`<main>`+body+`</main></body></html>`)
}

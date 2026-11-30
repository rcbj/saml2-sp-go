// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//go:build iyapep

package saml

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rcbj/iya-pep-go"
)

const emptyPIP = `<PIPResponse xmlns="urn:sts:xacml:pip:1.0"/>`

func readOnlyPolicy() string {
	const xs = "http://www.w3.org/2001/XMLSchema#string"
	const action = "urn:oasis:names:tc:xacml:3.0:attribute-category:action"
	const actionID = "urn:oasis:names:tc:xacml:1.0:action:action-id"
	match := `<Match MatchId="urn:oasis:names:tc:xacml:1.0:function:string-equal">` +
		`<AttributeValue DataType="` + xs + `">read</AttributeValue>` +
		`<AttributeDesignator Category="` + action + `" AttributeId="` + actionID +
		`" DataType="` + xs + `" MustBePresent="false"/></Match>`
	return `<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ` +
		`PolicyId="orders" Version="1.0" RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:` +
		`rule-combining-algorithm:deny-unless-permit"><Target/>` +
		`<Rule RuleId="read" Effect="Permit"><Target><AnyOf><AllOf>` + match +
		`</AllOf></AnyOf></Target></Rule></Policy>`
}

type pdpStub struct {
	mu          sync.Mutex
	policiesUp  bool
	policyGets  int
	evaluations int
	pipBodies   []string
	server      *http.Server
	url         string
}

func (s *pdpStub) close() { _ = s.server.Close() }

func (s *pdpStub) allowPolicies() {
	s.mu.Lock()
	s.policiesUp = true
	s.mu.Unlock()
}

func startPDP(t *testing.T) *pdpStub {
	t.Helper()
	stub := &pdpStub{}
	listener := listenLocal(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/", stub.serve)
	stub.server = &http.Server{Handler: mux}
	go func() { _ = stub.server.Serve(listener) }()
	stub.url = "http://" + listener.Addr().String()
	t.Cleanup(stub.close)
	return stub
}

func (s *pdpStub) serve(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	path := r.URL.Path
	authorized := strings.HasPrefix(r.Header.Get("Authorization"), "DPoP ") &&
		r.Header.Get("DPoP") != ""
	writeJSON := func(status int, body any) {
		payload, _ := json.Marshal(body)
		w.Header().Set("content-type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(payload)
	}
	if r.Method == http.MethodPost && path == "/oauth2/token" {
		writeJSON(200, map[string]any{
			"access_token": "pep-token", "token_type": "DPoP", "expires_in": 300,
		})
		return
	}
	if r.Method == http.MethodGet && path == "/xacml/pep/policies" {
		s.mu.Lock()
		s.policyGets++
		up := s.policiesUp
		s.mu.Unlock()
		if !authorized {
			writeJSON(401, map[string]any{"error": "invalid_token"})
			return
		}
		if !up {
			writeJSON(503, map[string]any{"error": "not_now"})
			return
		}
		writeJSON(200, map[string]any{
			"syncToken": "p1",
			"policies": []any{map[string]any{
				"name": "orders", "policyId": "orders", "kind": "Policy",
				"version": "1.0", "isRoot": true, "document": readOnlyPolicy(),
			}},
		})
		return
	}
	if !authorized {
		writeJSON(401, map[string]any{"error": "invalid_token"})
		return
	}
	switch {
	case r.Method == http.MethodPost && path == "/xacml/pep/register":
		writeJSON(201, map[string]any{"registered": true})
	case r.Method == http.MethodPost && path == "/xacml/pep/heartbeat":
		writeJSON(200, map[string]any{"acknowledged": true, "current": true})
	case r.Method == http.MethodGet && path == "/xacml/pep/authzen-catalogue":
		writeJSON(200, map[string]any{"rows": []any{}})
	case r.Method == http.MethodPost && path == "/xacml/pip":
		s.mu.Lock()
		s.pipBodies = append(s.pipBodies, string(raw))
		s.mu.Unlock()
		w.Header().Set("content-type", "application/xml")
		w.WriteHeader(200)
		_, _ = io.WriteString(w, emptyPIP)
	case r.Method == http.MethodPost && path == "/admin-api/pep-audit":
		writeJSON(200, map[string]any{"acknowledged": 0})
	case r.Method == http.MethodPost && path == "/access/v1/evaluation":
		s.mu.Lock()
		s.evaluations++
		s.mu.Unlock()
		writeJSON(200, map[string]any{"decision": true})
	default:
		writeJSON(404, map[string]any{"error": "not_found"})
	}
}

func writeECKey(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	text := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	path := filepath.Join(t.TempDir(), "pep-key.pem")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, text
}

func writeKeyFile(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "assertion.pem")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func hitCounter(t *testing.T) (string, func() int) {
	t.Helper()
	var mu sync.Mutex
	hits := 0
	listener := listenLocal(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		w.WriteHeader(http.StatusInternalServerError)
	})
	server := &http.Server{Handler: mux}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return "http://" + listener.Addr().String(), func() int {
		mu.Lock()
		defer mu.Unlock()
		return hits
	}
}

func TestLocalPepPermitsReadAndDeniesWrite(t *testing.T) {
	stub := startPDP(t)
	keyPath, _ := writeECKey(t)
	metadata := strings.Replace(idpMetadata(""), idpEntity, stub.url, 1)
	sp := mustSP(t, map[string]any{
		"idpMetadata": metadata,
		"pep": map[string]any{
			"name": "pep-saml-demo", "mode": "local", "assertionKey": keyPath,
			"pollIntervalMs": 1000, "heartbeatIntervalMs": 60000,
		},
	}, "")
	t.Cleanup(sp.StopPep)
	login := &SamlLogin{NameID: "ada"}
	access := pep.Access{}.Of("read", "order", "42")
	first := sp.Decide(login, access)
	if first.Kind() != pep.KindUnavailable || first.HTTPStatus() != 403 {
		t.Fatalf("before policy: %s %d %s", first.Kind(), first.HTTPStatus(), first.Why())
	}
	stub.allowPolicies()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) && !sp.Pep().Status().HoldsPolicy {
		time.Sleep(50 * time.Millisecond)
	}
	if !sp.Pep().Status().HoldsPolicy {
		t.Fatalf("policy was not held: %s", sp.Pep().Status().LastError)
	}
	read := sp.Decide(login, access)
	if !read.IsPermit() || read.HTTPStatus() != 200 {
		t.Fatalf("read: %s %d %s", read.Kind(), read.HTTPStatus(), read.Why())
	}
	write := sp.Decide(login, pep.Access{}.Of("write", "order", "42"))
	if write.Kind() != pep.KindDeny || write.HTTPStatus() != 403 {
		t.Fatalf("write: %s %d %s", write.Kind(), write.HTTPStatus(), write.Why())
	}
	stub.mu.Lock()
	gets, evaluations := stub.policyGets, stub.evaluations
	bodies := append([]string{}, stub.pipBodies...)
	stub.mu.Unlock()
	if evaluations != 0 || gets < 2 {
		t.Fatalf("evaluation %d, policy pulls %d", evaluations, gets)
	}
	cfg := sp.Pep().Config()
	if cfg.Signals || cfg.Application != spEntity || cfg.PDPURL != stub.url {
		t.Fatalf("signals %v application %s pdp %s", cfg.Signals, cfg.Application, cfg.PDPURL)
	}
	if cfg.PollIntervalMS != 1000 || cfg.HeartbeatIntervalMS != 60000 {
		t.Fatalf("intervals %d %d", cfg.PollIntervalMS, cfg.HeartbeatIntervalMS)
	}
	for _, body := range bodies {
		if !strings.Contains(body, "ada") {
			t.Fatal("a PIP query omitted the subject id")
		}
	}
}

func TestPepKeyMustNotBeTheServiceProviderKey(t *testing.T) {
	url, hits := hitCounter(t)
	path := writeKeyFile(t, spPair.PrivateKeyPEM)
	_, err := Create(testConfig(map[string]any{
		"pep": map[string]any{
			"name": "pep-saml-demo", "mode": "local", "assertionKey": path,
			"pdpUrl": url, "timeoutMs": 500,
		},
	}, ""), "", nil)
	if err == nil || !strings.Contains(err.Error(), "privateKey") {
		t.Fatal(err)
	}
	time.Sleep(700 * time.Millisecond)
	if hits() != 0 {
		t.Fatal("the PEP dialed before the key check")
	}
}

func TestPepKeyMustNotBeTheSsfClientKey(t *testing.T) {
	url, hits := hitCounter(t)
	fresh, err := CreateSelfSignedKeyPair("other.test", 30, 2048)
	if err != nil {
		t.Fatal(err)
	}
	path := writeKeyFile(t, spPair.PrivateKeyPEM)
	_, err = Create(testConfig(map[string]any{
		"privateKey": fresh.PrivateKeyPEM, "certificate": fresh.CertificatePEM,
		"ssf": map[string]any{
			"clientCertificate": idpPair.CertificatePEM,
			"clientKey":         spPair.PrivateKeyPEM,
		},
		"pep": map[string]any{
			"name": "pep-saml-demo", "mode": "local", "assertionKey": path,
			"pdpUrl": url, "timeoutMs": 500,
		},
	}, ""), "", nil)
	if err == nil || !strings.Contains(err.Error(), "ssf.clientKey") {
		t.Fatal(err)
	}
	time.Sleep(700 * time.Millisecond)
	if hits() != 0 {
		t.Fatal("the PEP dialed before the key check")
	}
}

func TestPdpUrlHintWhenTheEntityIdIsNotAServiceURL(t *testing.T) {
	url, hits := hitCounter(t)
	keyPath, _ := writeECKey(t)
	metadata := strings.Replace(idpMetadata(""), idpEntity, url+"/?x=1", 1)
	_, err := Create(testConfig(map[string]any{
		"idpMetadata": metadata,
		"pep": map[string]any{
			"name": "pep-saml-demo", "mode": "local", "assertionKey": keyPath,
			"timeoutMs": 500,
		},
	}, ""), "", nil)
	if err == nil || !strings.Contains(err.Error(), "pep.pdpUrl") ||
		!strings.Contains(err.Error(), "name the service in pep.pdpUrl") {
		t.Fatal(err)
	}
	time.Sleep(700 * time.Millisecond)
	if hits() != 0 {
		t.Fatal("an unusable entityID was dialed")
	}
}

func TestReceiverRefusesThePepKeyBeforeDiscover(t *testing.T) {
	url, hits := hitCounter(t)
	keyPath, pemText := writeECKey(t)
	mode, err := pep.Mode("").Parse("local")
	if err != nil {
		t.Fatal(err)
	}
	cfg := pep.NewPepConfig("pep-saml-demo", mode, keyPath, "http://127.0.0.1:9", spEntity)
	cfg.TimeoutMS = 500
	embedded, err := pep.Create(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(embedded.Stop)
	receiver, err := NewSignalsReceiver(ReceiverOptions{
		Transmitter: url, Log: quietLog{}, PollIntervalMS: 60000,
		TLS:           &TLSOptions{Key: pemText},
		OnEndSessions: func([]string, *SignalEvent) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	receiver.SetPep(embedded)
	err = receiver.Start()
	if err == nil || !strings.Contains(err.Error(), "pep.assertionKey") {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if hits() != 0 {
		t.Fatal("discover ran after the key clash")
	}
}

func TestCentralPepWithoutACacheDoesNotAskForPolicyEvents(t *testing.T) {
	keyPath, _ := writeECKey(t)
	mode, err := pep.Mode("").Parse("central")
	if err != nil {
		t.Fatal(err)
	}
	cfg := pep.NewPepConfig("pep-saml-demo", mode, keyPath, "http://127.0.0.1:9", spEntity)
	cfg.PermitCacheMS = 0
	cfg.PollIntervalMS = 60000
	cfg.HeartbeatIntervalMS = 60000
	embedded, err := pep.Create(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(embedded.Stop)
	stub := startTransmitter(t)
	t.Cleanup(stub.close)
	stub.mu.Lock()
	stub.subjectEndpoints = true
	stub.mu.Unlock()
	receiver, err := NewSignalsReceiver(ReceiverOptions{
		Transmitter: stub.url, Log: quietLog{}, PollIntervalMS: 60000,
		OnEndSessions: func([]string, *SignalEvent) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	receiver.SetPep(embedded)
	receiver.Track("local", loginOf("ada", "sess"), nil)
	if err := receiver.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(receiver.Stop)
	for _, event := range receiver.EventsRequested() {
		if event == pep.PoliciesChangedEvent {
			t.Fatal("a central PEP with no permit cache asked for policy events")
		}
	}
	stub.mu.Lock()
	subjects := append([]map[string]any{}, stub.subjects...)
	stub.mu.Unlock()
	sawPerson := false
	for _, body := range subjects {
		subject, _ := body["subject"].(map[string]any)
		if stringOf(subject["format"]) == "opaque" && stringOf(subject["id"]) == spEntity {
			t.Fatal("the application was added for a PEP that wants no events")
		}
		if stringOf(subject["format"]) == "iss_sub" && stringOf(subject["sub"]) == "urn:uuid:ada" {
			sawPerson = true
		}
	}
	if !sawPerson {
		t.Fatalf("no iss_sub subject: %v", subjects)
	}
}

func TestStreamPatchAddsThePolicyEventAndTheApplication(t *testing.T) {
	keyPath, _ := writeECKey(t)
	mode, err := pep.Mode("").Parse("local")
	if err != nil {
		t.Fatal(err)
	}
	cfg := pep.NewPepConfig("pep-saml-demo", mode, keyPath, "http://127.0.0.1:9", spEntity)
	cfg.PollIntervalMS = 60000
	cfg.HeartbeatIntervalMS = 60000
	embedded, err := pep.Create(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(embedded.Stop)
	stub := startTransmitter(t)
	t.Cleanup(stub.close)
	requested := make([]any, 0, len(DefaultEventsRequested()))
	for _, event := range DefaultEventsRequested() {
		requested = append(requested, event)
	}
	stub.mu.Lock()
	stub.subjectEndpoints = true
	stub.streams = []map[string]any{{
		"stream_id": "s-seed", "iss": stub.url, "aud": spEntity,
		"delivery": map[string]any{
			"method": pollMethod, "endpoint_url": stub.url + "/ssf/poll/s-seed",
		},
		"events_requested": requested,
		"events_delivered": requested,
	}}
	stub.mu.Unlock()
	receiver, err := NewSignalsReceiver(ReceiverOptions{
		Transmitter: stub.url, Log: quietLog{}, PollIntervalMS: 60000,
		OnEndSessions: func([]string, *SignalEvent) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	receiver.SetPep(embedded)
	if err := receiver.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(receiver.Stop)
	delivery, _ := receiver.Stream()["delivery"].(map[string]any)
	if stringOf(delivery["endpoint_url"]) == "" {
		t.Fatal("the patch dropped the poll endpoint")
	}
	stub.mu.Lock()
	patches := append([]map[string]any{}, stub.patches...)
	subjects := append([]map[string]any{}, stub.subjects...)
	stub.mu.Unlock()
	patched := false
	for _, body := range patches {
		list, _ := body["events_requested"].([]any)
		for _, item := range list {
			if stringOf(item) == pep.PoliciesChangedEvent {
				patched = true
			}
		}
	}
	if !patched {
		t.Fatalf("no policy event in %v", patches)
	}
	added := false
	for _, body := range subjects {
		subject, _ := body["subject"].(map[string]any)
		if stringOf(subject["format"]) == "opaque" && stringOf(subject["id"]) == spEntity {
			added = true
		}
	}
	if !added {
		t.Fatalf("the application was not added: %v", subjects)
	}
}

func TestSubjectRefusalDoesNotFailTheReceiver(t *testing.T) {
	keyPath, _ := writeECKey(t)
	cfg := pep.NewPepConfig("pep-saml-demo", pep.ModeLocal, keyPath, "http://127.0.0.1:9", spEntity)
	cfg.PollIntervalMS = 60000
	cfg.HeartbeatIntervalMS = 60000
	embedded, err := pep.Create(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(embedded.Stop)
	stub := startTransmitter(t)
	t.Cleanup(stub.close)
	stub.mu.Lock()
	stub.subjectEndpoints = true
	stub.refuseSubjects = true
	stub.mu.Unlock()
	receiver, err := NewSignalsReceiver(ReceiverOptions{
		Transmitter: stub.url, Log: quietLog{}, PollIntervalMS: 60000,
		OnEndSessions: func([]string, *SignalEvent) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	receiver.SetPep(embedded)
	if err := receiver.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(receiver.Stop)
	if !strings.Contains(receiver.SubjectError(), "was refused (403") {
		t.Fatal(receiver.SubjectError())
	}
	stub.mu.Lock()
	count := len(stub.subjects)
	stub.mu.Unlock()
	if count != 1 {
		t.Fatalf("retried a refusal: %d", count)
	}
}

func TestSubjectPropertiesAndTheSessionGate(t *testing.T) {
	login := &SamlLogin{
		NameID: "nameid",
		Attributes: map[string][]string{
			"username": {"", "from-username"},
			"uid":      {"from-uid"},
			"groups":   {},
			"roles":    {"one", "two"},
			"amr":      {"pwd"},
			"http://schemas.microsoft.com/claims/authnmethodsreferences": {"hwk"},
		},
		AttributeFriendlyNames: map[string]string{"uid": "user-id"},
		AuthnContextClassRef:   "urn:example:acr",
		AuthnInstant:           time.Unix(1_700_000_000, 0).UTC(),
	}
	if login.Username() != "from-username" {
		t.Fatal(login.Username())
	}
	subject := mustSubject(t, login)
	if subject.ID != "from-username" {
		t.Fatal(subject.ID)
	}
	amr, ok := subject.Properties.Get("amr")
	if !ok || !amr.IsArray() || len(amr.Arr) != 1 || amr.Arr[0].Str != "pwd" {
		t.Fatal("amr")
	}
	acr, _ := subject.Properties.Get("acr")
	if acr.Str != "urn:example:acr" {
		t.Fatal(acr.Str)
	}
	stamp, ok := subject.Properties.Get("auth_time")
	seconds, exact := stamp.AsInt()
	if !ok || !exact || seconds != 1_700_000_000 {
		t.Fatal(stamp)
	}
	groups, _ := subject.Properties.Get("groups")
	if !groups.IsArray() || len(groups.Arr) != 0 {
		t.Fatal("groups")
	}
	roles, _ := subject.Properties.Get("roles")
	if !roles.IsArray() || len(roles.Arr) != 2 {
		t.Fatal("roles")
	}
	label, ok := subject.Properties.Get("user-id")
	if !ok || label.Str != "from-uid" {
		t.Fatal("friendly name")
	}
	login.AuthnInstant = time.Time{}
	if mustSubject(t, login).Properties.Has("auth_time") {
		t.Fatal("zero instant")
	}
	login.AuthnInstant = time.Unix(0, 0).UTC()
	if mustSubject(t, login).Properties.Has("auth_time") {
		t.Fatal("epoch")
	}
	if pep.Permit(nil, nil).HTTPStatus() != 200 {
		t.Fatal("permit")
	}
	if pep.Deny("no").HTTPStatus() != 403 || pep.Unavailable("down").HTTPStatus() != 403 {
		t.Fatal("refusal")
	}
	none := (&ServiceProvider{}).Decide(login, pep.Access{}.Of("read", "order", "42"))
	if none.Kind() != pep.KindUnavailable || none.HTTPStatus() != 403 ||
		!strings.Contains(none.Why(), "no pep section is configured") {
		t.Fatal(none.Kind(), none.Why())
	}
	index := NewMemorySessionIndex(0)
	missing := (&ServiceProvider{}).DecideSession(index, "", login, pep.Access{}.Of("read", "order", "1"))
	if missing.Kind() != pep.KindDeny || missing.Why() != "no signed-in session" || missing.HTTPStatus() != 403 {
		t.Fatal(missing.Kind(), missing.Why(), missing.HTTPStatus())
	}
	past := time.Now().Add(-time.Minute)
	index.Add(SessionRecord{LocalID: "old", ExpiresAt: &past})
	if index.Contains("old") {
		t.Fatal("an expired session still counted")
	}
	taken := index.Take("old")
	if taken == nil || taken.LocalID != "old" || index.Take("old") != nil {
		t.Fatal("take")
	}
	on, err := AddSubjectsSetting(nil)
	if err != nil || !on {
		t.Fatal(on, err)
	}
	on, err = AddSubjectsSetting(map[string]any{})
	if err != nil || !on {
		t.Fatal(on, err)
	}
	on, err = AddSubjectsSetting(map[string]any{"addSubjects": nil})
	if err != nil || !on {
		t.Fatal(on, err)
	}
	on, err = AddSubjectsSetting(map[string]any{"addSubjects": false})
	if err != nil || on {
		t.Fatal(on, err)
	}
	if _, err := AddSubjectsSetting(map[string]any{"addSubjects": "no"}); err == nil ||
		!strings.Contains(err.Error(), "ssf.addSubjects must be true or false") {
		t.Fatal(err)
	}
}

func mustSubject(t *testing.T, login *SamlLogin) pep.Subject {
	t.Helper()
	subject, err := subjectOf(login)
	if err != nil {
		t.Fatal(err)
	}
	return subject
}

// pep_hook.go keeps the event type and the stream states as strings so that
// a build without the tag does not import the package; they must be its.
func TestHookConstantsAreThePackages(t *testing.T) {
	if policiesChangedEvent != pep.PoliciesChangedEvent {
		t.Fatal(policiesChangedEvent)
	}
	for mine, theirs := range map[string]pep.EventStream{
		pepStreamRequested: pep.EventStreamRequested,
		pepStreamExcluded:  pep.EventStreamExcluded,
		pepStreamDown:      pep.EventStreamDown,
	} {
		if mine != string(theirs) {
			t.Fatal(mine, theirs)
		}
	}
}

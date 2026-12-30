// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package saml

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
)

const pollMethod = "urn:ietf:rfc:8936"

const maxSubjectCalls = 1000

type subjectCall struct {
	add   bool
	kind  string
	value string
}

// Logger receives the receiver's operational messages.
type Logger interface {
	Info(message string)
	Warn(message string)
	Error(message string)
}

type printLogger struct{}

func (printLogger) Info(message string)  { fmt.Println(message) }
func (printLogger) Warn(message string)  { fmt.Println(message) }
func (printLogger) Error(message string) { fmt.Println(message) }

// SignalEvent is one event inside a Security Event Token.
type SignalEvent struct {
	Type     string
	Payload  map[string]any
	Subject  map[string]string
	JTI      string
	Sessions []string
	Ended    bool
	Iat      any
	Txn      *string
}

// ReceiverOptions configures a Shared Signals poll receiver.
type ReceiverOptions struct {
	Transmitter      string
	OnEndSessions    func(ids []string, event *SignalEvent) error
	TLS              *TLSOptions
	Headers          func() map[string]string
	EventsRequested  []string
	EndOn            []string
	SessionIndex     *MemorySessionIndex
	SubjectAttribute string
	Description      string
	PollIntervalMS   int
	MaxEvents        int
	Log              Logger
}

type flight struct {
	done   chan struct{}
	result bool
	err    error
}

// SignalsReceiver polls one RFC 8936 stream of CAEP and RISC events.
type SignalsReceiver struct {
	transmitter      string
	onEnd            func(ids []string, event *SignalEvent) error
	tls              *TLSOptions
	headers          func() map[string]string
	eventsRequested  []string
	endOn            map[string]bool
	index            *MemorySessionIndex
	subjectAttribute string
	description      string
	pollInterval     time.Duration
	maxEvents        int
	log              Logger
	pep              embeddedPEP
	addSubjects      bool
	// trackMu makes Track's and forget's index change, the check for the
	// person's other sessions and the queued Add or Remove Subject one
	// step, so a sign-in and a sign-out of the same person cannot leave
	// the queue's last word wrong.
	trackMu        sync.Mutex
	subjectCalls   []subjectCall
	subjectMu      sync.Mutex
	subjectError   string
	pepArmed       bool
	pepStream      string
	pepStreamSaved bool

	mu       sync.Mutex
	config   map[string]any
	stream   map[string]any
	keys     []map[string]any
	keysAt   time.Time
	ack      []string
	errs     map[string]map[string]string
	handlers map[string][]func(*SignalEvent) error

	sched    sync.Mutex
	running  bool
	timer    *time.Timer
	inflight *flight
	wg       sync.WaitGroup
}

// NewSignalsReceiver builds a receiver. It does not contact the transmitter until Start.
func NewSignalsReceiver(opt ReceiverOptions) (*SignalsReceiver, error) {
	if opt.OnEndSessions == nil {
		return nil, errCode("config", "onEndSessions is required")
	}
	if !strings.HasPrefix(opt.Transmitter, "http://") && !strings.HasPrefix(opt.Transmitter, "https://") {
		return nil, errCode("config", "transmitter must be an http(s) URL")
	}
	interval := opt.PollIntervalMS
	if interval <= 0 {
		interval = 5000
	}
	maxEvents := opt.MaxEvents
	if maxEvents <= 0 {
		maxEvents = 50
	}
	requested := opt.EventsRequested
	if requested == nil {
		requested = DefaultEventsRequested()
	}
	ending := opt.EndOn
	if ending == nil {
		ending = DefaultEndingEvents()
	}
	endOn := map[string]bool{}
	for _, item := range ending {
		endOn[item] = true
	}
	index := opt.SessionIndex
	if index == nil {
		index = NewMemorySessionIndex(0)
	}
	log := opt.Log
	if log == nil {
		log = printLogger{}
	}
	return &SignalsReceiver{
		transmitter:      strings.TrimRight(opt.Transmitter, "/"),
		onEnd:            opt.OnEndSessions,
		tls:              opt.TLS,
		headers:          opt.Headers,
		eventsRequested:  append([]string{}, requested...),
		endOn:            endOn,
		index:            index,
		subjectAttribute: opt.SubjectAttribute,
		description:      opt.Description,
		pollInterval:     time.Duration(interval) * time.Millisecond,
		maxEvents:        maxEvents,
		log:              log,
		addSubjects:      true,
		errs:             map[string]map[string]string{},
		handlers:         map[string][]func(*SignalEvent) error{},
	}, nil
}

// AddSubjectsSetting is what an ssf block's addSubjects says. Absent means on.
func AddSubjectsSetting(ssf map[string]any) (bool, error) {
	if ssf == nil {
		return true, nil
	}
	value, ok := ssf["addSubjects"]
	if !ok || value == nil {
		return true, nil
	}
	flag, isBool := value.(bool)
	if !isBool {
		return false, errCode("config", "ssf.addSubjects must be true or false")
	}
	return flag, nil
}

// SetAddSubjects chooses whether sign-in and sign-out send Add Subject and
// Remove Subject. On unless set false. Call it before Start and before the
// first Track; it is not safe to change while requests are served.
func (r *SignalsReceiver) SetAddSubjects(on bool) *SignalsReceiver {
	r.addSubjects = on
	return r
}

// Stream is a copy of the stream Start found or created, or nil before it.
func (r *SignalsReceiver) Stream() map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stream == nil {
		return nil
	}
	copied := make(map[string]any, len(r.stream))
	for key, value := range r.stream {
		copied[key] = value
	}
	return copied
}

// SessionIndex is the index Track writes.
func (r *SignalsReceiver) SessionIndex() *MemorySessionIndex { return r.index }

// SubjectError is the last Add or Remove Subject refusal. It is never fatal.
func (r *SignalsReceiver) SubjectError() string {
	r.subjectMu.Lock()
	defer r.subjectMu.Unlock()
	return r.subjectError
}

// EventsRequested is the event types this receiver asks its stream for.
func (r *SignalsReceiver) EventsRequested() []string {
	return append([]string{}, r.eventsRequested...)
}

// Track remembers a local session so a later event can end it.
func (r *SignalsReceiver) Track(localID string, login *SamlLogin, expiresAt *time.Time) {
	record := TrackedFrom(localID, login, r.subjectAttribute, expiresAt)
	r.trackMu.Lock()
	defer r.trackMu.Unlock()
	r.index.Add(record)
	if !r.addSubjects {
		return
	}
	for _, item := range subjectIdentifiers(record) {
		r.queueSubject(true, item.kind, item.value)
	}
}

// Untrack forgets a local session and, when it was the last one, removes the subject.
func (r *SignalsReceiver) Untrack(localID string) {
	r.forget(localID)
}

// On registers a handler for one event type, or "*" for every type.
func (r *SignalsReceiver) On(eventType string, handler func(*SignalEvent) error) *SignalsReceiver {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.handlers[eventType] = append(r.handlers[eventType], handler)
	return r
}

func (r *SignalsReceiver) call(method, rawURL string, body any, hasBody bool) (int, any, error) {
	headers := map[string]string{"accept": "application/json"}
	if r.headers != nil {
		for key, value := range r.headers() {
			headers[key] = value
		}
	}
	payload := ""
	if hasBody {
		headers["content-type"] = "application/json"
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, errCause("ssf", err.Error(), err)
		}
		payload = string(raw)
	}
	answer, err := send(rawURL, method, headers, payload, r.tls, "ssf")
	if err != nil {
		return 0, nil, err
	}
	var parsed any
	if answer.Body != "" {
		if err := json.Unmarshal([]byte(answer.Body), &parsed); err != nil {
			parsed = answer.Body
		}
	}
	return answer.Status, parsed, nil
}

func (r *SignalsReceiver) discover() (map[string]any, error) {
	url := r.transmitter + "/.well-known/ssf-configuration"
	status, parsed, err := r.call("GET", url, nil, false)
	if err != nil {
		return nil, err
	}
	config, _ := parsed.(map[string]any)
	if status != 200 || config == nil || stringOf(config["configuration_endpoint"]) == "" || stringOf(config["jwks_uri"]) == "" {
		return nil, errCode("ssf", fmt.Sprintf("%s answered %d without a usable transmitter configuration", url, status))
	}
	if supported, ok := config["delivery_methods_supported"].([]any); ok && len(supported) > 0 {
		found := false
		for _, item := range supported {
			if stringOf(item) == pollMethod {
				found = true
			}
		}
		if !found {
			return nil, errCode("ssf", "the transmitter does not offer poll delivery (RFC 8936)")
		}
	}
	return config, nil
}

func (r *SignalsReceiver) jwks(force bool) ([]map[string]any, error) {
	r.mu.Lock()
	if !force && len(r.keys) > 0 && time.Since(r.keysAt) < time.Hour {
		keys := r.keys
		r.mu.Unlock()
		return keys, nil
	}
	uri := stringOf(r.config["jwks_uri"])
	r.mu.Unlock()
	status, parsed, err := r.call("GET", uri, nil, false)
	if err != nil {
		return nil, err
	}
	obj, _ := parsed.(map[string]any)
	raw, _ := obj["keys"].([]any)
	if status != 200 || raw == nil {
		return nil, errCode("ssf", fmt.Sprintf("the transmitter's JWKS answered %d", status))
	}
	keys := make([]map[string]any, 0, len(raw))
	for _, item := range raw {
		if key, ok := item.(map[string]any); ok {
			keys = append(keys, key)
		}
	}
	r.mu.Lock()
	r.keys = keys
	r.keysAt = time.Now()
	r.mu.Unlock()
	return keys, nil
}

func (r *SignalsReceiver) ensureStream() (map[string]any, error) {
	endpoint := stringOf(r.config["configuration_endpoint"])
	status, parsed, err := r.call("GET", endpoint, nil, false)
	if err != nil {
		return nil, err
	}
	if status == 200 {
		var all []any
		switch typed := parsed.(type) {
		case []any:
			all = typed
		case map[string]any:
			if typed != nil {
				all = []any{typed}
			}
		}
		for _, item := range all {
			stream, ok := item.(map[string]any)
			if !ok || stringOf(stream["stream_id"]) == "" {
				continue
			}
			delivery, _ := stream["delivery"].(map[string]any)
			if stringOf(delivery["method"]) == pollMethod {
				return r.withRequestedEvents(stream, endpoint), nil
			}
		}
	} else if status != 404 {
		raw, _ := json.Marshal(parsed)
		text := string(raw)
		if len(text) > 300 {
			text = text[:300]
		}
		return nil, errCode("ssf", fmt.Sprintf("listing the streams at %s answered %d: %s", endpoint, status, text))
	}
	body := map[string]any{
		"delivery":         map[string]any{"method": pollMethod},
		"events_requested": r.eventsRequested,
	}
	if r.description != "" {
		body["description"] = r.description
	}
	createdStatus, createdParsed, err := r.call("POST", endpoint, body, true)
	if err != nil {
		return nil, err
	}
	stream, _ := createdParsed.(map[string]any)
	if (createdStatus != 200 && createdStatus != 201) || stream == nil || stringOf(stream["stream_id"]) == "" {
		raw, _ := json.Marshal(createdParsed)
		text := string(raw)
		if len(text) > 300 {
			text = text[:300]
		}
		return nil, errCode("ssf", fmt.Sprintf("creating a stream at %s answered %d: %s", endpoint, createdStatus, text))
	}
	return stream, nil
}

// Start discovers the transmitter, ensures one poll stream, and polls once before returning.
func (r *SignalsReceiver) Start() error {
	r.sched.Lock()
	if r.running {
		r.sched.Unlock()
		return nil
	}
	r.sched.Unlock()
	if err := r.armPep(); err != nil {
		return err
	}
	config, err := r.discover()
	if err != nil {
		return err
	}
	r.mu.Lock()
	r.config = config
	r.mu.Unlock()
	if _, err := r.jwks(true); err != nil {
		return err
	}
	stream, err := r.ensureStream()
	if err != nil {
		return err
	}
	r.mu.Lock()
	r.stream = stream
	r.mu.Unlock()
	r.reportStreamAtStart()
	delivery, _ := stream["delivery"].(map[string]any)
	if stringOf(delivery["endpoint_url"]) == "" {
		return errCode("ssf", "the stream has no poll endpoint_url")
	}
	r.sched.Lock()
	if r.running {
		r.sched.Unlock()
		return nil
	}
	r.running = true
	r.sched.Unlock()
	r.queueApplicationSubject()
	delivered, _ := stream["events_delivered"].([]any)
	r.log.Info(fmt.Sprintf("ssf: polling stream %s at %s, delivering %d event type(s)", stringOf(stream["stream_id"]), stringOf(delivery["endpoint_url"]), len(delivered)))
	r.iteration()
	return nil
}

// Stop cancels the next poll and waits until a poll already running has finished.
func (r *SignalsReceiver) Stop() {
	r.sched.Lock()
	r.running = false
	if r.timer != nil {
		r.timer.Stop()
		r.timer = nil
	}
	r.sched.Unlock()
	r.wg.Wait()
	r.setPepStream(pepStreamDown)
}

func (r *SignalsReceiver) iteration() {
	r.sched.Lock()
	if !r.running {
		r.sched.Unlock()
		return
	}
	r.wg.Add(1)
	r.sched.Unlock()
	defer r.wg.Done()
	delay := r.pollInterval
	if more, err := r.PollOnce(); err != nil {
		r.log.Warn("ssf: poll failed: " + err.Error())
		delay = r.pollInterval * 4
		if delay > 60*time.Second {
			delay = 60 * time.Second
		}
	} else if more {
		delay = 0
	}
	r.sched.Lock()
	defer r.sched.Unlock()
	if !r.running {
		return
	}
	r.timer = time.AfterFunc(delay, r.iteration)
}

// PollOnce fetches one batch. Concurrent callers share that single request.
func (r *SignalsReceiver) PollOnce() (bool, error) {
	r.sched.Lock()
	if r.inflight != nil {
		current := r.inflight
		r.sched.Unlock()
		<-current.done
		return current.result, current.err
	}
	current := &flight{done: make(chan struct{})}
	r.inflight = current
	r.sched.Unlock()
	result, err := r.pollNow()
	current.result = result
	current.err = err
	r.sched.Lock()
	r.inflight = nil
	close(current.done)
	r.sched.Unlock()
	return result, err
}

func (r *SignalsReceiver) pollNow() (bool, error) {
	r.sendSubjectCalls()
	r.mu.Lock()
	delivery, _ := r.stream["delivery"].(map[string]any)
	url := stringOf(delivery["endpoint_url"])
	ack := r.ack
	r.ack = nil
	setErrs := r.errs
	r.errs = map[string]map[string]string{}
	r.mu.Unlock()
	body := map[string]any{"maxEvents": r.maxEvents, "returnImmediately": true}
	if len(ack) > 0 {
		body["ack"] = ack
	}
	if len(setErrs) > 0 {
		body["setErrs"] = setErrs
	}
	status, parsed, err := r.call("POST", url, body, true)
	if err != nil || status != 200 {
		r.mu.Lock()
		r.ack = append(append([]string{}, ack...), r.ack...)
		merged := map[string]map[string]string{}
		for key, value := range setErrs {
			merged[key] = value
		}
		for key, value := range r.errs {
			merged[key] = value
		}
		r.errs = merged
		r.mu.Unlock()
		r.setPepStream(pepStreamDown)
		if err != nil {
			return false, err
		}
		raw, _ := json.Marshal(parsed)
		text := string(raw)
		if len(text) > 300 {
			text = text[:300]
		}
		return false, errCode("ssf", fmt.Sprintf("the poll answered %d: %s", status, text))
	}
	payload, _ := parsed.(map[string]any)
	sets, _ := payload["sets"].(map[string]any)
	for jti, token := range sets {
		if err := r.handle(jti, stringOf(token)); err != nil {
			description := err.Error()
			r.log.Warn("ssf: SET " + jti + " refused: " + description)
			kind := "invalid_request"
			if samlErr, ok := err.(*SamlError); ok && samlErr.Code == "signature" {
				kind = "invalid_key"
			}
			r.mu.Lock()
			r.errs[jti] = map[string]string{"err": kind, "description": description}
			r.mu.Unlock()
			continue
		}
		r.mu.Lock()
		r.ack = append(r.ack, jti)
		r.mu.Unlock()
	}
	more, _ := payload["moreAvailable"].(bool)
	if r.pepStreamSaved {
		r.setPepStream(r.pepStream)
	}
	return more, nil
}

func (r *SignalsReceiver) handle(jti, token string) error {
	keys, err := r.jwks(false)
	if err != nil {
		return err
	}
	header, payload, err := VerifyCompactJWS(token, keys)
	if err != nil {
		if samlErr, ok := err.(*SamlError); ok && (strings.Contains(samlErr.Message, "publishes no") || strings.Contains(samlErr.Message, "does not verify")) {
			keys, refreshErr := r.jwks(true)
			if refreshErr != nil {
				return err
			}
			header, payload, err = VerifyCompactJWS(token, keys)
		}
		if err != nil {
			return err
		}
	}
	if header["typ"] != nil && strings.ToLower(stringOf(header["typ"])) != "secevent+jwt" {
		return errCode("validation", "the SET's typ is "+stringOf(header["typ"]))
	}
	r.mu.Lock()
	issuer := stringOf(r.config["issuer"])
	want := r.stream["aud"]
	r.mu.Unlock()
	if stringOf(payload["iss"]) != issuer {
		return errCode("validation", fmt.Sprintf("the SET was issued by %s, not %s", stringOf(payload["iss"]), issuer))
	}
	var wanted []string
	switch typed := want.(type) {
	case []any:
		for _, item := range typed {
			wanted = append(wanted, stringOf(item))
		}
	case string:
		if typed != "" {
			wanted = []string{typed}
		}
	}
	var audience []string
	switch typed := payload["aud"].(type) {
	case []any:
		for _, item := range typed {
			audience = append(audience, stringOf(item))
		}
	case string:
		audience = []string{typed}
	case nil:
	default:
		audience = []string{fmt.Sprint(typed)}
	}
	if len(wanted) > 0 {
		match := false
		for _, item := range audience {
			for _, allowed := range wanted {
				if item == allowed {
					match = true
				}
			}
		}
		if !match {
			return errCode("validation", "the SET is for "+strings.Join(audience, ", ")+", not this stream")
		}
	}
	if payload["jti"] != nil && stringOf(payload["jti"]) != jti {
		return errCode("validation", "the SET's jti is not the one it was delivered under")
	}
	events, ok := payload["events"].(map[string]any)
	if !ok || len(events) == 0 {
		return errCode("validation", "the SET carries no events")
	}
	// A SET ends only sessions created by the time of its event: the
	// earlier of its iat and its arrival, and a minute of skew. A sign-in
	// after the event is not one it names.
	// The iat is used only when it is before the arrival, compared as a
	// number before any conversion, so an iat out of range cannot wrap.
	arrival := time.Now().UTC()
	cutoff := arrival.Add(revocationSkew)
	if at, ok := numberOf(payload["iat"]); ok && at > 0 && at < float64(arrival.Unix()) {
		cutoff = time.Unix(int64(at), 0).UTC().Add(revocationSkew)
	}
	for eventType, rawBody := range events {
		body, _ := rawBody.(map[string]any)
		var subjectSource any
		if payload["sub_id"] != nil {
			subjectSource = payload["sub_id"]
		} else if body != nil {
			subjectSource = body["subject"]
		}
		subject := SubjectOf(subjectSource, issuer)
		sessions := r.index.createdBy(r.sessionsFor(eventType, subject), cutoff)
		ends := r.endOn[eventType] && len(sessions) > 0
		var iat any
		switch typed := payload["iat"].(type) {
		case float64:
			iat = typed
		case int:
			iat = typed
		}
		var txn *string
		if text, ok := payload["txn"].(string); ok {
			txn = &text
		}
		payloadBody := body
		if payloadBody == nil {
			payloadBody = map[string]any{}
		}
		event := &SignalEvent{
			Type: eventType, Payload: payloadBody, Subject: subject, JTI: jti, Sessions: sessions, Ended: ends, Iat: iat, Txn: txn,
		}
		if ends {
			// The library's own removals come first, so a callback that
			// fails or panics cannot leave a session the event ended.
			// Each is taken only if it is still a session created by the
			// cut-off, checked under the index lock as it is taken.
			ended := make([]string, 0, len(sessions))
			for _, localID := range sessions {
				if r.forgetCreatedBy(localID, cutoff) {
					ended = append(ended, localID)
				}
			}
			sessions = ended
			event.Sessions = ended
			ends = len(ended) > 0
			event.Ended = ends
			if ends {
				r.callback("onEndSessions threw for "+eventType, jti, func() error {
					return r.onEnd(sessions, event)
				})
			}
		}
		r.mu.Lock()
		handlers := append(append([]func(*SignalEvent) error{}, r.handlers[eventType]...), r.handlers["*"]...)
		r.mu.Unlock()
		for _, handler := range handlers {
			r.callback("a handler for "+eventType+" threw", jti, func() error {
				return handler(event)
			})
		}
	}
	return nil
}

// revocationSkew is how long after an event's time a session may have been
// created and still be one the event ends.
const revocationSkew = 60 * time.Second

func numberOf(value any) (float64, bool) {
	switch typed := value.(type) {
	case float64:
		return typed, true
	case int:
		return float64(typed), true
	case int64:
		return float64(typed), true
	}
	return 0, false
}

// callback runs an application callback. An error or a panic is logged and
// the SET is still acknowledged: what the library itself had to do for the
// event is already done.
func (r *SignalsReceiver) callback(what, jti string, run func() error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			r.log.Error(fmt.Sprintf("ssf: %s, in a panic (SET %s is still acknowledged): %v", what, jti, recovered))
		}
	}()
	if err := run(); err != nil {
		r.log.Error(fmt.Sprintf("ssf: %s (SET %s is still acknowledged): %v", what, jti, err))
	}
}

func (r *SignalsReceiver) sessionsFor(eventType string, subject map[string]string) []string {
	if eventType == Event["verification"] || eventType == Event["stream_updated"] {
		return nil
	}
	// Only CAEP session-revoked is about one provider session. Every other
	// event is about the person, and ends all of their sessions even when
	// the subject also names one; the session is used for those only when
	// the subject names nothing else.
	if subject["idp_session"] != "" && eventType == Event["session_revoked"] {
		return r.index.ByIdPSession(subject["idp_session"])
	}
	if subject["idp_session"] != "" && subject["person"] == "" && subject["email"] == "" {
		// An account-wide event that names only a provider session ends
		// every session of the people whose sessions are filed under it,
		// plus the provider session's own (those with no owner).
		persons, emails := r.index.ownersOfIdPSession(subject["idp_session"])
		seen := map[string]bool{}
		var out []string
		add := func(ids []string) {
			for _, id := range ids {
				if !seen[id] {
					seen[id] = true
					out = append(out, id)
				}
			}
		}
		for _, person := range persons {
			add(r.index.ByPerson(person))
		}
		for _, email := range emails {
			add(r.index.ByEmail(email))
		}
		add(r.index.ByIdPSession(subject["idp_session"]))
		return out
	}
	if subject["person"] != "" {
		return r.index.ByPerson(subject["person"])
	}
	if subject["email"] != "" {
		return r.index.ByEmail(subject["email"])
	}
	return nil
}

// Verify asks the transmitter to deliver a verification event.
func (r *SignalsReceiver) Verify(state string) error {
	r.mu.Lock()
	endpoint := ""
	if r.config != nil {
		endpoint = stringOf(r.config["verification_endpoint"])
	}
	streamID := stringOf(r.stream["stream_id"])
	r.mu.Unlock()
	if endpoint == "" {
		return errCode("ssf", "the transmitter publishes no verification_endpoint")
	}
	body := map[string]any{"stream_id": streamID}
	if state != "" {
		body["state"] = state
	}
	status, _, err := r.call("POST", endpoint, body, true)
	if err != nil {
		return err
	}
	if status != 200 && status != 204 {
		return errCode("ssf", fmt.Sprintf("verification answered %d", status))
	}
	return nil
}

func (r *SignalsReceiver) armPep() error {
	if r.pepArmed || r.pep == nil {
		return nil
	}
	if r.tls != nil && r.tls.Key != "" && r.pep.sharesKey(r.tls.Key) {
		return errCode("config", "the receiver's TLS client key (ssf.clientKey, or the SP's "+
			"privateKey it falls back to) is pep.assertionKey; the PEP needs a key of its own")
	}
	if !r.pep.wantsEvents() {
		r.pep = nil
		r.pepArmed = true
		return nil
	}
	eventType := policiesChangedEvent
	found := false
	for _, item := range r.eventsRequested {
		if item == eventType {
			found = true
		}
	}
	if !found {
		r.eventsRequested = append(r.eventsRequested, eventType)
	}
	bound := r.pep
	r.On(eventType, func(event *SignalEvent) error {
		bound.onPolicyEvent(event.Payload)
		return nil
	})
	r.pepArmed = true
	return nil
}

func (r *SignalsReceiver) withRequestedEvents(found map[string]any, endpoint string) map[string]any {
	requested, ok := stringList(found["events_requested"])
	if !ok {
		requested, ok = stringList(found["events_delivered"])
	}
	if !ok {
		return found
	}
	var missing []string
	for _, event := range r.eventsRequested {
		have := false
		for _, item := range requested {
			if item == event {
				have = true
			}
		}
		if !have {
			missing = append(missing, event)
		}
	}
	if len(missing) == 0 {
		return found
	}
	streamID := stringOf(found["stream_id"])
	merged := append(append([]string{}, requested...), missing...)
	added := strings.Join(missing, ", ")
	status, parsed, err := r.call("PATCH", endpoint, map[string]any{
		"stream_id": streamID, "events_requested": merged,
	}, true)
	if err != nil {
		r.log.Error(fmt.Sprintf("ssf: adding %s to stream %s failed: %s", added, streamID, err.Error()))
		return found
	}
	body, _ := parsed.(map[string]any)
	if status == 200 && body != nil && stringOf(body["stream_id"]) == streamID {
		if _, present := body["delivery"]; !present {
			if delivery, present := found["delivery"]; present {
				body["delivery"] = delivery
			}
		}
		return body
	}
	r.log.Error(fmt.Sprintf("ssf: adding %s to stream %s answered %d: %s", added, streamID, status, clipText(parsed)))
	return found
}

func (r *SignalsReceiver) reportStreamAtStart() {
	r.mu.Lock()
	stream := r.stream
	r.mu.Unlock()
	if r.pep == nil || stream == nil {
		return
	}
	state := pepStreamRequested
	if present, carries := arrayCarriesPolicy(stream["events_delivered"]); present {
		state = streamState(carries)
	} else if present, carries := arrayCarriesPolicy(stream["events_requested"]); present {
		state = streamState(carries)
	}
	r.pepStream = state
	r.pepStreamSaved = true
	r.setPepStream(state)
}

func streamState(carries bool) string {
	if carries {
		return pepStreamRequested
	}
	return pepStreamExcluded
}

func arrayCarriesPolicy(value any) (bool, bool) {
	items, ok := value.([]any)
	if !ok {
		return false, false
	}
	for _, item := range items {
		if stringOf(item) == policiesChangedEvent {
			return true, true
		}
	}
	return true, false
}

func (r *SignalsReceiver) setPepStream(state string) {
	if r.pep == nil {
		return
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			r.log.Warn(fmt.Sprintf("ssf: the PEP was not told the stream is %s: %v", state, recovered))
		}
	}()
	r.pep.setEventStream(state)
}

func (r *SignalsReceiver) queueApplicationSubject() {
	if !r.addSubjects || r.pep == nil {
		return
	}
	application := r.pep.application()
	if application == "" {
		return
	}
	r.subjectMu.Lock()
	defer r.subjectMu.Unlock()
	r.subjectCalls = append([]subjectCall{{add: true, kind: "opaque", value: application}}, r.subjectCalls...)
}

func (r *SignalsReceiver) forget(localID string) {
	r.forgetCreatedBy(localID, time.Time{})
}

// forgetCreatedBy is forget for a session created at or before cutoff
// only (the zero time: any). It says whether a session held was removed:
// false when none was held, the one held was created after cutoff, or its
// slot did not open (it is removed, and is not reported as ended).
func (r *SignalsReceiver) forgetCreatedBy(localID string, cutoff time.Time) bool {
	r.trackMu.Lock()
	defer r.trackMu.Unlock()
	record, held, later := r.index.TakeCreatedBy(localID, cutoff)
	if !held || later {
		return false
	}
	if record == nil {
		// Held, but its slot did not open: removed, not one this event
		// is reported to have ended.
		return false
	}
	if !r.addSubjects {
		return true
	}
	for _, item := range subjectIdentifiers(*record) {
		var others []string
		if item.kind == "email" {
			others = r.index.ByEmail(item.value)
		} else {
			others = r.index.ByPerson(item.value)
		}
		if len(others) == 0 {
			r.queueSubject(false, item.kind, item.value)
		}
	}
	return true
}

func (r *SignalsReceiver) queueSubject(add bool, kind, value string) {
	r.subjectMu.Lock()
	defer r.subjectMu.Unlock()
	if len(r.subjectCalls) >= maxSubjectCalls {
		r.subjectCalls = r.subjectCalls[1:]
		r.log.Warn("ssf: too many Add/Remove Subject calls waiting for the transmitter; dropped the oldest")
	}
	r.subjectCalls = append(r.subjectCalls, subjectCall{add: add, kind: kind, value: value})
}

func (r *SignalsReceiver) sendSubjectCalls() {
	r.mu.Lock()
	streamID := ""
	if r.stream != nil {
		streamID = stringOf(r.stream["stream_id"])
	}
	addEndpoint := ""
	removeEndpoint := ""
	issuer := ""
	if r.config != nil {
		addEndpoint = stringOf(r.config["add_subject_endpoint"])
		removeEndpoint = stringOf(r.config["remove_subject_endpoint"])
		issuer = stringOf(r.config["issuer"])
	}
	r.mu.Unlock()
	if streamID == "" {
		return
	}
	r.subjectMu.Lock()
	calls := r.subjectCalls
	r.subjectCalls = nil
	r.subjectMu.Unlock()
	for _, call := range calls {
		endpoint := removeEndpoint
		what := "removing"
		if call.add {
			endpoint = addEndpoint
			what = "adding"
		}
		if endpoint == "" {
			continue
		}
		subject := map[string]any{"format": call.kind}
		switch call.kind {
		case "email":
			subject["email"] = call.value
		case "opaque":
			subject["id"] = call.value
		default:
			subject["iss"] = issuer
			subject["sub"] = call.value
		}
		body := map[string]any{"stream_id": streamID, "subject": subject}
		if call.add {
			body["verified"] = true
		}
		unexpected := true
		var line string
		status, parsed, err := r.call("POST", endpoint, body, true)
		if err != nil {
			line = fmt.Sprintf("ssf: %s an %s subject on stream %s failed: %s", what, call.kind, streamID, err.Error())
		} else if status == 200 || status == 204 {
			continue
		} else if status == 403 {
			unexpected = false
			line = fmt.Sprintf("ssf: %s an %s subject on stream %s was refused (403; the transmitter may know no active session for it yet); not retried",
				what, call.kind, streamID)
		} else {
			line = fmt.Sprintf("ssf: %s an %s subject on stream %s answered %d: %s", what, call.kind, streamID, status, clipText(parsed))
		}
		if unexpected {
			r.log.Error(line)
		} else {
			r.log.Warn(line)
		}
		r.subjectMu.Lock()
		r.subjectError = line
		r.subjectMu.Unlock()
	}
}

func subjectIdentifiers(record SessionRecord) []subjectCall {
	var out []subjectCall
	if record.Person != "" {
		out = append(out, subjectCall{kind: "iss_sub", value: record.Person})
	}
	if record.Email != "" {
		out = append(out, subjectCall{kind: "email", value: record.Email})
	}
	return out
}

func stringList(value any) ([]string, bool) {
	switch typed := value.(type) {
	case []string:
		return append([]string{}, typed...), true
	case []any:
		out := make([]string, 0, len(typed))
		for _, item := range typed {
			text, ok := item.(string)
			if !ok {
				return nil, false
			}
			out = append(out, text)
		}
		return out, true
	default:
		return nil, false
	}
}

func clipText(value any) string {
	raw, err := json.Marshal(value)
	text := fmt.Sprint(value)
	if err == nil {
		text = string(raw)
	}
	if len(text) > 300 {
		return text[:300]
	}
	return text
}

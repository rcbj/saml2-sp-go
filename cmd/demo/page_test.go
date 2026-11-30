// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rcbj/saml2-sp-go"
)

func TestProtectedPagesNeedSignIn(t *testing.T) {
	for _, path := range []string{"/attribute-protected", "/orders/42"} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(method, path, nil)
			route(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("%s %s: %d", method, path, rec.Code)
			}
			body := rec.Body.String()
			if !strings.Contains(body, "Sign in first") || !strings.Contains(body, `href="/login"`) {
				t.Fatalf("%s %s body: %s", method, path, body)
			}
			for _, link := range []string{`href="/"`, `href="/attribute-protected"`, `href="/orders/42"`} {
				if !strings.Contains(body, link) {
					t.Fatalf("%s %s nav missing %s", method, path, link)
				}
			}
		}
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/pep-status", nil)
	route(rec, req)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), `"signedIn":false`) {
		t.Fatalf("pep-status %d %s", rec.Code, rec.Body.String())
	}
}

func TestLiveStatusOmitsPepWithoutSection(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/live-status", nil)
	route(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatal(rec.Code)
	}
	if strings.Contains(rec.Body.String(), `"pep"`) {
		t.Fatalf("live-status named a pep: %s", rec.Body.String())
	}
}

func TestDisplayNamePrefersUsername(t *testing.T) {
	login := &saml.SamlLogin{
		NameID:     "nameid",
		Attributes: map[string][]string{"uid": {"from-uid"}, "username": {"from-username"}},
	}
	if displayName(login) != "from-username" {
		t.Fatal(displayName(login))
	}
	login.Attributes = map[string][]string{}
	if displayName(login) != "nameid" {
		t.Fatal(displayName(login))
	}
}

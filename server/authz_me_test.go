package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/sweetrpg/auth-api/auth0"
	"github.com/sweetrpg/auth-api/models"
	"github.com/sweetrpg/common.go/logging"
)

// stubCaller makes callerAccess answer from a table keyed by subject, recording the subject it
// was asked about.
func stubCaller(t *testing.T, access map[string]meAccess) *[]string {
	t.Helper()
	asked := &[]string{}
	orig := callerAccess
	callerAccess = func(_ context.Context, subject, _ string) ([]*models.UserRole, bool, error) {
		*asked = append(*asked, subject)
		a, ok := access[subject]
		if !ok {
			return nil, false, errors.New("unexpected subject")
		}
		return a.rows, a.denied, nil
	}
	t.Cleanup(func() { callerAccess = orig })
	return asked
}

type meAccess struct {
	rows   []*models.UserRole
	denied bool
}

func newMeRouter(t *testing.T) *gin.Engine {
	t.Helper()
	logging.Init()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	setupAuthzHandlers(r, auth0.NewJWKSCache(), auth0.Config{Domain: "test.auth0.dev", Audience: "test-audience"})
	return r
}

func getMe(r http.Handler, path, bearer string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if bearer != "" {
		withBearer(req, bearer)
	}
	return serve(r, req)
}

func TestAuthzMeReturnsTheCallersRoles(t *testing.T) {
	stubAdminAuth(t)
	stubCaller(t, map[string]meAccess{
		"auth0|user":  {},
		"auth0|admin": {rows: rows(models.RoleAdmin)},
	})
	cases := []struct {
		name, bearer, want string
	}{
		{"plain user", userBearer, `"roles":["user"]`},
		{"admin implies user", adminBearer, `"roles":["admin","user"]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := getMe(newMeRouter(t), "/authz/me", tc.bearer)

			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), tc.want) || !strings.Contains(rec.Body.String(), `"denied":false`) {
				t.Errorf("response = %d %s, want 200 with %s and denied false", rec.Code, rec.Body.String(), tc.want)
			}
		})
	}
}

func TestAuthzMeReportsADeniedAccount(t *testing.T) {
	stubAdminAuth(t)
	stubCaller(t, map[string]meAccess{"auth0|user": {denied: true}})

	rec := getMe(newMeRouter(t), "/authz/me", userBearer)

	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"denied":true`) {
		t.Errorf("response = %d %s, want 200 with denied true", rec.Code, rec.Body.String())
	}
}

func TestAuthzMeRefusesAMissingOrInvalidBearer(t *testing.T) {
	stubAdminAuth(t)
	stubCaller(t, nil)
	for name, bearer := range map[string]string{"no bearer": "", "bad bearer": "nonsense"} {
		t.Run(name, func(t *testing.T) {
			if rec := getMe(newMeRouter(t), "/authz/me", bearer); rec.Code != http.StatusUnauthorized {
				t.Errorf("status = %d, want 401", rec.Code)
			}
		})
	}
}

func TestAuthzMeIgnoresARequestedSubject(t *testing.T) {
	stubAdminAuth(t)
	asked := stubCaller(t, map[string]meAccess{"auth0|user": {}, "auth0|admin": {rows: rows(models.RoleAdmin)}})

	rec := getMe(newMeRouter(t), "/authz/me?subject=auth0|admin&sub=auth0|admin", userBearer)

	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"sub":"auth0|user"`) || !strings.Contains(rec.Body.String(), `"roles":["user"]`) {
		t.Errorf("response = %d %s, want the caller's own account", rec.Code, rec.Body.String())
	}
	if len(*asked) != 1 || (*asked)[0] != "auth0|user" {
		t.Errorf("looked up %v, want only auth0|user", *asked)
	}
}

func TestAuthzMeIsNotCachedAcrossUsers(t *testing.T) {
	stubAdminAuth(t)
	stubCaller(t, map[string]meAccess{"auth0|user": {}})

	rec := getMe(newMeRouter(t), "/authz/me", userBearer)

	if got := rec.Header().Get("Cache-Control"); !strings.Contains(got, "private") || !strings.Contains(got, "no-store") {
		t.Errorf("Cache-Control = %q, want private and no-store", got)
	}
}

func TestAuthzMeHidesALookupFailure(t *testing.T) {
	stubAdminAuth(t)
	stubCaller(t, nil)

	rec := getMe(newMeRouter(t), "/authz/me", userBearer)

	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "unexpected subject") {
		t.Errorf("response = %d %s, want 500 without the cause", rec.Code, rec.Body.String())
	}
}

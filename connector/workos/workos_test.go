package workos

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/connector"
)

const (
	testUser   = "user_1"
	testOrg    = "org_1"
	testAPIKey = "sk_test"
	callback   = "https://dex.example.com/callback"
)

var groupScope = connector.Scopes{Groups: true, OfflineAccess: true}

type object = map[string]any

// fakeWorkOS serves the AuthKit OIDC endpoints and the WorkOS API.
type fakeWorkOS struct {
	*httptest.Server
	signer jose.Signer

	orgID      string // org_id in issued access tokens, omitted when empty
	clientID   string // client_id in issued access tokens
	nonce      string // nonce in issued ID tokens
	name       string // name in userinfo; empty falls back to given/family name
	givenName  string
	familyName string

	failures   []int // statuses returned by the next membership requests
	retryAfter string
	requests   int // membership requests received
}

func newWorkOS(t *testing.T) *fakeWorkOS {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	jwk := jose.JSONWebKey{Key: key, KeyID: "key", Algorithm: "RS256", Use: "sig"}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jwk}, nil)
	require.NoError(t, err)

	mux := http.NewServeMux()
	f := &fakeWorkOS{Server: httptest.NewServer(mux), signer: signer, orgID: testOrg, clientID: "client", name: "Jane"}
	t.Cleanup(f.Close)

	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, object{
			"issuer":                                f.URL,
			"authorization_endpoint":                f.URL + "/oauth2/authorize",
			"token_endpoint":                        f.URL + "/oauth2/token",
			"jwks_uri":                              f.URL + "/oauth2/jwks",
			"userinfo_endpoint":                     f.URL + "/oauth2/userinfo",
			"id_token_signing_alg_values_supported": []string{"RS256"},

			"authorization_response_iss_parameter_supported": true,
		})
	})
	mux.HandleFunc("/oauth2/jwks", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk.Public()}})
	})
	mux.HandleFunc("/oauth2/userinfo", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, object{"sub": testUser, "name": f.name, "given_name": f.givenName, "family_name": f.familyName, "email": "Jane@example.com", "email_verified": true})
	})
	mux.HandleFunc("/oauth2/token", func(w http.ResponseWriter, r *http.Request) {
		resp := object{"access_token": f.accessToken(t), "token_type": "bearer", "refresh_token": "refresh"}
		// WorkOS may omit the ID token on refresh.
		if r.FormValue("grant_type") == "authorization_code" {
			if r.FormValue("code_verifier") == "" {
				t.Error("missing PKCE code_verifier")
			}
			resp["id_token"] = f.sign(t, object{"aud": "client", "sub": testUser, "nonce": f.nonce})
		}
		writeJSON(w, resp)
	})
	mux.HandleFunc(membershipsPath, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("user_id") != testUser || q.Get("organization_id") != f.orgID {
			t.Errorf("unexpected membership query %q", r.URL.RawQuery)
		}
		if r.Header.Get("Authorization") != "Bearer "+testAPIKey {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		f.requests++
		if len(f.failures) > 0 {
			status := f.failures[0]
			f.failures = f.failures[1:]
			w.Header().Set("Retry-After", f.retryAfter)
			http.Error(w, "try again", status)
			return
		}
		// Only om_1 is valid; the rest must be ignored even if returned.
		writeJSON(w, object{"data": []object{
			member("om_1", testUser, testOrg, "active"),
			member("om_inactive", testUser, testOrg, "inactive"),
			member("om_other_org", testUser, "org_2", "active"),
			member("om_other_user", "user_2", testOrg, "active"),
		}, "list_metadata": object{"after": nil}})
	})
	mux.HandleFunc(membershipsPath+"/om_1/groups", func(w http.ResponseWriter, r *http.Request) {
		if order := r.URL.Query().Get("order"); order != "desc" {
			t.Errorf("unexpected order %q", order)
		}
		if r.URL.Query().Get("after") == "" {
			writeJSON(w, object{
				"data":          []object{{"id": "group_1", "name": "Admins"}},
				"list_metadata": object{"after": "group_1"},
			})
			return
		}
		writeJSON(w, object{
			"data":          []object{{"id": "group_2", "name": "Developers"}},
			"list_metadata": object{"after": nil},
		})
	})
	return f
}

func (f *fakeWorkOS) sign(t *testing.T, claims object) string {
	claims["iss"] = f.URL
	claims["exp"] = time.Now().Add(time.Hour).Unix()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Error(err)
	}
	signed, err := f.signer.Sign(payload)
	if err != nil {
		t.Error(err)
		return ""
	}
	raw, _ := signed.CompactSerialize()
	return raw
}

func (f *fakeWorkOS) accessToken(t *testing.T) string {
	claims := object{"aud": "environment", "client_id": f.clientID, "sub": testUser}
	if f.orgID != "" {
		claims["org_id"] = f.orgID
	}
	return f.sign(t, claims)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func member(id, user, org, status string) object {
	return object{"id": id, "user_id": user, "organization_id": org, "status": status}
}

func (f *fakeWorkOS) open(t *testing.T, mutate func(*Config)) *workosConnector {
	t.Helper()
	c := &Config{
		Issuer: f.URL, ClientID: "client", ClientSecret: "secret", RedirectURI: callback,
		APIKey: testAPIKey, APIURL: f.URL + "/",
	}
	if mutate != nil {
		mutate(c)
	}
	conn, err := c.Open("workos", slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	return conn.(*workosConnector)
}

func (f *fakeWorkOS) login(t *testing.T, c *workosConnector, s connector.Scopes) (connector.Identity, error) {
	t.Helper()
	raw, connData, err := c.LoginURL(s, callback, "state")
	require.NoError(t, err)
	u, err := url.Parse(raw)
	require.NoError(t, err)
	f.nonce = u.Query().Get("nonce")
	require.NotEmpty(t, f.nonce)
	return c.HandleCallback(s, connData, f.callback())
}

func (f *fakeWorkOS) callback() *http.Request {
	q := url.Values{"code": {"code"}, "state": {"state"}, "iss": {f.URL}}
	return httptest.NewRequest(http.MethodGet, callback+"?"+q.Encode(), nil)
}

func TestLoginURL(t *testing.T) {
	f := newWorkOS(t)
	c := f.open(t, nil)

	raw, _, err := c.LoginURL(groupScope, callback, "state")
	require.NoError(t, err)
	u, err := url.Parse(raw)
	require.NoError(t, err)
	require.Equal(t, "openid profile email offline_access", u.Query().Get("scope"))
	require.Equal(t, "S256", u.Query().Get("code_challenge_method"))

	raw, _, err = c.LoginURL(connector.Scopes{}, callback, "state")
	require.NoError(t, err)
	require.NotContains(t, raw, "offline_access")

	custom := newWorkOS(t).open(t, func(c *Config) {
		c.Scopes = []string{"email", "openid", "profile", "email", "offline_access", " "}
		c.PromptType = "login"
	})
	raw, _, err = custom.LoginURL(groupScope, callback, "state")
	require.NoError(t, err)
	u, err = url.Parse(raw)
	require.NoError(t, err)
	require.Equal(t, "openid email profile offline_access", u.Query().Get("scope"))
	require.Equal(t, "login", u.Query().Get("prompt"))
}

func TestLoginAndRefresh(t *testing.T) {
	f := newWorkOS(t)
	c := f.open(t, nil)

	identity, err := f.login(t, c, groupScope)
	require.NoError(t, err)
	require.Equal(t, testUser, identity.UserID)
	require.Equal(t, "Jane", identity.Username)
	require.Equal(t, "Jane@example.com", identity.Email)
	require.True(t, identity.EmailVerified)
	require.Equal(t, []string{"group_1", "group_2"}, identity.Groups)

	identity.Groups = []string{"stale"}
	refreshed, err := c.Refresh(context.Background(), groupScope, identity)
	require.NoError(t, err)
	require.Equal(t, []string{"group_1", "group_2"}, refreshed.Groups)
}

func TestNameFallback(t *testing.T) {
	tests := []struct {
		name, givenName, familyName, want string
	}{
		{name: "Jane Doe", givenName: "Jane", familyName: "Doe", want: "Jane Doe"},
		{givenName: "Jane", familyName: "Doe", want: "Jane Doe"},
		{givenName: "Jane", want: "Jane"},
		{familyName: "Doe", want: "Doe"},
		{want: ""},
	}
	for _, tc := range tests {
		f := newWorkOS(t)
		f.name, f.givenName, f.familyName = tc.name, tc.givenName, tc.familyName
		identity, err := f.login(t, f.open(t, nil), groupScope)
		require.NoError(t, err)
		require.Equal(t, tc.want, identity.Username)
		require.Empty(t, identity.PreferredUsername)
	}
}

func TestGroups(t *testing.T) {
	f := newWorkOS(t)

	// Without useGroupsAsWhitelist, login requires membership in Groups and returns all user groups.
	identity, err := f.login(t, f.open(t, func(c *Config) {
		c.Groups = []string{"group_2", "group_3"}
	}), groupScope)
	require.NoError(t, err)
	require.Equal(t, []string{"group_1", "group_2"}, identity.Groups)

	// With useGroupsAsWhitelist, only the matching groups are returned.
	identity, err = f.login(t, f.open(t, func(c *Config) {
		c.Groups = []string{"group_2", "group_3"}
		c.UseGroupsAsWhitelist = true
	}), groupScope)
	require.NoError(t, err)
	require.Equal(t, []string{"group_2"}, identity.Groups)

	// With useGroupsAsWhitelist and no configured Groups, all user groups are still returned.
	identity, err = f.login(t, f.open(t, func(c *Config) {
		c.UseGroupsAsWhitelist = true
	}), groupScope)
	require.NoError(t, err)
	require.Equal(t, []string{"group_1", "group_2"}, identity.Groups)

	_, err = f.login(t, f.open(t, func(c *Config) { c.Groups = []string{"group_3"} }), groupScope)
	var groupsErr *connector.UserNotInRequiredGroupsError
	require.ErrorAs(t, err, &groupsErr)
}

func TestRequiredGroupsEnforcedWithoutGroupScope(t *testing.T) {
	f := newWorkOS(t)
	c := f.open(t, func(c *Config) { c.Groups = []string{"group_3"} })
	_, err := f.login(t, c, connector.Scopes{})
	var groupsErr *connector.UserNotInRequiredGroupsError
	require.ErrorAs(t, err, &groupsErr)
}

func TestNoOrganizationMeansNoGroups(t *testing.T) {
	f := newWorkOS(t)
	f.orgID = ""

	identity, err := f.login(t, f.open(t, nil), groupScope)
	require.NoError(t, err)
	require.Empty(t, identity.Groups)

	_, err = f.login(t, f.open(t, func(c *Config) { c.Groups = []string{"group_1"} }), groupScope)
	var groupsErr *connector.UserNotInRequiredGroupsError
	require.ErrorAs(t, err, &groupsErr)
}

func TestTokenIdentity(t *testing.T) {
	f := newWorkOS(t)
	c := f.open(t, nil)

	identity, err := c.TokenIdentity(context.Background(), tokenTypeAccessToken, f.accessToken(t))
	require.NoError(t, err)
	require.Equal(t, []string{"group_1", "group_2"}, identity.Groups)

	// Signed by a different key, so it must be rejected.
	_, err = c.TokenIdentity(context.Background(), tokenTypeAccessToken, newWorkOS(t).accessToken(t))
	require.ErrorContains(t, err, "failed to verify access token")

	_, err = c.TokenIdentity(context.Background(), "urn:ietf:params:oauth:token-type:id_token", "token")
	require.ErrorContains(t, err, "unsupported token type")
}

func TestAPIErrorFailsLogin(t *testing.T) {
	f := newWorkOS(t)
	c := f.open(t, func(c *Config) { c.APIKey = "sk_wrong" })
	_, err := f.login(t, c, groupScope)
	require.ErrorContains(t, err, "401")
	require.NotContains(t, err.Error(), "sk_wrong")
}

func TestCallbackRejectsWrongNonceAndIssuer(t *testing.T) {
	f := newWorkOS(t)
	c := f.open(t, nil)
	_, connData, err := c.LoginURL(groupScope, callback, "state")
	require.NoError(t, err)

	f.nonce = "replayed"
	_, err = c.HandleCallback(groupScope, connData, f.callback())
	require.ErrorContains(t, err, "nonce does not match")

	for _, query := range []string{"?code=code", "?code=code&iss=https://evil.example.com"} {
		_, err = c.HandleCallback(groupScope, connData, httptest.NewRequest(http.MethodGet, callback+query, nil))
		require.ErrorContains(t, err, "unexpected issuer")
	}
}

func TestTokenIdentityRejectsOtherClients(t *testing.T) {
	f := newWorkOS(t)
	f.clientID = "client_other"
	_, err := f.open(t, nil).TokenIdentity(context.Background(), tokenTypeAccessToken, f.accessToken(t))
	require.ErrorContains(t, err, "different client")
}

func TestTokenIdentityRejectsAgentTokens(t *testing.T) {
	f := newWorkOS(t)
	agentToken := f.sign(t, object{"aud": "environment", "client_id": f.clientID, "sub": testUser, "sub_profile": "ai_agent"})
	_, err := f.open(t, nil).TokenIdentity(context.Background(), tokenTypeAccessToken, agentToken)
	require.ErrorContains(t, err, "agent access tokens are not accepted")
}

func TestCallbackErrors(t *testing.T) {
	f := newWorkOS(t)
	c := f.open(t, nil)
	_, connData, err := c.LoginURL(groupScope, callback, "state")
	require.NoError(t, err)

	errReq := httptest.NewRequest(http.MethodGet, callback+"?iss="+url.QueryEscape(f.URL)+"&error=access_denied&error_description=cancelled", nil)
	_, err = c.HandleCallback(groupScope, connData, errReq)
	require.ErrorContains(t, err, "access_denied: cancelled")

	noCodeReq := httptest.NewRequest(http.MethodGet, callback+"?iss="+url.QueryEscape(f.URL), nil)
	_, err = c.HandleCallback(groupScope, connData, noCodeReq)
	require.ErrorContains(t, err, "missing authorization code")
}

func TestAPIRetries(t *testing.T) {
	tests := []struct {
		name         string
		failures     []int
		retryAfter   string
		wantRequests int
		wantErr      string
	}{
		{name: "recovers", failures: []int{429, 503}, wantRequests: 3},
		{name: "gives up", failures: []int{500, 500, 500, 500}, wantRequests: 3, wantErr: "500"},
		{name: "client error is not retried", failures: []int{403}, wantRequests: 1, wantErr: "403"},
		{name: "retry-after beyond the timeout", failures: []int{429}, retryAfter: "60", wantRequests: 1, wantErr: "429"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newWorkOS(t)
			f.failures, f.retryAfter = tc.failures, tc.retryAfter
			_, err := f.login(t, f.open(t, nil), groupScope)
			if tc.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.wantErr)
			}
			require.Equal(t, tc.wantRequests, f.requests)
		})
	}
}

func TestExternalSubjectFails(t *testing.T) {
	_, err := (&workosConnector{}).fetchGroups(context.Background(), "external-1", testOrg)
	require.ErrorContains(t, err, "not a WorkOS user ID")
}

func TestOpenValidatesConfig(t *testing.T) {
	valid := Config{
		Issuer: "https://example.authkit.app", ClientID: "client", ClientSecret: "secret",
		RedirectURI: callback, APIKey: testAPIKey,
	}
	tests := map[string]func(*Config){
		"issuer is required":       func(c *Config) { c.Issuer = "" },
		"clientID is required":     func(c *Config) { c.ClientID = "" },
		"clientSecret is required": func(c *Config) { c.ClientSecret = "" },
		"redirectURI is required":  func(c *Config) { c.RedirectURI = "" },
		"apiKey is required":       func(c *Config) { c.APIKey = "" },
		"must use https":           func(c *Config) { c.APIURL = "http://api.workos.com" },
		"invalid apiURL":           func(c *Config) { c.APIURL = "api.workos.com" },
	}
	for want, mutate := range tests {
		c := valid
		mutate(&c)
		_, err := c.Open("workos", slog.New(slog.DiscardHandler))
		require.ErrorContains(t, err, want)
	}
}

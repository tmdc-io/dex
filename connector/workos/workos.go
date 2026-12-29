// Package workos implements logging in through WorkOS AuthKit using OpenID
// Connect.
//
// WorkOS does not return its native groups in any token or in the userinfo
// response. The access token only names the organization the user logged in to
// (org_id), so the groups are read from the WorkOS API for that organization.
package workos

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/dexidp/dex/connector"
	groups_pkg "github.com/dexidp/dex/pkg/groups"
	"github.com/dexidp/dex/pkg/httpclient"
)

const (
	defaultAPIURL        = "https://api.workos.com"
	membershipsPath      = "/user_management/organization_memberships"
	pageSize             = "100"
	statusActive         = "active"
	tokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token"

	// A login waits for the group lookup, so bound it including retries.
	groupsTimeout = 20 * time.Second
	maxAttempts   = 3
	retryDelay    = 200 * time.Millisecond
)

// Config holds configuration options for WorkOS logins.
type Config struct {
	// Issuer is the AuthKit domain, e.g. https://example.authkit.app
	Issuer       string `json:"issuer"`
	ClientID     string `json:"clientID"`
	ClientSecret string `json:"clientSecret"`
	RedirectURI  string `json:"redirectURI"`

	// APIKey is the WorkOS secret API key (sk_...) used to read groups.
	APIKey string `json:"apiKey"`

	// Groups is a list of WorkOS group IDs (group_...). When set, only members
	// of at least one of them can log in. When UseGroupsAsWhitelist is true,
	// only the matching groups are returned; otherwise all of the user's groups
	// are returned.
	Groups               []string `json:"groups"`
	UseGroupsAsWhitelist bool     `json:"useGroupsAsWhitelist"`

	// Scopes defaults to "profile" and "email". "openid" is always included,
	// and "offline_access" is added automatically when the client requests a
	// refresh token.
	Scopes []string `json:"scopes"`

	PromptType string `json:"promptType"`

	// RootCAs are additional trusted certificates, e.g. of an egress proxy.
	RootCAs []string `json:"rootCAs"`

	// APIURL defaults to https://api.workos.com
	APIURL string `json:"apiURL"`
}

type workosConnector struct {
	provider             *oidc.Provider
	issuer               string
	requireIss           bool
	idTokenVerifier      *oidc.IDTokenVerifier
	accessTokenVerifier  *oidc.IDTokenVerifier
	httpClient           *http.Client
	logger               *slog.Logger
	clientID             string
	clientSecret         string
	redirectURI          string
	apiKey               string
	apiURL               string
	groups               []string
	useGroupsAsWhitelist bool
	scopes               []string
	promptType           string
}

var (
	_ connector.CallbackConnector      = (*workosConnector)(nil)
	_ connector.RefreshConnector       = (*workosConnector)(nil)
	_ connector.TokenIdentityConnector = (*workosConnector)(nil)
)

// connectorData is stored by Dex between logins and refreshes.
type connectorData struct {
	RefreshToken []byte
}

// loginData carries the PKCE verifier and nonce from LoginURL to HandleCallback.
type loginData struct {
	CodeVerifier string `json:"codeVerifier"`
	Nonce        string `json:"nonce"`
}

func (c *Config) validate() error {
	for _, f := range []struct{ name, value string }{
		{"issuer", c.Issuer},
		{"clientID", c.ClientID},
		{"clientSecret", c.ClientSecret},
		{"redirectURI", c.RedirectURI},
		{"apiKey", c.APIKey},
	} {
		if f.value == "" {
			return fmt.Errorf("workos: %s is required", f.name)
		}
	}
	return nil
}

// validateAPIURL keeps the API key from being sent in clear text. Plain HTTP is
// only accepted for loopback addresses.
func validateAPIURL(apiURL string) error {
	u, err := url.Parse(apiURL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("workos: invalid apiURL %q", apiURL)
	}
	if u.Scheme == "https" || (u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLoopback()) {
		return nil
	}
	return fmt.Errorf("workos: apiURL %q must use https", apiURL)
}

// Open returns a connector which can be used to log in users through WorkOS.
func (c *Config) Open(id string, logger *slog.Logger) (connector.Connector, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}

	apiURL := strings.TrimRight(c.APIURL, "/")
	if apiURL == "" {
		apiURL = defaultAPIURL
	}
	if err := validateAPIURL(apiURL); err != nil {
		return nil, err
	}

	httpClient, err := httpclient.NewHTTPClient(c.RootCAs, false)
	if err != nil {
		return nil, fmt.Errorf("workos: failed to create HTTP client: %v", err)
	}
	provider, err := oidc.NewProvider(oidc.ClientContext(context.Background(), httpClient), c.Issuer)
	if err != nil {
		return nil, fmt.Errorf("workos: failed to get provider: %v", err)
	}
	var metadata struct {
		IssParameterSupported bool `json:"authorization_response_iss_parameter_supported"`
	}
	if err := provider.Claims(&metadata); err != nil {
		return nil, fmt.Errorf("workos: failed to decode provider metadata: %v", err)
	}

	return &workosConnector{
		provider:        provider,
		issuer:          c.Issuer,
		requireIss:      metadata.IssParameterSupported,
		idTokenVerifier: provider.Verifier(&oidc.Config{ClientID: c.ClientID}),
		// The audience of an access token is the WorkOS environment, not this
		// client. Signature, issuer and expiry are still verified.
		accessTokenVerifier:  provider.Verifier(&oidc.Config{SkipClientIDCheck: true}),
		httpClient:           httpClient,
		logger:               logger.With(slog.Group("connector", "type", "workos", "id", id)),
		clientID:             c.ClientID,
		clientSecret:         c.ClientSecret,
		redirectURI:          c.RedirectURI,
		apiKey:               c.APIKey,
		apiURL:               apiURL,
		groups:               c.Groups,
		useGroupsAsWhitelist: c.UseGroupsAsWhitelist,
		scopes:               normalizeScopes(c.Scopes),
		promptType:           c.PromptType,
	}, nil
}

// normalizeScopes ensures "openid" is always first, defaults to "profile" and
// "email" when no scopes are configured, and removes empty or duplicate values.
func normalizeScopes(configured []string) []string {
	raw := configured
	if len(raw) == 0 {
		raw = []string{"profile", "email"}
	}
	scopes := make([]string, 0, len(raw)+1)
	seen := map[string]struct{}{oidc.ScopeOpenID: {}}
	scopes = append(scopes, oidc.ScopeOpenID)
	for _, s := range raw {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		scopes = append(scopes, s)
	}
	return scopes
}

func (c *workosConnector) oauth2Config(s connector.Scopes) *oauth2.Config {
	scopes := make([]string, 0, len(c.scopes)+1)
	scopes = append(scopes, c.scopes...)
	if s.OfflineAccess {
		hasOffline := false
		for _, sc := range scopes {
			if sc == oidc.ScopeOfflineAccess {
				hasOffline = true
				break
			}
		}
		if !hasOffline {
			scopes = append(scopes, oidc.ScopeOfflineAccess)
		}
	}
	return &oauth2.Config{
		ClientID:     c.clientID,
		ClientSecret: c.clientSecret,
		Endpoint:     c.provider.Endpoint(),
		Scopes:       scopes,
		RedirectURL:  c.redirectURI,
	}
}

func (c *workosConnector) LoginURL(s connector.Scopes, callbackURL, state string) (string, []byte, error) {
	if c.redirectURI != callbackURL {
		return "", nil, fmt.Errorf("expected callback URL %q did not match the URL in the config %q", callbackURL, c.redirectURI)
	}

	// GenerateVerifier returns 32 random bytes, which also suits the nonce.
	verifier, nonce := oauth2.GenerateVerifier(), oauth2.GenerateVerifier()
	connData, err := json.Marshal(loginData{CodeVerifier: verifier, Nonce: nonce})
	if err != nil {
		return "", nil, fmt.Errorf("workos: failed to encode login data: %v", err)
	}

	opts := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(verifier), oidc.Nonce(nonce)}
	if c.promptType != "" {
		opts = append(opts, oauth2.SetAuthURLParam("prompt", c.promptType))
	}
	return c.oauth2Config(s).AuthCodeURL(state, opts...), connData, nil
}

func (c *workosConnector) HandleCallback(s connector.Scopes, connData []byte, r *http.Request) (connector.Identity, error) {
	q := r.URL.Query()
	// RFC 9207: the response must come from the configured authorization server.
	if iss := q.Get("iss"); iss != c.issuer && (iss != "" || c.requireIss) {
		return connector.Identity{}, fmt.Errorf("workos: unexpected issuer %q in authorization response", iss)
	}
	if errType := q.Get("error"); errType != "" {
		return connector.Identity{}, fmt.Errorf("workos: %s: %s", errType, q.Get("error_description"))
	}
	code := q.Get("code")
	if code == "" {
		return connector.Identity{}, errors.New("workos: missing authorization code")
	}

	var data loginData
	if err := json.Unmarshal(connData, &data); err != nil || data.CodeVerifier == "" || data.Nonce == "" {
		return connector.Identity{}, errors.New("workos: invalid login data")
	}

	ctx := oidc.ClientContext(r.Context(), c.httpClient)
	token, err := c.oauth2Config(s).Exchange(ctx, code, oauth2.VerifierOption(data.CodeVerifier))
	if err != nil {
		return connector.Identity{}, fmt.Errorf("workos: failed to get token: %v", err)
	}

	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok {
		return connector.Identity{}, errors.New("workos: no id_token in token response")
	}
	idToken, err := c.idTokenVerifier.Verify(ctx, rawIDToken)
	if err != nil {
		return connector.Identity{}, fmt.Errorf("workos: failed to verify ID token: %v", err)
	}
	if idToken.Nonce != data.Nonce {
		return connector.Identity{}, errors.New("workos: ID token nonce does not match")
	}

	identity, err := c.identity(ctx, token, s.Groups)
	if err != nil {
		return connector.Identity{}, err
	}
	if idToken.Subject != identity.UserID {
		return connector.Identity{}, errors.New("workos: ID token and access token belong to different users")
	}
	return identity, nil
}

func (c *workosConnector) Refresh(ctx context.Context, s connector.Scopes, identity connector.Identity) (connector.Identity, error) {
	var data connectorData
	if err := json.Unmarshal(identity.ConnectorData, &data); err != nil {
		return identity, fmt.Errorf("workos: failed to decode connector data: %v", err)
	}
	if len(data.RefreshToken) == 0 {
		return identity, errors.New("workos: no upstream refresh token found")
	}

	ctx = oidc.ClientContext(ctx, c.httpClient)
	token, err := c.oauth2Config(s).TokenSource(ctx, &oauth2.Token{
		RefreshToken: string(data.RefreshToken),
		Expiry:       time.Now().Add(-time.Hour),
	}).Token()
	if err != nil {
		return identity, fmt.Errorf("workos: failed to refresh token: %v", err)
	}

	refreshed, err := c.identity(ctx, token, s.Groups)
	if err != nil {
		return identity, err
	}
	if refreshed.UserID != identity.UserID {
		return identity, errors.New("workos: refreshed token belongs to a different user")
	}
	return refreshed, nil
}

// TokenIdentity supports access tokens only: an ID token has no org_id, so the
// user's organization and groups cannot be determined from it.
//
// Every application of the WorkOS environment, including dynamically registered
// ones, gets tokens from the same issuer. Only tokens issued to this client are
// accepted, so that another application cannot trade its tokens for Dex tokens.
func (c *workosConnector) TokenIdentity(ctx context.Context, subjectTokenType, subjectToken string) (connector.Identity, error) {
	if subjectTokenType != tokenTypeAccessToken {
		return connector.Identity{}, fmt.Errorf("workos: unsupported token type for token exchange: %s", subjectTokenType)
	}
	ctx = oidc.ClientContext(ctx, c.httpClient)
	claims, err := c.verifyAccessToken(ctx, subjectToken)
	if err != nil {
		return connector.Identity{}, err
	}
	if claims.ClientID != c.clientID {
		return connector.Identity{}, fmt.Errorf("workos: access token was issued to a different client %q", claims.ClientID)
	}
	if claims.SubjectProfile == "ai_agent" {
		return connector.Identity{}, errors.New("workos: agent access tokens are not accepted")
	}
	return c.identity(ctx, &oauth2.Token{AccessToken: subjectToken}, true)
}

type accessTokenClaims struct {
	Subject        string `json:"sub"`
	ClientID       string `json:"client_id"`
	OrganizationID string `json:"org_id"`
	SubjectProfile string `json:"sub_profile"`
}

func (c *workosConnector) verifyAccessToken(ctx context.Context, raw string) (accessTokenClaims, error) {
	var claims accessTokenClaims
	token, err := c.accessTokenVerifier.Verify(ctx, raw)
	if err != nil {
		return claims, fmt.Errorf("workos: failed to verify access token: %v", err)
	}
	if err := token.Claims(&claims); err != nil {
		return claims, fmt.Errorf("workos: failed to decode access token claims: %v", err)
	}
	return claims, nil
}

// identity verifies the access token and builds the identity of its user.
func (c *workosConnector) identity(ctx context.Context, token *oauth2.Token, groupScope bool) (connector.Identity, error) {
	claims, err := c.verifyAccessToken(ctx, token.AccessToken)
	if err != nil {
		return connector.Identity{}, err
	}

	userInfo, err := c.provider.UserInfo(ctx, oauth2.StaticTokenSource(&oauth2.Token{
		AccessToken: token.AccessToken,
		TokenType:   "Bearer",
	}))
	if err != nil {
		return connector.Identity{}, fmt.Errorf("workos: failed to get userinfo: %v", err)
	}
	if userInfo.Subject == "" || userInfo.Subject != claims.Subject {
		return connector.Identity{}, errors.New("workos: userinfo and access token belong to different users")
	}
	var profile struct {
		Name       string `json:"name"`
		GivenName  string `json:"given_name"`
		FamilyName string `json:"family_name"`
	}
	if err := userInfo.Claims(&profile); err != nil {
		return connector.Identity{}, fmt.Errorf("workos: failed to decode userinfo: %v", err)
	}
	if userInfo.Email == "" {
		return connector.Identity{}, errors.New("workos: missing email claim")
	}

	// identity.Username is issued as the "name" claim. WorkOS only sends it
	// when the user has a name on their profile, so fall back to the given and
	// family names.
	name := strings.TrimSpace(profile.Name)
	if name == "" {
		name = strings.TrimSpace(strings.Join(
			[]string{strings.TrimSpace(profile.GivenName), strings.TrimSpace(profile.FamilyName)}, " "))
	}

	identity := connector.Identity{
		UserID:        userInfo.Subject,
		Username:      name,
		Email:         userInfo.Email,
		EmailVerified: userInfo.EmailVerified,
	}

	if groupScope || len(c.groups) > 0 {
		identity.Groups, err = c.getGroups(ctx, identity.UserID, claims.OrganizationID)
		if err != nil {
			return connector.Identity{}, fmt.Errorf("workos: get groups: %w", err)
		}
	}

	identity.ConnectorData, err = json.Marshal(connectorData{RefreshToken: []byte(token.RefreshToken)})
	if err != nil {
		return connector.Identity{}, fmt.Errorf("workos: failed to encode connector data: %v", err)
	}
	return identity, nil
}

// getGroups returns the user's group IDs in orgID, restricted to the configured
// groups if there are any.
func (c *workosConnector) getGroups(ctx context.Context, userID, orgID string) ([]string, error) {
	var userGroups []string
	if orgID == "" {
		// Never fall back to the groups of all the user's organizations.
		c.logger.WarnContext(ctx, "access token has no org_id, user has no groups", "user_id", userID)
	} else {
		var err error
		if userGroups, err = c.fetchGroups(ctx, userID, orgID); err != nil {
			return nil, err
		}
	}

	matching := groups_pkg.Filter(userGroups, c.groups)
	if len(c.groups) > 0 && len(matching) == 0 {
		return nil, &connector.UserNotInRequiredGroupsError{UserID: userID, Groups: c.groups}
	}
	if c.useGroupsAsWhitelist && len(c.groups) > 0 {
		return matching, nil
	}
	return userGroups, nil
}

type membership struct {
	ID             string `json:"id"`
	UserID         string `json:"user_id"`
	OrganizationID string `json:"organization_id"`
	Status         string `json:"status"`
}

type group struct {
	ID string `json:"id"`
}

type page[T any] struct {
	Data         []T `json:"data"`
	ListMetadata struct {
		After string `json:"after"`
	} `json:"list_metadata"`
}

// fetchGroups returns the IDs of every group of the user's active membership in orgID.
func (c *workosConnector) fetchGroups(ctx context.Context, userID, orgID string) ([]string, error) {
	// With Standalone Connect the subject is an external ID, which the API would
	// not match. Fail instead of reporting a user without groups.
	if !strings.HasPrefix(userID, "user_") {
		return nil, fmt.Errorf("subject %q is not a WorkOS user ID", userID)
	}

	ctx, cancel := context.WithTimeout(ctx, groupsTimeout)
	defer cancel()

	memberships, err := listAll[membership](ctx, c, membershipsPath, url.Values{
		"user_id":         {userID},
		"organization_id": {orgID},
	})
	if err != nil {
		return nil, err
	}

	var result []string
	for _, m := range memberships {
		// Groups grant access, so do not rely on the API filters alone.
		if m.UserID != userID || m.OrganizationID != orgID || m.Status != statusActive {
			continue
		}
		memberGroups, err := listAll[group](ctx, c, membershipsPath+"/"+url.PathEscape(m.ID)+"/groups", url.Values{})
		if err != nil {
			return nil, err
		}
		for _, g := range memberGroups {
			result = append(result, g.ID)
		}
	}
	return result, nil
}

// listAll follows the "after" cursor until the last page.
func listAll[T any](ctx context.Context, c *workosConnector, path string, query url.Values) ([]T, error) {
	query.Set("limit", pageSize)
	// The default order of some endpoints is "normal", where "after" returns
	// newer objects and following it would miss the remaining pages.
	query.Set("order", "desc")

	var all []T
	for {
		var p page[T]
		if err := c.get(ctx, path+"?"+query.Encode(), &p); err != nil {
			return nil, err
		}
		all = append(all, p.Data...)

		after := p.ListMetadata.After
		if after == "" {
			return all, nil
		}
		if after == query.Get("after") {
			return nil, fmt.Errorf("pagination cursor %q did not advance", after)
		}
		query.Set("after", after)
	}
}

// get reads a WorkOS API resource. Rate limits, server errors and network errors
// are retried, because the request is idempotent and a failure fails the login.
func (c *workosConnector) get(ctx context.Context, path string, out any) error {
	for attempt := 1; ; attempt++ {
		retryAfter, err := c.getOnce(ctx, path, out)
		if err == nil || retryAfter < 0 || attempt == maxAttempts {
			return err
		}

		delay := retryAfter
		if delay == 0 {
			delay = retryDelay << (attempt - 1)
			delay += rand.N(delay)
		}
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < delay {
			return err
		}
		c.logger.WarnContext(ctx, "retrying WorkOS API request", "attempt", attempt, "delay", delay, "err", err)
		select {
		case <-ctx.Done():
			return err
		case <-time.After(delay):
		}
	}
}

// getOnce sends a single request. On error the returned duration is negative if
// the request must not be retried, or the delay asked for by WorkOS, if any.
func (c *workosConnector) getOnce(ctx context.Context, path string, out any) (time.Duration, error) {
	const noRetry = -1

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.apiURL+path, nil)
	if err != nil {
		return noRetry, err
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		err := fmt.Errorf("WorkOS API returned %s: %s", resp.Status, strings.TrimSpace(string(body)))
		if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode < http.StatusInternalServerError {
			return noRetry, err
		}
		if seconds, convErr := strconv.Atoi(resp.Header.Get("Retry-After")); convErr == nil && seconds > 0 {
			return time.Duration(seconds) * time.Second, err
		}
		return 0, err
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return noRetry, fmt.Errorf("failed to decode WorkOS API response: %v", err)
	}
	return 0, nil
}

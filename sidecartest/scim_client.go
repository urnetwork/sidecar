// ScimClient: a company's identity provider as it drives a team's SCIM 2.0 routes (RFC 7643, RFC 7644; DESIGN §7.6;
// INTEGRATION.md 10.8 item 5). It sends what an IdP's connector sends, not what the server happens to read: the
// protocol's media type, schema URNs on every body, a filter lookup before a create, PATCH with the path filters
// connectors use for group membership, and a DELETE at the end of a life. A list is read page by page to its end, and
// one whose totals and pages disagree is ErrScimProtocol, as is an answer that is not SCIM.
//
// The bearer is the team's, as its admin copied it out of the console. SetBearer is the admin pasting a new one; a test
// that keeps the old client sees the old bearer refused. Calls lists every request with the answer's status, and never
// the bearer. Safe for concurrent use.

package sidecartest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
)

var (
	// The server refused a call: ScimError holds its status and words.
	ErrScimRefused = errors.New("scim client: the server refused")
	// An answer that is not the protocol's.
	ErrScimProtocol = errors.New("scim client: the answer is not SCIM")
)

const (
	scimContentType    = "application/scim+json"
	scimUserSchema     = "urn:ietf:params:scim:schemas:core:2.0:User"
	scimGroupSchema    = "urn:ietf:params:scim:schemas:core:2.0:Group"
	scimListSchema     = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	scimPatchSchema    = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	scimErrorSchema    = "urn:ietf:params:scim:api:messages:2.0:Error"
	scimProviderSchema = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
)

// A refusal as the server words it.
type ScimError struct {
	Status   int
	ScimType string
	Detail   string
}

func (self *ScimError) Error() string {
	return fmt.Sprintf("%v: %d %s %s", ErrScimRefused, self.Status, self.ScimType, self.Detail)
}

func (self *ScimError) Unwrap() error {
	return ErrScimRefused
}

// The refusal's HTTP status, 0 for an error that is no refusal.
func ScimStatusOf(err error) int {
	var refusal *ScimError
	if errors.As(err, &refusal) {
		return refusal.Status
	}
	return 0
}

type ScimClientSettings struct {
	// How many resources a page asks for.
	PageCount int
	// The most of an answer the client reads.
	AnswerMaxByteCount int64
}

func DefaultScimClientSettings() *ScimClientSettings {
	return &ScimClientSettings{PageCount: 50, AnswerMaxByteCount: 4 * 1024 * 1024}
}

type ScimClientArgs struct {
	// Reaches the api: a world's own client, or a party's.
	HttpClient *http.Client
	// The team's SCIM URL, https://<api host>/scim/v2/<network id>.
	Url    string
	Bearer string
	// nil: DefaultScimClientSettings.
	Settings *ScimClientSettings
}

type ScimEmail struct {
	Value     string `json:"value"`
	IsPrimary bool   `json:"primary,omitempty"`
	Type      string `json:"type,omitempty"`
}

type ScimUser struct {
	Schemas     []string     `json:"schemas,omitempty"`
	Id          string       `json:"id,omitempty"`
	ExternalId  string       `json:"externalId,omitempty"`
	UserName    string       `json:"userName"`
	DisplayName string       `json:"displayName,omitempty"`
	Emails      []*ScimEmail `json:"emails,omitempty"`
	IsActive    bool         `json:"active"`
}

type ScimMember struct {
	Value   string `json:"value"`
	Display string `json:"display,omitempty"`
}

type ScimGroup struct {
	Schemas     []string      `json:"schemas,omitempty"`
	Id          string        `json:"id,omitempty"`
	DisplayName string        `json:"displayName"`
	Members     []*ScimMember `json:"members,omitempty"`
}

// Whether userId is a member of the group.
func (self *ScimGroup) Has(userId string) bool {
	return slices.ContainsFunc(self.Members, func(member *ScimMember) bool { return member.Value == userId })
}

// One operation of a PATCH.
type ScimOperation struct {
	Op    string `json:"op"`
	Path  string `json:"path,omitempty"`
	Value any    `json:"value,omitempty"`
}

// What the server says it does.
type ScimProviderConfig struct {
	Schemas []string `json:"schemas"`
	Patch   struct {
		IsSupported bool `json:"supported"`
	} `json:"patch"`
	Filter struct {
		IsSupported bool `json:"supported"`
		MaxResults  int  `json:"maxResults"`
	} `json:"filter"`
	Bulk struct {
		IsSupported bool `json:"supported"`
	} `json:"bulk"`
}

// One request the client made.
type ScimCall struct {
	Method string
	Path   string
	// 0 when no answer came.
	Status int
}

type ScimClient struct {
	args     *ScimClientArgs
	settings *ScimClientSettings

	stateLock sync.Mutex
	bearer    string
	calls     []*ScimCall
}

func NewScimClient(args *ScimClientArgs) *ScimClient {
	settings := args.Settings
	if settings == nil {
		settings = DefaultScimClientSettings()
	}
	return &ScimClient{args: args, settings: settings, bearer: args.Bearer}
}

// The bearer from now on.
func (self *ScimClient) SetBearer(bearer string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.bearer = bearer
}

// Every request so far, in order.
func (self *ScimClient) Calls() []*ScimCall {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.calls)
}

func (self *ScimClient) ProviderConfig(ctx context.Context) (*ScimProviderConfig, error) {
	config := &ScimProviderConfig{}
	if err := self.Call(ctx, http.MethodGet, "/ServiceProviderConfig", nil, config); err != nil {
		return nil, err
	}
	if !slices.Contains(config.Schemas, scimProviderSchema) {
		return nil, fmt.Errorf("%w: a provider configuration of schemas %v", ErrScimProtocol, config.Schemas)
	}
	return config, nil
}

// The person a connector creates: their address as user name and primary email, active.
func NewScimUser(email string, displayName string, externalId string) *ScimUser {
	return &ScimUser{
		UserName:    email,
		DisplayName: displayName,
		ExternalId:  externalId,
		Emails:      []*ScimEmail{{Value: email, IsPrimary: true, Type: "work"}},
		IsActive:    true,
	}
}

func (self *ScimClient) CreateUser(ctx context.Context, user *ScimUser) (*ScimUser, error) {
	userCopy := *user
	userCopy.Schemas = []string{scimUserSchema}
	return self.user(ctx, http.MethodPost, "/Users", &userCopy)
}

func (self *ScimClient) User(ctx context.Context, userId string) (*ScimUser, error) {
	return self.user(ctx, http.MethodGet, "/Users/"+url.PathEscape(userId), nil)
}

// The user with userName, nil for none, as a connector looks before it creates.
func (self *ScimClient) FindUser(ctx context.Context, userName string) (*ScimUser, error) {
	users, err := scimList[ScimUser](ctx, self, "/Users", fmt.Sprintf("userName eq %q", userName))
	if err != nil || len(users) == 0 {
		return nil, err
	}
	if len(users) != 1 {
		return nil, fmt.Errorf("%w: %d users named %q", ErrScimProtocol, len(users), userName)
	}
	return users[0], nil
}

func (self *ScimClient) Users(ctx context.Context) ([]*ScimUser, error) {
	return scimList[ScimUser](ctx, self, "/Users", "")
}

// Switches a person on or off, by the PATCH a connector sends.
func (self *ScimClient) SetUserActive(ctx context.Context, userId string, isActive bool) (*ScimUser, error) {
	return self.user(ctx, http.MethodPatch, "/Users/"+url.PathEscape(userId), scimPatch(&ScimOperation{Op: "replace", Path: "active", Value: isActive}))
}

// Writes a person whole, by the PUT other connectors send.
func (self *ScimClient) ReplaceUser(ctx context.Context, user *ScimUser) (*ScimUser, error) {
	userCopy := *user
	userCopy.Schemas = []string{scimUserSchema}
	return self.user(ctx, http.MethodPut, "/Users/"+url.PathEscape(user.Id), &userCopy)
}

func (self *ScimClient) DeleteUser(ctx context.Context, userId string) error {
	return self.Call(ctx, http.MethodDelete, "/Users/"+url.PathEscape(userId), nil, nil)
}

func (self *ScimClient) user(ctx context.Context, method string, path string, body any) (*ScimUser, error) {
	user := &ScimUser{}
	if err := self.Call(ctx, method, path, body, user); err != nil {
		return nil, err
	}
	if user.Id == "" || !slices.Contains(user.Schemas, scimUserSchema) {
		return nil, fmt.Errorf("%w: a user with id %q and schemas %v", ErrScimProtocol, user.Id, user.Schemas)
	}
	return user, nil
}

func (self *ScimClient) CreateGroup(ctx context.Context, displayName string, userIds ...string) (*ScimGroup, error) {
	group := &ScimGroup{}
	body := &ScimGroup{Schemas: []string{scimGroupSchema}, DisplayName: displayName, Members: scimMembers(userIds)}
	if err := self.Call(ctx, http.MethodPost, "/Groups", body, group); err != nil {
		return nil, err
	}
	return group, scimCheckGroup(group)
}

func (self *ScimClient) Group(ctx context.Context, groupId string) (*ScimGroup, error) {
	group := &ScimGroup{}
	if err := self.Call(ctx, http.MethodGet, "/Groups/"+url.PathEscape(groupId), nil, group); err != nil {
		return nil, err
	}
	return group, scimCheckGroup(group)
}

func (self *ScimClient) FindGroup(ctx context.Context, displayName string) (*ScimGroup, error) {
	groups, err := scimList[ScimGroup](ctx, self, "/Groups", fmt.Sprintf("displayName eq %q", displayName))
	if err != nil || len(groups) == 0 {
		return nil, err
	}
	if len(groups) != 1 {
		return nil, fmt.Errorf("%w: %d groups named %q", ErrScimProtocol, len(groups), displayName)
	}
	return groups[0], nil
}

func (self *ScimClient) Groups(ctx context.Context) ([]*ScimGroup, error) {
	return scimList[ScimGroup](ctx, self, "/Groups", "")
}

func (self *ScimClient) AddMembers(ctx context.Context, groupId string, userIds ...string) error {
	return self.PatchGroup(ctx, groupId, &ScimOperation{Op: "add", Path: "members", Value: scimMembers(userIds)})
}

func (self *ScimClient) RemoveMember(ctx context.Context, groupId string, userId string) error {
	return self.PatchGroup(ctx, groupId, &ScimOperation{Op: "remove", Path: fmt.Sprintf("members[value eq %q]", userId)})
}

// Moves a person between groups as a directory does: out of the old one, then into the new.
func (self *ScimClient) MoveMember(ctx context.Context, userId string, fromGroupId string, toGroupId string) error {
	if err := self.RemoveMember(ctx, fromGroupId, userId); err != nil {
		return err
	}
	return self.AddMembers(ctx, toGroupId, userId)
}

func (self *ScimClient) RenameGroup(ctx context.Context, groupId string, displayName string) error {
	return self.PatchGroup(ctx, groupId, &ScimOperation{Op: "replace", Path: "displayName", Value: displayName})
}

// A PATCH of a group, which answers 204, or 200 with the group.
func (self *ScimClient) PatchGroup(ctx context.Context, groupId string, operations ...*ScimOperation) error {
	return self.Call(ctx, http.MethodPatch, "/Groups/"+url.PathEscape(groupId), scimPatch(operations...), nil)
}

func (self *ScimClient) DeleteGroup(ctx context.Context, groupId string) error {
	return self.Call(ctx, http.MethodDelete, "/Groups/"+url.PathEscape(groupId), nil, nil)
}

func scimCheckGroup(group *ScimGroup) error {
	if group.Id == "" || !slices.Contains(group.Schemas, scimGroupSchema) {
		return fmt.Errorf("%w: a group with id %q and schemas %v", ErrScimProtocol, group.Id, group.Schemas)
	}
	return nil
}

func scimMembers(userIds []string) []*ScimMember {
	members := make([]*ScimMember, 0, len(userIds))
	for _, userId := range userIds {
		members = append(members, &ScimMember{Value: userId})
	}
	return members
}

func scimPatch(operations ...*ScimOperation) any {
	return struct {
		Schemas    []string         `json:"schemas"`
		Operations []*ScimOperation `json:"Operations"`
	}{Schemas: []string{scimPatchSchema}, Operations: operations}
}

// Every resource at path that filter takes, page by page.
func scimList[T any](ctx context.Context, client *ScimClient, path string, filter string) ([]*T, error) {
	resources := []*T{}
	for {
		query := url.Values{"startIndex": {strconv.Itoa(len(resources) + 1)}, "count": {strconv.Itoa(client.settings.PageCount)}}
		if filter != "" {
			query.Set("filter", filter)
		}
		page := struct {
			Schemas      []string `json:"schemas"`
			TotalResults int      `json:"totalResults"`
			StartIndex   int      `json:"startIndex"`
			ItemsPerPage int      `json:"itemsPerPage"`
			Resources    []*T     `json:"Resources"`
		}{}
		if err := client.Call(ctx, http.MethodGet, path+"?"+query.Encode(), nil, &page); err != nil {
			return nil, err
		}
		resources = append(resources, page.Resources...)
		switch {
		case !slices.Contains(page.Schemas, scimListSchema) || page.ItemsPerPage != len(page.Resources) || page.TotalResults < len(resources):
			return nil, fmt.Errorf("%w: a page of %d, itemsPerPage %d, totalResults %d", ErrScimProtocol, len(page.Resources), page.ItemsPerPage, page.TotalResults)
		case len(resources) == page.TotalResults:
			return resources, nil
		case len(page.Resources) == 0:
			return nil, fmt.Errorf("%w: %d of %d resources, then an empty page", ErrScimProtocol, len(resources), page.TotalResults)
		}
	}
}

// One call of the protocol, for what the other methods do not spell: path is under the team's URL, body and answer
// may be nil. A refusal is a ScimError, and must itself be in the protocol's shape.
func (self *ScimClient) Call(ctx context.Context, method string, path string, body any, answer any) error {
	data := []byte{}
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return err
		}
		data = encoded
	}
	request, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(self.args.Url, "/")+path, bytes.NewReader(data))
	if err != nil {
		return err
	}
	call := &ScimCall{Method: method, Path: path}
	bearer := func() string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.calls = append(self.calls, call)
		return self.bearer
	}()
	request.Header.Set("Authorization", "Bearer "+bearer)
	request.Header.Set("Accept", scimContentType)
	if body != nil {
		request.Header.Set("Content-Type", scimContentType)
	}
	response, err := self.args.HttpClient.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		call.Status = response.StatusCode
	}()
	encoded, err := io.ReadAll(io.LimitReader(response.Body, self.settings.AnswerMaxByteCount+1))
	if err != nil {
		return err
	}
	if self.settings.AnswerMaxByteCount < int64(len(encoded)) {
		return fmt.Errorf("%w: an answer past %d bytes", ErrScimProtocol, self.settings.AnswerMaxByteCount)
	}
	mediaType, _, _ := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if 0 < len(encoded) && mediaType != scimContentType {
		return fmt.Errorf("%w: %s %s answered %d as %q", ErrScimProtocol, method, path, response.StatusCode, mediaType)
	}
	if response.StatusCode < 200 || 300 <= response.StatusCode {
		refusal := struct {
			Schemas  []string `json:"schemas"`
			Status   string   `json:"status"`
			ScimType string   `json:"scimType"`
			Detail   string   `json:"detail"`
		}{}
		if json.Unmarshal(encoded, &refusal) != nil || !slices.Contains(refusal.Schemas, scimErrorSchema) || refusal.Status != strconv.Itoa(response.StatusCode) {
			return fmt.Errorf("%w: a refusal %d in another shape", ErrScimProtocol, response.StatusCode)
		}
		return &ScimError{Status: response.StatusCode, ScimType: refusal.ScimType, Detail: refusal.Detail}
	}
	if answer == nil {
		return nil
	}
	if err := json.Unmarshal(encoded, answer); err != nil {
		return fmt.Errorf("%w: %w", ErrScimProtocol, err)
	}
	return nil
}

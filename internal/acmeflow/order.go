// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package acmeflow binds an ACME HTTP-01 order to one subscriber DNS name and
// publishes its token only through the subscriber's authenticated local socket.
package acmeflow

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/BorealCryptosystems/boreal-acme/internal/acme"
	ca "github.com/BorealCryptosystems/boreal-acme/internal/acmeclient"
	"github.com/BorealCryptosystems/boreal-acme/internal/control"
	"github.com/BorealCryptosystems/boreal-acme/internal/dnsidentity"
)

var ErrOrder = errors.New("MTC ACME order is invalid or incomplete")
var ErrOrderCreationUncertain = errors.New("ACME order creation has an uncertain outcome")
var ErrFinalizeUncertain = errors.New("ACME order finalization has an uncertain outcome")
var ErrChallengeActivationUncertain = errors.New("ACME challenge activation has an uncertain outcome; inspect the authorization before retry")
var ErrCertificatePending = errors.New("ACME certificate representation is pending")

const maxACMEURLBytes = 2048

type Flow struct {
	DirectoryURL         string
	AllowedOrigins       []string
	Domain               string
	ACME                 *ca.ACMEClient
	PreviousCertificate  *x509.Certificate
	ExpectedReplaces     string
	LastReplaces         string
	Control              control.Client
	MaxOrderBytes        int64
	ChallengeLifetime    time.Duration
	PollInterval         time.Duration
	OnOrder              func(string) error
	OnKnownOrder         func(string) error
	BeforeOrder          func(string, []byte) error
	BeforeFinalize       func(string, string, *x509.CertificateRequest) error
	AfterValid           func(string, *x509.CertificateRequest) error
	OnCertificatePending func(string, time.Duration) error
	Finalize             func(string, string, *x509.CertificateRequest) error
	ChallengeStatus      func(string, string, acme.Status) error
	BeforeChallenge      func(string, string, string, string) error
	ReconcileChallenge   func(context.Context, string) error
}

// CreateAndFinalize returns the exact order URL and its certificate URL. The
// ACME client must have a bounded network timeout, and ctx must have a deadline.
func (flow *Flow) CreateAndFinalize(ctx context.Context,
	csr *x509.CertificateRequest,
) (orderURL, certificateURL string, err error) {
	if ctx != nil && ctx.Err() != nil {
		return "", "", ctx.Err()
	}
	if err := flow.validateInputs(ctx, csr); err != nil {
		return "", "", err
	}
	directory, err := flow.ACME.GetDirectory()
	if err != nil || directory == nil ||
		!flow.approvedResource(directory.NewOrder) {
		return "", "", ErrOrder
	}
	flow.LastReplaces = ""
	if flow.PreviousCertificate != nil {
		flow.LastReplaces, err = renewalReplacement(flow.PreviousCertificate,
			directory.RenewalInfo)
		if err != nil {
			return "", "", ErrOrder
		}
	}
	request, err := newOrderPayload(flow.Domain, flow.LastReplaces)
	if err != nil {
		return "", "", err
	}
	order, err := flow.submitOrder(request, func([]byte) (*acme.Order, error) {
		return flow.ACME.NewGenericOrderContext(ctx,
			[]acme.Identifier{{Type: acme.DNS, Value: flow.Domain}},
			flow.LastReplaces)
	})
	if err != nil {
		return "", "", err
	}
	if order == nil {
		return "", "", ErrOrderCreationUncertain
	}
	orderURL, err = resolveACMEResourceApproved(flow.DirectoryURL, flow.AllowedOrigins,
		directory.NewOrder, order.ID)
	if err != nil {
		return "", "", ErrOrderCreationUncertain
	}
	if err := flow.acceptCreatedOrder(orderURL, order); err != nil {
		return orderURL, "", err
	}
	certificateURL, err = flow.ResumeAndFinalize(ctx, csr, orderURL)
	return orderURL, certificateURL, err
}

func (flow *Flow) acceptCreatedOrder(orderURL string, order *acme.Order) error {
	if flow == nil || flow.OnKnownOrder == nil || flow.OnOrder == nil ||
		!flow.approvedOrderURL(orderURL) {
		return ErrOrder
	}
	if err := flow.OnKnownOrder(orderURL); err != nil {
		return knownOrderError()
	}
	visible, err := normalizeOrderResourcesApproved(flow.DirectoryURL, flow.AllowedOrigins, orderURL, order)
	if visible == nil || err != nil ||
		visible.Replaces != flow.LastReplaces ||
		!validOrderIdentityApproved(visible, flow.Domain, flow.DirectoryURL, flow.AllowedOrigins) ||
		(visible.Status != acme.StatusPending && visible.Status != acme.StatusReady) {
		return knownOrderError()
	}
	flow.ExpectedReplaces = flow.LastReplaces
	if err := flow.OnOrder(orderURL); err != nil {
		return knownOrderError()
	}
	return nil
}

func knownOrderError() error {
	return ErrOrderCreationUncertain
}

func renewalReplacement(previous *x509.Certificate, advertised string) (string, error) {
	if previous == nil || advertised == "" {
		return "", nil
	}
	return acme.ARIIdentifier(previous)
}

func newOrderPayload(domain, replaces string) ([]byte, error) {
	if replaces != "" {
		if _, _, err := acme.ParseARIIdentifier(replaces); err != nil {
			return nil, ErrOrder
		}
	}
	return json.Marshal(struct {
		Identifiers []acme.Identifier `json:"identifiers"`
		Replaces    string            `json:"replaces,omitempty"`
	}{
		Identifiers: []acme.Identifier{{Type: acme.DNS, Value: domain}},
		Replaces:    replaces,
	})
}

// submitOrder requires durable local intent before any newOrder request. An
// error after this point never triggers a second automatic mutation.
func (flow *Flow) submitOrder(request []byte,
	create func([]byte) (*acme.Order, error),
) (*acme.Order, error) {
	if flow == nil || flow.BeforeOrder == nil || flow.OnKnownOrder == nil ||
		flow.OnOrder == nil ||
		create == nil {
		return nil, ErrOrder
	}
	if err := flow.BeforeOrder(flow.LastReplaces, request); err != nil {
		return nil, err
	}
	order, err := create(request)
	if err != nil {
		var uncertain *ca.ACMEOrderCreationUncertainError
		if errors.As(err, &uncertain) && uncertain != nil {
			if flow.approvedOrderURL(uncertain.OrderURL) {
				if saveErr := flow.OnKnownOrder(uncertain.OrderURL); saveErr != nil {
					return nil, errors.Join(ErrOrderCreationUncertain, saveErr)
				}
			}
			return nil, errors.Join(ErrOrderCreationUncertain, err)
		}
		if errors.Is(err, context.Canceled) {
			return nil, errors.Join(ErrOrderCreationUncertain, context.Canceled)
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, errors.Join(ErrOrderCreationUncertain, context.DeadlineExceeded)
		}
		return nil, ErrOrderCreationUncertain
	}
	return order, nil
}

func sameOrderURL(directory, endpoint string) bool {
	return sameDirectoryPath(directory, endpoint) && endpoint != directory
}

func (flow Flow) approvedResource(endpoint string) bool {
	return endpoint != flow.DirectoryURL &&
		ValidApprovedResourceURL(flow.DirectoryURL, flow.AllowedOrigins, endpoint)
}

func (flow Flow) approvedOrderURL(endpoint string) bool {
	return endpoint != flow.DirectoryURL && flow.approvedResource(endpoint)
}

type resumeAction uint8

const (
	resumeAuthorize resumeAction = iota + 1
	resumeFinalize
	resumeWaitValid
	resumeReadValid
)

func actionForOrderStatus(status acme.Status) (resumeAction, error) {
	switch status {
	case acme.StatusPending:
		return resumeAuthorize, nil
	case acme.StatusReady:
		return resumeFinalize, nil
	case acme.StatusProcessing:
		return resumeWaitValid, nil
	case acme.StatusValid:
		return resumeReadValid, nil
	default:
		return 0, ErrOrder
	}
}

// ResumeAndFinalize resumes the persisted order without creating another
// issuance. A ready order is finalized once; processing/valid are only read.
func (flow Flow) ResumeAndFinalize(ctx context.Context,
	csr *x509.CertificateRequest, orderURL string,
) (string, error) {
	if ctx != nil && ctx.Err() != nil {
		return "", ctx.Err()
	}
	if err := flow.validateInputs(ctx, csr); err != nil ||
		!flow.approvedOrderURL(orderURL) {
		return "", ErrOrder
	}
	visible, err := flow.ACME.FetchMTCOrderContext(ctx, orderURL, flow.MaxOrderBytes)
	if err != nil {
		return "", classifyReadError(err)
	}
	visible, err = normalizeOrderResourcesApproved(flow.DirectoryURL, flow.AllowedOrigins, orderURL, visible)
	if err != nil || !validOrderIdentityApproved(visible, flow.Domain,
		flow.DirectoryURL, flow.AllowedOrigins) || visible.Replaces != flow.ExpectedReplaces {
		return "", ErrOrder
	}
	if flow.ReconcileChallenge == nil ||
		flow.ReconcileChallenge(ctx, orderURL) != nil {
		return "", ErrChallengeActivationUncertain
	}
	action, err := actionForOrderStatus(visible.Status)
	if err != nil {
		return "", err
	}
	switch action {
	case resumeAuthorize:
		if err := flow.authorize(ctx, visible); err != nil {
			return "", err
		}
		visible, err = flow.waitOrder(ctx, orderURL, acme.StatusReady)
		if err != nil {
			return "", err
		}
		fallthrough
	case resumeFinalize:
		if !flow.approvedResource(visible.FinalizeURL) ||
			flow.BeforeFinalize == nil ||
			flow.BeforeFinalize(orderURL, visible.FinalizeURL, csr) != nil ||
			flow.finalize(ctx, orderURL, visible.FinalizeURL, csr) != nil {
			return "", ErrFinalizeUncertain
		}
		fallthrough
	case resumeWaitValid:
		visible, err = flow.waitOrder(ctx, orderURL, acme.StatusValid)
		if err != nil {
			return "", err
		}
	case resumeReadValid:
	default:
		return "", ErrOrder
	}
	if !flow.approvedResource(visible.CertificateURL) {
		return "", ErrOrder
	}
	if flow.AfterValid != nil && flow.AfterValid(orderURL, csr) != nil {
		return "", ErrFinalizeUncertain
	}
	return visible.CertificateURL, nil
}

func (flow Flow) finalize(ctx context.Context, orderURL, endpoint string,
	csr *x509.CertificateRequest,
) error {
	if flow.Finalize != nil {
		return flow.Finalize(orderURL, endpoint, csr)
	}
	_, err := flow.ACME.FinalizeGenericOrderContext(ctx, orderURL,
		endpoint, csr.Raw)
	return err
}

func (flow Flow) validateInputs(ctx context.Context,
	csr *x509.CertificateRequest,
) error {
	names, identityErr := dnsidentity.CSRNames(csr)
	if ctx == nil || ctx.Err() != nil || flow.ACME == nil ||
		flow.ACME.Key == nil || identityErr != nil || len(names) != 1 ||
		names[0] != flow.Domain || strings.Contains(flow.Domain, "*") ||
		flow.MaxOrderBytes <= 0 || flow.MaxOrderBytes > 1<<20 ||
		flow.ChallengeLifetime <= 0 || flow.ChallengeLifetime > 10*time.Minute ||
		flow.PollInterval <= 0 || flow.PollInterval > time.Minute {
		return ErrOrder
	}
	if _, ok := ctx.Deadline(); !ok || !ValidDirectoryURL(flow.DirectoryURL) {
		return ErrOrder
	}
	for _, origin := range flow.AllowedOrigins {
		if !ValidAdditionalOrigin(origin) {
			return ErrOrder
		}
	}
	return nil
}

func (flow Flow) authorize(ctx context.Context, order *acme.Order) error {
	if order == nil || len(order.AuthorizationURLs) > 100 ||
		flow.ChallengeStatus == nil || flow.BeforeChallenge == nil {
		return ErrOrder
	}
	seen := make(map[string]bool, len(order.AuthorizationURLs))
	for _, authzURL := range order.AuthorizationURLs {
		if !flow.approvedResource(authzURL) || seen[authzURL] {
			return ErrOrder
		}
		seen[authzURL] = true
		if err := flow.authorizeOne(ctx, order.ID, authzURL); err != nil {
			return err
		}
	}
	return nil
}

func (flow Flow) authorizeOne(ctx context.Context, orderURL, authzURL string) (result error) {
	authz, err := flow.ACME.GetGenericAuthorizationContext(ctx, authzURL)
	if err != nil || !validAuthorization(authz, flow.Domain) {
		return ErrOrder
	}
	if err := flow.ChallengeStatus(orderURL, authzURL, authz.Status); err != nil {
		return err
	}
	for _, challenge := range authz.Challenges {
		if challenge == nil {
			return ErrOrder
		}
		challenge.URL, err = resolveACMEResourceApproved(flow.DirectoryURL, flow.AllowedOrigins,
			authzURL, challenge.URL)
		if err != nil {
			return ErrOrder
		}
	}
	if authz.Status == acme.StatusValid {
		return nil
	}
	challenge, err := pendingHTTP01Approved(authz, flow.DirectoryURL, flow.AllowedOrigins)
	if err != nil {
		return err
	}
	authorization, err := acme.KeyAuthorization(challenge.Token,
		flow.ACME.Key)
	if err != nil || !strings.HasPrefix(authorization, challenge.Token+".") {
		return ErrOrder
	}
	thumbprint := strings.TrimPrefix(authorization, challenge.Token+".")
	putID, err := operationID()
	if err != nil {
		return err
	}
	response, err := flow.Control.Do(ctx, control.Request{
		Version: control.Version, OperationID: putID,
		Operation: "putChallenge", Domain: flow.Domain,
		Token: challenge.Token, Thumbprint: thumbprint,
		Authorization: authorization,
		Expires:       time.Now().Add(flow.ChallengeLifetime).UTC().Format(time.RFC3339),
	})
	removePublishedProof := true
	defer func() {
		if !removePublishedProof {
			return
		}
		deleteID, idErr := operationID()
		if idErr != nil {
			result = errors.Join(result, idErr)
			return
		}
		removed, deleteErr := flow.Control.Do(context.Background(),
			control.Request{
				Version: control.Version, OperationID: deleteID,
				Operation: "deleteChallenge", Domain: flow.Domain,
				Token: challenge.Token,
			})
		if deleteErr != nil || removed.Code != "ok" {
			result = errors.Join(result, ErrOrder)
		}
	}()
	if err != nil || response.Code != "ok" {
		return ErrOrder
	}
	if err := flow.BeforeChallenge(orderURL, authzURL,
		challenge.URL, challenge.Token); err != nil {
		return err
	}
	removePublishedProof = false
	if _, err := flow.ACME.ActivateGenericChallengeContext(ctx,
		challenge.URL); err != nil {
		return errors.Join(ErrChallengeActivationUncertain, err)
	}
	for {
		authz, err = flow.ACME.GetGenericAuthorizationContext(ctx, authzURL)
		if err != nil || !validAuthorization(authz, flow.Domain) {
			return ErrOrder
		}
		switch authz.Status {
		case acme.StatusValid:
			if err := flow.ChallengeStatus(orderURL, authzURL,
				authz.Status); err != nil {
				return err
			}
			removePublishedProof = true
			return nil
		case acme.StatusInvalid:
			removePublishedProof = true
			return ErrOrder
		case acme.StatusPending:
			if err := wait(ctx, flow.PollInterval); err != nil {
				return err
			}
		default:
			return ErrOrder
		}
	}
}

func (flow Flow) waitOrder(ctx context.Context, orderURL string,
	target acme.Status,
) (*acme.Order, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		order, err := flow.ACME.FetchMTCOrderContext(ctx, orderURL,
			flow.MaxOrderBytes)
		if err != nil {
			return nil, classifyReadError(err)
		}
		order, err = normalizeOrderResourcesApproved(flow.DirectoryURL, flow.AllowedOrigins, orderURL, order)
		if err != nil || !validOrderIdentityApproved(order, flow.Domain,
			flow.DirectoryURL, flow.AllowedOrigins) || order.Replaces != flow.ExpectedReplaces {
			return nil, ErrOrder
		}
		switch order.Status {
		case target:
			return order, nil
		case acme.StatusPending, acme.StatusReady, acme.StatusProcessing:
		default:
			return nil, ErrOrder
		}
		if err := wait(ctx, flow.PollInterval); err != nil {
			return nil, err
		}
	}
}

func validOrder(order *acme.Order, domain, directory string,
	status acme.Status,
) bool {
	return validOrderIdentity(order, domain, directory) &&
		order.Status == status
}

func normalizeOrderResources(directory, orderURL string,
	order *acme.Order,
) (*acme.Order, error) {
	return normalizeOrderResourcesApproved(directory, nil, orderURL, order)
}

func normalizeOrderResourcesApproved(directory string, allowedOrigins []string,
	orderURL string, order *acme.Order,
) (*acme.Order, error) {
	if order == nil || orderURL == directory ||
		!ValidApprovedResourceURL(directory, allowedOrigins, orderURL) {
		return nil, ErrOrder
	}
	if len(order.AuthorizationURLs) > 100 {
		return nil, ErrOrder
	}
	copyOrder := *order
	copyOrder.ID = orderURL
	copyOrder.AuthorizationURLs = make([]string, len(order.AuthorizationURLs))
	for index, reference := range order.AuthorizationURLs {
		resolved, err := resolveACMEResourceApproved(directory, allowedOrigins, orderURL, reference)
		if err != nil {
			return nil, err
		}
		copyOrder.AuthorizationURLs[index] = resolved
	}
	var err error
	copyOrder.FinalizeURL, err = resolveACMEResourceApproved(directory, allowedOrigins,
		orderURL, order.FinalizeURL)
	if err != nil {
		return nil, err
	}
	if copyOrder.FinalizeURL == directory {
		return nil, ErrOrder
	}
	if order.CertificateURL != "" {
		copyOrder.CertificateURL, err = resolveACMEResourceApproved(directory, allowedOrigins,
			orderURL, order.CertificateURL)
		if err != nil {
			return nil, err
		}
		if copyOrder.CertificateURL == directory {
			return nil, ErrOrder
		}
	}
	return &copyOrder, nil
}

func validOrderIdentity(order *acme.Order, domain, directory string) bool {
	return validOrderIdentityApproved(order, domain, directory, nil)
}

func validOrderIdentityApproved(order *acme.Order, domain, directory string,
	allowedOrigins []string,
) bool {
	if order == nil || len(order.Identifiers) != 1 ||
		order.Identifiers[0].Type != acme.DNS ||
		!dnsidentity.EqualResponseName(order.Identifiers[0].Value, domain) ||
		len(order.AuthorizationURLs) > 100 ||
		order.Status == acme.StatusPending &&
			(len(order.AuthorizationURLs) == 0 || order.ExpiresAt.IsZero()) ||
		!ValidApprovedResourceURL(directory, allowedOrigins, order.FinalizeURL) ||
		!order.ExpiresAt.IsZero() && !order.ExpiresAt.After(time.Now()) {
		return false
	}
	seen := make(map[string]bool, len(order.AuthorizationURLs))
	for _, endpoint := range order.AuthorizationURLs {
		if seen[endpoint] || !ValidApprovedResourceURL(directory,
			allowedOrigins, endpoint) {
			return false
		}
		seen[endpoint] = true
	}
	return true
}

func validAuthorization(authz *acme.Authorization, domain string) bool {
	return authz != nil && !authz.Wildcard &&
		authz.Identifier.Type == acme.DNS &&
		dnsidentity.EqualResponseName(authz.Identifier.Value, domain) &&
		(authz.ExpiresAt.IsZero() || authz.ExpiresAt.After(time.Now())) &&
		(authz.Status == acme.StatusPending ||
			authz.Status == acme.StatusValid ||
			authz.Status == acme.StatusInvalid)
}

func pendingHTTP01(authz *acme.Authorization,
	directory string,
) (*acme.Challenge, error) {
	return pendingHTTP01Approved(authz, directory, nil)
}

func pendingHTTP01Approved(authz *acme.Authorization,
	directory string, allowedOrigins []string,
) (*acme.Challenge, error) {
	if authz == nil || authz.Status != acme.StatusPending {
		return nil, ErrOrder
	}
	var selected *acme.Challenge
	for _, challenge := range authz.Challenges {
		if challenge == nil || challenge.Type != acme.HTTP01 {
			continue
		}
		if selected != nil || challenge.Status != acme.StatusPending ||
			challenge.URL == directory ||
			!ValidApprovedResourceURL(directory, allowedOrigins, challenge.URL) ||
			len(challenge.Token) < 22 || len(challenge.Token) > 128 {
			return nil, ErrOrder
		}
		decoded, err := base64.RawURLEncoding.DecodeString(challenge.Token)
		if err != nil || len(decoded) < 16 ||
			base64.RawURLEncoding.EncodeToString(decoded) != challenge.Token {
			return nil, ErrOrder
		}
		selected = challenge
	}
	if selected == nil {
		return nil, ErrOrder
	}
	return selected, nil
}

func sameDirectoryPath(directory, candidate string) bool {
	base, ok := parseExactACMEDirectoryURL(directory)
	if !ok {
		return false
	}
	endpoint, ok := parseExactACMEURL(candidate)
	return ok && sameACMEOrigin(base, endpoint)
}

// ValidApprovedResourceURL checks a persisted RFC resource before it can be
// used as a JWS key identifier or request target.
func ValidApprovedResourceURL(directory string, allowedOrigins []string,
	candidate string,
) bool {
	base, ok := parseExactACMEDirectoryURL(directory)
	if !ok || len(allowedOrigins) > 16 {
		return false
	}
	endpoint, ok := parseExactACMEURL(candidate)
	if !ok {
		return false
	}
	approved := sameACMEOrigin(base, endpoint)
	for _, value := range allowedOrigins {
		origin, valid := parseExactACMEDirectoryURL(value)
		if !valid || origin.RawQuery != "" || origin.ForceQuery ||
			origin.Path != "" && origin.Path != "/" {
			return false
		}
		if sameACMEOrigin(origin, endpoint) {
			approved = true
		}
	}
	return approved
}

// ValidAdditionalOrigin accepts only a complete exact HTTPS origin, so an
// invalid local policy is rejected before client construction or any network.
func ValidAdditionalOrigin(value string) bool {
	origin, valid := parseExactACMEDirectoryURL(value)
	return valid && origin.RawQuery == "" && !origin.ForceQuery &&
		(origin.Path == "" || origin.Path == "/")
}

func sameACMEOrigin(base, endpoint *url.URL) bool {
	return base != nil && endpoint != nil &&
		strings.EqualFold(base.Hostname(), endpoint.Hostname()) &&
		acmePort(base) == acmePort(endpoint)
}

func parseExactACMEURL(value string) (*url.URL, bool) {
	return parseExactHTTPSURL(value, true)
}

func parseExactACMEDirectoryURL(value string) (*url.URL, bool) {
	return parseExactHTTPSURL(value, false)
}

func parseExactHTTPSURL(value string, requirePath bool) (*url.URL, bool) {
	if len(value) == 0 || len(value) > maxACMEURLBytes ||
		strings.ContainsAny(value, "#\\") ||
		hasEncodedACMEAuthority(value) ||
		strings.IndexFunc(value, func(r rune) bool {
			return r <= ' ' || r >= 0x7f
		}) >= 0 {
		return nil, false
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Opaque != "" ||
		parsed.Host == "" || parsed.Hostname() == "" ||
		parsed.User != nil || requirePath && parsed.Path == "" ||
		parsed.RawFragment != "" || parsed.String() != value ||
		strings.HasSuffix(parsed.Host, ":") || acmePort(parsed) == 0 ||
		strings.IndexFunc(parsed.Host, unsafeDecodedHostRune) >= 0 ||
		strings.IndexFunc(parsed.Path, unsafeURLRune) >= 0 {
		return nil, false
	}
	query, err := url.QueryUnescape(parsed.RawQuery)
	if err != nil || strings.IndexFunc(query, unsafeURLRune) >= 0 {
		return nil, false
	}
	return parsed, true
}

func unsafeDecodedHostRune(value rune) bool {
	return value == '%' || value == '/' || value <= ' ' || value >= 0x7f
}

func hasEncodedACMEAuthority(value string) bool {
	authority := strings.TrimPrefix(value, "https://")
	if end := strings.IndexAny(authority, "/?"); end >= 0 {
		authority = authority[:end]
	}
	return strings.Contains(authority, "%")
}

func acmePort(value *url.URL) int {
	if value == nil {
		return 0
	}
	if value.Port() == "" {
		return 443
	}
	port, err := strconv.Atoi(value.Port())
	if err != nil || port < 1 || port > 65535 {
		return 0
	}
	return port
}

// resolveACMEResource resolves an RFC 3986 reference against the response
// URL, then checks the result before it can become a signed request target.
func resolveACMEResource(directory, responseURL, reference string) (string, error) {
	return resolveACMEResourceApproved(directory, nil, responseURL, reference)
}

func resolveACMEResourceApproved(directory string, allowedOrigins []string,
	responseURL, reference string,
) (string, error) {
	base, ok := parseExactACMEURL(responseURL)
	if responseURL == directory {
		base, ok = parseExactACMEDirectoryURL(responseURL)
	}
	_, validDirectory := parseExactACMEDirectoryURL(directory)
	if !ok || !validDirectory ||
		(responseURL != directory &&
			!ValidApprovedResourceURL(directory, allowedOrigins, responseURL)) ||
		len(reference) == 0 || len(reference) > maxACMEURLBytes ||
		strings.ContainsAny(reference, "#\\") {
		return "", ErrOrder
	}
	for _, r := range reference {
		if r <= ' ' || r >= 0x7f {
			return "", ErrOrder
		}
	}
	ref, err := url.Parse(reference)
	if err != nil || ref.User != nil || ref.Opaque != "" || ref.ForceQuery ||
		ref.RawFragment != "" || ref.String() != reference {
		return "", ErrOrder
	}
	query, err := url.QueryUnescape(ref.RawQuery)
	if err != nil || strings.IndexFunc(query, unsafeURLRune) >= 0 {
		return "", ErrOrder
	}
	if ref.IsAbs() {
		if _, ok := parseExactACMEURL(reference); !ok ||
			!ValidApprovedResourceURL(directory, allowedOrigins, reference) {
			return "", ErrOrder
		}
		return reference, nil
	}
	resolved := base.ResolveReference(ref).String()
	if !ValidApprovedResourceURL(directory, allowedOrigins, resolved) {
		return "", ErrOrder
	}
	return resolved, nil
}

func unsafeURLRune(value rune) bool {
	// Some intermediaries interpret a decoded backslash as a path separator.
	return value < ' ' || value == 0x7f || value == '\\'
}

// ValidDirectoryURL requires an exact HTTPS URL and approved origin syntax.
func ValidDirectoryURL(directory string) bool {
	_, ok := parseExactACMEDirectoryURL(directory)
	return ok
}

func operationID() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", fmt.Errorf("generate local operation ID: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(value[:]), nil
}

func wait(ctx context.Context, duration time.Duration) error {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package acmeclient

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"

	"errors"
	"fmt"
	"github.com/BorealCryptosystems/boreal-acme/internal/acme"
	acmeAPI "github.com/BorealCryptosystems/boreal-acme/internal/acme/api"
	"github.com/BorealCryptosystems/boreal-acme/internal/jose"
	mtccert "github.com/BorealCryptosystems/boreal-acme/internal/mtc/certificate"
)

// ACMEClient implements an HTTP client to an ACME API.
type ACMEClient struct {
	client         *http.Client
	dirLoc         string
	dir            *acmeAPI.Directory
	acc            *acme.Account
	Key            *jose.JSONWebKey
	kid            string
	allowedOrigins []string

	allowMissingAccountOrders bool
	accountOperationMu        sync.Mutex
	registrationState         genericRegistrationState
	genericInactive           atomic.Bool
}

// AccountURL returns the server-assigned URL of the selected account, or an
// empty string before account selection.
func (c *ACMEClient) AccountURL() string {
	if c == nil {
		return ""
	}
	c.accountOperationMu.Lock()
	defer c.accountOperationMu.Unlock()
	return c.kid
}

func validateACMEAccountPrivateKey(key *jose.JSONWebKey) error {
	if key == nil || !key.Valid() || key.IsPublic() {
		return errors.New("ACME account requires a valid private key")
	}
	switch key.Algorithm {
	case jose.ES256, jose.MLDSA44, jose.MLDSA65, jose.MLDSA87:
	default:
		return fmt.Errorf("unsupported ACME account algorithm %q", key.Algorithm)
	}
	_, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.SignatureAlgorithm(key.Algorithm),
		Key:       key.Key,
	}, nil)
	if err != nil {
		return fmt.Errorf("ACME account private key cannot sign: %w", err)
	}
	return nil
}

// RotateAccountKeyWithKeyContext requests a key rollover using the supplied
// key and the caller's deadline. A response can be lost after the server
// changes the key; callers must retain both keys until authenticated reads
// establish which one the account accepts.
func (c *ACMEClient) RotateAccountKeyWithKeyContext(ctx context.Context,
	newKey *jose.JSONWebKey,
) error {
	if err := validateACMERequestContext(ctx); err != nil {
		return keyChangeNotSent(err)
	}
	if c == nil {
		return keyChangeNotSent(errors.New("ACME account is not initialized for key rollover"))
	}
	if err := c.lockAccountOperationContext(ctx); err != nil {
		return keyChangeNotSent(err)
	}
	defer c.accountOperationMu.Unlock()
	if err := validateACMERequestContext(ctx); err != nil {
		return keyChangeNotSent(err)
	}
	if c == nil || c.Key == nil || c.kid == "" || c.dir == nil || c.dir.KeyChange == "" {
		return keyChangeNotSent(errors.New("ACME account is not initialized for key rollover"))
	}
	if err := c.validateResourceURL(c.dir.KeyChange); err != nil {
		return keyChangeNotSent(err)
	}
	if err := validateACMEAccountPrivateKey(newKey); err != nil {
		return keyChangeNotSent(err)
	}
	oldPublic := c.Key.Public()
	newPublic := newKey.Public()
	oldThumbprint, err := jose.Thumbprint(&oldPublic)
	if err != nil {
		return keyChangeNotSent(err)
	}
	newThumbprint, err := jose.Thumbprint(&newPublic)
	if err != nil || oldThumbprint == newThumbprint {
		return keyChangeNotSent(errors.New("ACME key-change candidate is invalid or unchanged"))
	}
	innerPayload, err := json.Marshal(struct {
		Account string          `json:"account"`
		OldKey  jose.JSONWebKey `json:"oldKey"`
	}{Account: c.kid, OldKey: oldPublic})
	if err != nil {
		return keyChangeNotSent(fmt.Errorf("error encoding key-change request: %w", err))
	}
	options := new(jose.SignerOptions)
	options.WithHeader("jwk", newPublic)
	options.WithHeader("url", c.dir.KeyChange)
	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.SignatureAlgorithm(newKey.Algorithm),
		Key:       newKey.Key,
	}, options)
	if err != nil {
		return keyChangeNotSent(fmt.Errorf("error creating new account signer: %w", err))
	}
	inner, err := signer.Sign(innerPayload)
	if err != nil {
		return keyChangeNotSent(fmt.Errorf("error signing key-change request: %w", err))
	}
	response, err := c.postWithAcceptContext(ctx, []byte(inner.FullSerialize()),
		c.dir.KeyChange, "", withKid(c))
	if err != nil {
		var uncertain *ACMEMutationOutcomeUncertainError
		if errors.As(err, &uncertain) {
			return err
		}
		return keyChangeNotSent(err)
	}
	defer response.Body.Close()
	if err := ctx.Err(); err != nil {
		return &ACMEMutationOutcomeUncertainError{cause: err}
	}
	if response.StatusCode >= 400 {
		return c.readACMEMutationProblemResponse(response)
	}
	locations := response.Header.Values("Location")
	if response.StatusCode != http.StatusOK || len(locations) > 1 ||
		(len(locations) == 1 && locations[0] != c.kid) {
		return &ACMEMutationOutcomeUncertainError{}
	}
	c.Key = newKey
	return nil
}

// GetDirectory returns the directory discovered at construction. Treat it as read-only.
func (c *ACMEClient) GetDirectory() (*acmeAPI.Directory, error) {
	return c.dir, nil
}

// GetNonceContext retrieves an ACME replay nonce using the caller's context.
func (c *ACMEClient) GetNonceContext(ctx context.Context) (string, error) {
	if err := validateACMERequestContext(ctx); err != nil {
		return "", err
	}
	if c == nil || c.dir == nil || c.client == nil {
		return "", errors.New("ACME directory is unavailable")
	}
	if err := c.validateResourceURL(c.dir.NewNonce); err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, "GET", c.dir.NewNonce, http.NoBody)
	if err != nil {
		return "", errors.New("invalid ACME nonce request")
	}
	req.Header.Set("User-Agent", "boreal-acme")

	resp, err := c.client.Do(req)
	if err != nil {
		return "", requestFailure(ctx, "ACME nonce request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return "", c.readGenericACMEProblem(resp)
	}
	if resp.StatusCode != http.StatusOK &&
		resp.StatusCode != http.StatusNoContent {
		return "", errors.New("unexpected ACME nonce status")
	}
	nonceValues := resp.Header.Values("Replay-Nonce")
	nonce := resp.Header.Get("Replay-Nonce")
	if len(nonceValues) != 1 || len(nonce) == 0 ||
		len(nonce) > maxGenericACMENonceBytes {
		return "", errors.New("ACME replay nonce size is invalid")
	}
	if _, err := base64.RawURLEncoding.DecodeString(nonce); err != nil {
		return "", errors.New("ACME replay nonce is not base64url")
	}
	return nonce, nil
}

type withHeaderOption func(so *jose.SignerOptions)

func withJWK(c *ACMEClient) withHeaderOption {
	return func(so *jose.SignerOptions) {
		so.WithHeader("jwk", c.Key.Public())
	}
}

func withKid(c *ACMEClient) withHeaderOption {
	return func(so *jose.SignerOptions) {
		so.WithHeader("kid", c.kid)
	}
}

// serialize serializes a json web signature and doesn't omit empty fields.
func serialize(obj *jose.JSONWebSignature) (string, error) {
	raw, err := obj.CompactSerialize()
	if err != nil {
		return "", fmt.Errorf("error serializing JWS: %w", err)
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return "", errors.New("invalid compact JWS")
	}
	msg := struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}{Protected: parts[0], Payload: parts[1], Signature: parts[2]}
	b, err := json.Marshal(msg)
	if err != nil {
		return "", fmt.Errorf("error marshaling jws message: %w", err)
	}
	return string(b), nil
}

func (c *ACMEClient) postWithAccept(payload []byte, url, accept string, headerOps ...withHeaderOption) (*http.Response, error) {
	return c.postWithAcceptContext(context.Background(), payload, url, accept, headerOps...)
}

func (c *ACMEClient) postWithAcceptContext(ctx context.Context, payload []byte, url, accept string, headerOps ...withHeaderOption) (*http.Response, error) {
	if err := validateACMERequestContext(ctx); err != nil {
		return nil, err
	}
	if c == nil {
		return nil, errors.New("ACME client is not initialized")
	}
	return c.postWithSignerContext(ctx, payload, url, accept, c.Key, headerOps...)
}

func (c *ACMEClient) postWithSignerContext(ctx context.Context, payload []byte,
	url, accept string, signingKey *jose.JSONWebKey,
	headerOps ...withHeaderOption,
) (*http.Response, error) {
	if err := validateACMERequestContext(ctx); err != nil {
		return nil, err
	}
	if c == nil {
		return nil, errors.New("ACME client is not initialized")
	}
	if signingKey == nil {
		return nil, errors.New("ACME signing key is missing")
	}
	if c.dir == nil || c.client == nil {
		return nil, errors.New("ACME client is not initialized")
	}
	if err := c.validateResourceURL(url); err != nil {
		return nil, err
	}
	if c.genericInactive.Load() &&
		!(url == c.kid && payload == nil) {
		return nil, errors.New("inactive ACME account cannot send a mutation")
	}
	nonce, err := c.GetNonceContext(ctx)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	so := new(jose.SignerOptions)
	so.WithHeader("nonce", nonce)
	so.WithHeader("url", url)
	for _, hop := range headerOps {
		hop(so)
	}
	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.SignatureAlgorithm(signingKey.Algorithm),
		Key:       signingKey.Key,
	}, so)
	if err != nil {
		return nil, fmt.Errorf("error creating JWS signer: %w", err)
	}
	signed, err := signer.Sign(payload)
	if err != nil {
		return nil, fmt.Errorf("error signing payload: %s", jose.TrimPrefix(err))
	}
	raw, err := serialize(signed)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", url, strings.NewReader(raw))
	if err != nil {
		return nil, errors.New("invalid ACME POST request")
	}
	req.Header.Set("Content-Type", "application/jose+json")
	req.Header.Set("User-Agent", "boreal-acme")
	if accept != "" {
		req.Header.Set("Accept", accept)
		req.Header.Set("Accept-Encoding", "identity")
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, &ACMEMutationOutcomeUncertainError{cause: err}
	}
	if resp.StatusCode >= http.StatusMultipleChoices &&
		resp.StatusCode < http.StatusBadRequest {
		_ = resp.Body.Close()
		return nil, &ACMEMutationOutcomeUncertainError{}
	}
	return resp, nil
}

func validateACMERequestContext(ctx context.Context) error {
	if ctx == nil {
		return errors.New("ACME request context is nil")
	}
	return ctx.Err()
}

func parseACMECertificatePEM(bodyBytes []byte) (*x509.Certificate, []*x509.Certificate, error) {
	var certs []*x509.Certificate

	block, rest := pem.Decode(bodyBytes)
	if block == nil {
		return nil, nil, errors.New("failed to parse any certificates from response")
	}
	for block != nil {
		if mtccert.HasMTCProofAlgorithm(block.Bytes) {
			return nil, nil, errors.New("MTC certificate requires an independent MTC trust policy")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("error parsing certificate pem response: %w", err)
		}
		certs = append(certs, cert)
		block, rest = pem.Decode(rest)
	}

	return certs[0], certs[1:], nil
}

// GetAccountOrders retrieves the bounded, paginated set of order URLs
// reported by the server for the selected account. The server may omit orders.
func (c *ACMEClient) GetAccountOrders() ([]string, error) {
	return c.GetAccountOrdersContext(context.Background())
}

// GetAccountOrdersContext applies one deadline to the complete paginated
// traversal, including every signed POST-as-GET and response read.
func (c *ACMEClient) GetAccountOrdersContext(ctx context.Context) ([]string, error) {
	if c == nil {
		return nil, errors.New("acme client not configured with account")
	}
	if err := c.lockAccountOperationContext(ctx); err != nil {
		return nil, err
	}
	defer c.accountOperationMu.Unlock()
	return c.getAccountOrdersPaginated(ctx)
}

func readACMEError(r io.ReadCloser) error {
	defer r.Close()
	b, err := readLimitedClientBody(r, 64<<10)
	if err != nil {
		return fmt.Errorf("error reading ACME problem response: %w", err)
	}
	ae := new(acme.Error)
	err = json.Unmarshal(b, &ae)
	if err != nil || ae.Type == "" {
		return errors.New("ACME server returned an invalid problem response")
	}
	return ae
}

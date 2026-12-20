// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/boreal-acme/internal/acmeflow"
	"github.com/BorealCryptosystems/boreal-acme/internal/dnsidentity"
)

type genericChallengeInstruction struct {
	Type        acme.ChallengeType `json:"type"`
	Status      acme.Status        `json:"status"`
	URL         string             `json:"url"`
	HTTPPath    string             `json:"httpPath,omitempty"`
	HTTPContent string             `json:"httpContent,omitempty"`
	DNSName     string             `json:"dnsName,omitempty"`
	DNSTXTValue string             `json:"dnsTXTValue,omitempty"`
}

type genericAuthzInstruction struct {
	AuthorizationURL string                        `json:"authorizationURL"`
	Identifier       acme.Identifier               `json:"identifier"`
	Wildcard         bool                          `json:"wildcard,omitempty"`
	Status           acme.Status                   `json:"status"`
	Challenges       []genericChallengeInstruction `json:"challenges,omitempty"`
}

func inspectGenericOrderAuthorizations(ctx context.Context,
	session *genericACMESession, order *acme.Order,
) ([]genericAuthzInstruction, error) {
	if order == nil || order.Status != acme.StatusPending ||
		len(order.AuthorizationURLs) > 100 {
		return nil, errGenericOrder
	}
	expected := make(map[string]bool, len(order.Identifiers))
	for _, identifier := range order.Identifiers {
		name, valid := dnsidentity.CanonicalResponseName(identifier.Value)
		if identifier.Type != acme.DNS || !valid || expected[name] {
			return nil, errGenericOrder
		}
		expected[name] = true
	}
	seenAuthorization := make(map[string]bool, len(order.AuthorizationURLs))
	instructions := make([]genericAuthzInstruction, 0, len(order.AuthorizationURLs))
	for _, endpoint := range order.AuthorizationURLs {
		authorization, err := session.client.GetGenericAuthorizationContext(ctx,
			endpoint)
		if err != nil || authorization == nil ||
			authorization.Identifier.Type != acme.DNS {
			return nil, errGenericOrder
		}
		boundName, valid := dnsidentity.CanonicalResponseName(
			authorization.Identifier.Value)
		if !valid || strings.HasPrefix(boundName, "*.") {
			return nil, errGenericOrder
		}
		if authorization.Wildcard {
			boundName = "*." + boundName
		}
		if !expected[boundName] || seenAuthorization[boundName] ||
			authorization.ID != endpoint {
			return nil, errGenericOrder
		}
		seenAuthorization[boundName] = true
		entry := genericAuthzInstruction{
			AuthorizationURL: endpoint,
			Identifier:       authorization.Identifier,
			Wildcard:         authorization.Wildcard,
			Status:           authorization.Status,
		}
		if authorization.Status == acme.StatusPending {
			for _, challenge := range authorization.Challenges {
				if challenge == nil || challenge.Status != acme.StatusPending ||
					(challenge.Type != acme.HTTP01 && challenge.Type != acme.DNS01) ||
					(authorization.Wildcard && challenge.Type != acme.DNS01) {
					continue
				}
				token, value, err := acmeflow.GenericChallengeProof(challenge,
					session.key)
				if err != nil {
					return nil, errGenericOrder
				}
				candidate := genericChallengeInstruction{
					Type:   challenge.Type,
					Status: challenge.Status,
					URL:    challenge.URL,
				}
				if challenge.Type == acme.HTTP01 {
					candidate.HTTPPath = "/.well-known/acme-challenge/" + token
					candidate.HTTPContent = value
				} else {
					candidate.DNSName = "_acme-challenge." +
						strings.TrimPrefix(boundName, "*.") + "."
					candidate.DNSTXTValue = value
				}
				entry.Challenges = append(entry.Challenges, candidate)
			}
		}
		instructions = append(instructions, entry)
	}
	return instructions, nil
}

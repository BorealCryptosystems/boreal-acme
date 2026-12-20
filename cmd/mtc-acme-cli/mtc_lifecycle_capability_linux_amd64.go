// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import acmeAPI "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"

func supportsBigfootMTCLifecycle(capability *acmeAPI.MTCLifecycleCapability,
	operation string,
) bool {
	if capability == nil || capability.Version != 1 ||
		len(capability.Operations) == 0 || len(capability.Operations) > 2 {
		return false
	}
	seen := make(map[string]bool, len(capability.Operations))
	for _, supported := range capability.Operations {
		if supported != "renew" && supported != "rekey" || seen[supported] {
			return false
		}
		seen[supported] = true
	}
	return seen[operation]
}

// SPDX-License-Identifier: MIT

package main

import (
	"maps"
	"slices"
)

// securityProfile is one {policy, mode} pair, usable by the client and the server.
type securityProfile struct {
	Policy string `json:"policy"`
	Mode   string `json:"mode"`
}

// securityProfiles are the profiles of the fixture the stack has. It also has the
// deprecated Basic128Rsa15 and Basic256, and the Aes policies in Sign mode: nothing
// exercises them, so they are not declared. It has no ECC policy.
var securityProfiles = []securityProfile{
	{"None", "None"},
	{"Basic256Sha256", "Sign"},
	{"Basic256Sha256", "SignAndEncrypt"},
	{"Aes128_Sha256_RsaOaep", "SignAndEncrypt"},
	{"Aes256_Sha256_RsaPss", "SignAndEncrypt"},
}

// capabilities is the document of docs/CAPABILITIES.md. It lists what this adapter
// does; README.md says what is left out and why.
func capabilities() map[string]any {
	return map[string]any{
		"schemaVersion":         contractVersion,
		"adapter":               map[string]any{"name": adapterName, "version": adapterVersion},
		"stack":                 map[string]any{"name": stackName, "version": stackVersion},
		"fixtureSchemaVersions": []string{"1.0"},
		"roles":                 []string{"client", "server"},
		"transports":            []string{"opc.tcp"},
		"encodings":             []string{"binary"},
		"clientOperations":      slices.Sorted(maps.Keys(commands)),
		"clientFeatures":        []string{"channel-lifetime", "deadband", "history-data", "reverse-listen", "structured-values", "transfer-recovery", "x509-user-token"},
		// Not percent-deadband: the server accepts one without looking at an EURange and
		// then reports every change.
		"serverFeatures": []string{"deadband", "history-events", "reverse-connect", "x509-user-token"},
		"pubsub": map[string]any{
			"supported": false, "reason": "awcullen/opcua has no PubSub", "transports": []string{}, "encodings": []string{}, "roles": []string{},
			"securityPolicies": []string{}, "sks": map[string]bool{"server": false, "pull": false, "push": false}, "informationModel": false, "codecOps": []string{},
		},
		"serverServices": []string{
			"GetEndpoints", "FindServers", "CreateSession", "ActivateSession", "CloseSession",
			"Browse", "BrowseNext", "TranslateBrowsePathsToNodeIds", "RegisterNodes", "UnregisterNodes",
			"Read", "Write", "HistoryRead", "Call",
			"CreateSubscription", "ModifySubscription", "SetPublishingMode", "DeleteSubscriptions", "Publish", "Republish",
			"CreateMonitoredItems", "ModifyMonitoredItems", "SetMonitoringMode", "SetTriggering", "DeleteMonitoredItems",
		},
		"securityProfiles": securityProfiles,
		"userTokenTypes":   []string{"Anonymous", "UserName", "X509"},
	}
}

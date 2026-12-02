// SPDX-License-Identifier: MIT

package main

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"slices"

	"github.com/otfabric/go-opcua/gds"
	"github.com/otfabric/go-opcua/gds/gdsserver"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// wellKnownRoles are the roles of Part 3 §4.9.2 and the SKS roles of Part 14 §8.8 a
// fixture user may have by BrowseName (§15). AuthenticatedUser goes with every user.
// go-opcua grants the Call of the PubSub and SKS Methods by the RolePermissions of
// namespace 0: AddConnection and RemoveConnection to ConfigureAdmin, AddSecurityGroup
// to SecurityKeyServerAdmin, SetSecurityKeys to SecurityKeyServerAdmin and
// SecurityKeyServerPush. Enable and Disable, which have none there, get those of
// AddConnection.
var wellKnownRoles = map[string]ua.WellKnownRole{
	"Observer": ua.RoleObserver, "Operator": ua.RoleOperator, "Engineer": ua.RoleEngineer,
	"Supervisor": ua.RoleSupervisor, "ConfigureAdmin": ua.RoleConfigureAdmin, "SecurityAdmin": ua.RoleSecurityAdmin,
	"SecurityKeyServerAdmin": ua.RoleSecurityKeyServerAdmin, "SecurityKeyServerPush": ua.RoleSecurityKeyServerPush,
	"SecurityKeyServerAccess": ua.RoleSecurityKeyServerAccess,
}

// hasGDSRole says that a fixture user administers a GDS, which is what makes this
// server one (§16.1).
func (fx *fixture) hasGDSRole() bool {
	for _, u := range fx.Users {
		if slices.Contains(u.Roles, "DiscoveryAdmin") || slices.Contains(u.Roles, "CertificateAuthorityAdmin") {
			return true
		}
	}
	return false
}

// roleMapper gives a fixture user the roles of its `roles`. The roles of a GDS only
// exist once it is attached, after the server options are read.
func roleMapper(fx *fixture, directory func() *gdsserver.GDS) server.RoleMapper {
	return func(token ua.IdentityToken) []*ua.NodeID {
		user, ok := token.(*ua.UserNameIdentityToken)
		if !ok {
			return server.DefaultRoleMapper(token)
		}
		roles := []*ua.NodeID{ua.RoleAuthenticatedUser.NodeID()}
		for _, u := range fx.Users {
			if u.Username != user.UserName {
				continue
			}
			for _, name := range u.Roles {
				if role, ok := wellKnownRoles[name]; ok {
					roles = append(roles, role.NodeID())
				}
				if g := directory(); g != nil && name == "DiscoveryAdmin" {
					roles = append(roles, g.DiscoveryAdminRole())
				}
				if g := directory(); g != nil && name == "CertificateAuthorityAdmin" {
					roles = append(roles, g.CertificateAuthorityAdminRole())
				}
			}
		}
		return roles
	}
}

// attachGDS makes the server the Global Discovery Server of §16.1: every request is
// approved at once, and nothing outlives the container.
func attachGDS(s *server.Server) (*gdsserver.GDS, error) {
	return gdsserver.Attach(s, gdsserver.Config{
		AutoApprove: true,
		CAName:      "opcua-interop otfabric CA",
		CertificateTypes: []*ua.NodeID{
			gds.RsaSha256ApplicationCertificateType, gds.EccNistP256ApplicationCertificateType,
		},
	})
}

// pushManagement is the ServerConfiguration of §15. Its application trust list is the
// one new channels are validated with: that of <pki-dir>. The other groups start with
// the same one, for the X.509 user tokens and the TLS clients.
func pushManagement(tl *ua.TrustListDataType) server.PushManagement {
	list := func() *ua.TrustListDataType { c := *tl; return &c }
	return server.PushManagement{TrustList: list(), UserTokenTrustList: list(), HTTPSTrustList: list()}
}

// readTrustList is the trust list of <pki-dir> (§13): the certificates of trusted/certs
// and issuers/certs, and the revocation lists of trusted/crl and issuers/crl. A
// certificate of a CA needs the current revocation list of that CA.
func readTrustList(pkiDir string) (*ua.TrustListDataType, error) {
	isCert := func(der []byte) bool { _, err := x509.ParseCertificate(der); return err == nil }
	isCRL := func(der []byte) bool { _, err := x509.ParseRevocationList(der); return err == nil }
	tl := &ua.TrustListDataType{SpecifiedLists: uint32(ua.TrustListMasksAll)}
	for _, l := range []struct {
		dir string
		ok  func([]byte) bool
		to  *[][]byte
	}{
		{"trusted/certs", isCert, &tl.TrustedCertificates},
		{"trusted/crl", isCRL, &tl.TrustedCrls},
		{"issuers/certs", isCert, &tl.IssuerCertificates},
		{"issuers/crl", isCRL, &tl.IssuerCrls},
	} {
		files, err := filepath.Glob(filepath.Join(pkiDir, filepath.FromSlash(l.dir), "*"))
		if err != nil {
			return nil, err
		}
		for _, file := range files {
			if info, err := os.Stat(file); err != nil || info.IsDir() {
				continue
			}
			der, err := readDER(file)
			if err != nil {
				return nil, err
			}
			if l.ok(der) {
				*l.to = append(*l.to, der)
			}
		}
	}
	return tl, nil
}

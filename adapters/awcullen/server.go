// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"crypto/subtle"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"time"

	"github.com/awcullen/opcua/server"
	"github.com/awcullen/opcua/ua"
)

// serverFlags are the flags of §11 this adapter has. Any other, such as --lds, is
// refused with exit 2.
type serverFlags struct {
	fixture, bindAddress, advertisedHost, endpointPath string
	readyFile, pkiDir, certificate, privateKey         string
	bindPort, advertisedPort                           int
	reverseConnect                                     repeated
}

func parseServerFlags(args []string) (*serverFlags, map[string]bool, error) {
	f := &serverFlags{}
	fs := flag.NewFlagSet("server", flag.ContinueOnError)
	fs.StringVar(&f.fixture, "fixture", "", "fixture file")
	fs.StringVar(&f.bindAddress, "bind-address", "0.0.0.0", "bind address: every interface, the stack has no other")
	fs.IntVar(&f.bindPort, "bind-port", 0, "bind port (default: from the fixture)")
	fs.StringVar(&f.advertisedHost, "advertised-host", "localhost", "host name in endpoint URLs")
	fs.IntVar(&f.advertisedPort, "advertised-port", 0, "port in endpoint URLs: the bind port, the stack has no other")
	fs.StringVar(&f.endpointPath, "endpoint-path", "", "URL path (default: from the fixture)")
	fs.StringVar(&f.readyFile, "ready-file", "/run/opcua-interop/ready", "readiness file")
	fs.StringVar(&f.pkiDir, "pki-dir", "/run/opcua-interop/pki", "PKI directory")
	fs.StringVar(&f.certificate, "certificate", "", "server certificate")
	fs.StringVar(&f.privateKey, "private-key", "", "server private key")
	eccDir := fs.String("ecc-dir", "", "ignored: the stack has no ECC policies")
	fs.Var(&f.reverseConnect, "reverse-connect", "dial this client and send ReverseHello, repeatable")
	interval := fs.Int64("reverse-connect-interval-ms", 1000, "ignored: the stack retries after 0.5 to 20 seconds")
	if err := fs.Parse(args); err != nil {
		return nil, nil, err
	}
	set := map[string]bool{}
	fs.Visit(func(fl *flag.Flag) { set[fl.Name] = true })
	switch {
	case fs.NArg() > 0:
		return nil, nil, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	case f.fixture == "":
		return nil, nil, errors.New("--fixture is required")
	case (f.certificate == "") != (f.privateKey == ""):
		return nil, nil, errors.New("--certificate and --private-key go together")
	case !slices.Contains([]string{"", "0.0.0.0", "::"}, f.bindAddress):
		return nil, nil, fmt.Errorf("--bind-address %s: the stack listens on every interface", f.bindAddress)
	}
	if *eccDir != "" {
		fmt.Fprintln(os.Stderr, "server: --ecc-dir is ignored: the stack has no ECC policies")
	}
	if set["reverse-connect-interval-ms"] {
		fmt.Fprintf(os.Stderr, "server: --reverse-connect-interval-ms %d is ignored: the stack retries after 0.5 s, doubling up to 20 s\n", *interval)
	}
	return f, set, nil
}

func runServer(args []string) int {
	f, set, err := parseServerFlags(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, "server:", err)
		return exitInput
	}
	// §10: the ready file of a previous run goes first, before the server starts.
	_ = os.Remove(f.readyFile)
	fx, err := loadFixture(f.fixture)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fixture:", err)
		return exitFixture
	}
	if f.bindPort == 0 {
		f.bindPort = fx.Endpoint.Port
	}
	if f.advertisedPort != 0 && f.advertisedPort != f.bindPort {
		fmt.Fprintf(os.Stderr, "server: --advertised-port %d: the stack advertises the port it listens on (%d)\n", f.advertisedPort, f.bindPort)
		return exitInput
	}
	if f.endpointPath == "" {
		f.endpointPath = fx.Endpoint.Path
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return serve(ctx, f, fx, set["ready-file"])
}

func (f *serverFlags) endpoint() string {
	return "opc.tcp://" + net.JoinHostPort(f.advertisedHost, strconv.Itoa(f.bindPort)) + f.endpointPath
}

// serve runs the server until ctx ends.
func serve(ctx context.Context, f *serverFlags, fx *fixture, readyRequired bool) int {
	dir, err := os.MkdirTemp("", "opcua-interop-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "server:", err)
		return exitInternal
	}
	defer func() { _ = os.RemoveAll(dir) }()
	s, space, err := newServer(f, fx, dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "server:", err)
		return exitInternal
	}
	if err := space.build(); err != nil {
		fmt.Fprintln(os.Stderr, "fixture:", err)
		return exitFixture
	}
	generators, stopGenerators := context.WithCancel(ctx)
	defer stopGenerators()
	if err := space.start(generators); err != nil {
		fmt.Fprintln(os.Stderr, "fixture:", err)
		return exitFixture
	}

	ended := make(chan error, 1)
	go func() { ended <- s.ListenAndServe() }()
	if err := waitListening(ctx, f.bindPort, ended); err != nil {
		fmt.Fprintln(os.Stderr, "server:", err)
		return exitInternal
	}
	ready := map[string]any{"ready": true, "adapter": adapterName, "fixture": fx.ID, "endpoint": f.endpoint()}
	if err := writeReady(f.readyFile, ready); err != nil {
		fmt.Fprintln(os.Stderr, "ready file:", err)
		if readyRequired {
			return exitInternal
		}
	} else {
		defer func() { _ = os.Remove(f.readyFile) }()
	}
	fmt.Fprintln(os.Stderr, "serving", f.endpoint(), "with", stackName, stackVersion)
	select {
	case err := <-ended:
		fmt.Fprintln(os.Stderr, "server ended:", err)
		return exitInternal
	case <-ctx.Done():
	}
	_ = s.Close()
	select {
	case <-ended:
	case <-time.After(5 * time.Second): // §11: stop within 10 seconds
		fmt.Fprintln(os.Stderr, "server: still closing connections")
	}
	return exitOK
}

// waitListening returns once the port accepts connections: ListenAndServe does not say.
func waitListening(ctx context.Context, port int, ended <-chan error) error {
	address := net.JoinHostPort("localhost", strconv.Itoa(port))
	for {
		select {
		case err := <-ended:
			return fmt.Errorf("listen on port %d: %w", port, err)
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
		if conn, err := net.DialTimeout("tcp", address, time.Second); err == nil {
			return conn.Close()
		}
	}
}

// everybody may do everything in the fixture: the stack gives Anonymous no Write and no
// Call by default. The AccessLevel of the nodes still counts.
var everybody = func() []ua.RolePermissionType {
	const all = ua.PermissionTypeBrowse | ua.PermissionTypeRead | ua.PermissionTypeWrite | ua.PermissionTypeCall |
		ua.PermissionTypeReadHistory | ua.PermissionTypeReceiveEvents
	return []ua.RolePermissionType{
		{RoleID: ua.ObjectIDWellKnownRoleAnonymous, Permissions: all},
		{RoleID: ua.ObjectIDWellKnownRoleAuthenticatedUser, Permissions: all},
	}
}()

// newServer creates the server; its files go to dir.
func newServer(f *serverFlags, fx *fixture, dir string) (*server.Server, *addressSpace, error) {
	hist := newHistorian()
	opts := []server.Option{
		server.WithSecurityPolicyNone(),
		server.WithAnonymousIdentity(),
		server.WithAuthenticateUserNameIdentityFunc(func(id ua.UserNameIdentity, _, _ string) error { return checkUser(fx, id) }),
		server.WithRolePermissions(everybody),
		server.WithHistorian(hist),
		server.WithShutdownCountdown(0),
		server.WithBuildInfo(ua.BuildInfo{ProductURI: fx.Server.ProductURI, ManufacturerName: "Converter Systems LLC", ProductName: stackName, SoftwareVersion: stackVersion, BuildNumber: adapterVersion}),
	}
	if len(f.reverseConnect) > 0 {
		opts = append(opts, server.WithClientURLs(f.reverseConnect...))
	}
	cert, key, err := selfSigned(fx.Server.ApplicationURI)
	if f.certificate == "" {
		opts = append(opts, server.WithSecurityPolicyURIs())
	} else {
		cert, key, err = readIdentity(f.certificate, f.privateKey)
		opts = append(opts, securityOptions(f, fx)...)
	}
	if err != nil {
		return nil, nil, err
	}
	certPath, keyPath, err := writeIdentity(dir, cert, key)
	if err != nil {
		return nil, nil, err
	}
	s, err := server.New(ua.ApplicationDescription{
		ApplicationURI: fx.Server.ApplicationURI, ProductURI: fx.Server.ProductURI, ApplicationName: english(fx.Server.ApplicationName),
		ApplicationType: ua.ApplicationTypeServer, DiscoveryURLs: []string{f.endpoint()},
	}, certPath, keyPath, f.endpoint(), opts...)
	if err != nil {
		return nil, nil, err
	}
	space := newAddressSpace(s, fx, hist)
	hist.isSubtype = space.nm.IsSubtype
	return s, space, nil
}

// checkUser returns StatusCodes only: the stack takes any other error for one.
func checkUser(fx *fixture, id ua.UserNameIdentity) error {
	for _, u := range fx.Users {
		if u.Username == id.UserName && subtle.ConstantTimeCompare([]byte(u.Password), []byte(id.Password)) == 1 {
			return nil
		}
	}
	return ua.BadUserAccessDenied
}

// securityOptions are the secure endpoints of the profiles of the fixture, the trust list
// of <pki-dir>, and X.509 users. The stack offers every policy in both modes, Sign and
// SignAndEncrypt, and does not validate the certificate of a user.
func securityOptions(f *serverFlags, fx *fixture) []server.Option {
	var uris []string
	for _, p := range fx.SecurityProfiles {
		uri := policyURIs[p.Policy]
		if p.Policy != "None" && slices.Contains(securityProfiles, securityProfile{p.Policy, p.Mode}) && !slices.Contains(uris, uri) {
			uris = append(uris, uri)
		}
	}
	trusted, issuers, rejected := filepath.Join(f.pkiDir, "trusted"), filepath.Join(f.pkiDir, "issuers"), filepath.Join(f.pkiDir, "rejected")
	return []server.Option{
		server.WithSecurityPolicyURIs(uris...),
		server.WithTrustedCertificatesPaths(filepath.Join(trusted, "certs"), filepath.Join(trusted, "crl")),
		server.WithIssuerCertificatesPaths(filepath.Join(issuers, "certs"), filepath.Join(issuers, "crl")),
		server.WithRejectedCertificatesPath(rejected),
		server.WithAuthenticateX509IdentityFunc(func(id ua.X509Identity, _, _ string) error {
			usages := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
			if err := validateChain([]byte(id.Certificate), usages, filepath.Join(trusted, "certs"), filepath.Join(issuers, "certs"), rejected); err != nil {
				fmt.Fprintln(os.Stderr, "user certificate refused:", err)
				return ua.BadIdentityTokenRejected
			}
			return nil
		}),
	}
}

// writeReady writes the readiness file by renaming a temporary file (§10).
func writeReady(path string, content map[string]any) error {
	b, err := json.Marshal(content)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path+".tmp", b, 0o644); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

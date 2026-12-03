// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/server"
)

// gdsServer runs the server with fixtures/gds, which makes it a GDS (§16.1), secured
// with a certificate whose trust list has the certificate of the client. It returns
// the URL and the flags of gds-admin on a SignAndEncrypt channel.
func gdsServer(t *testing.T) (string, []string) {
	t.Helper()
	dir := t.TempDir()
	clientCert, clientKey := testCertificate(t, filepath.Join(dir, "client"), "urn:opcua-interop:gds-pull:client")
	serverCert, serverKey := testCertificate(t, filepath.Join(dir, "server"), "urn:otfabric:opcua-interop:server")
	pki := filepath.Join(dir, "pki")
	if err := os.MkdirAll(filepath.Join(pki, "trusted", "certs"), 0o700); err != nil {
		t.Fatal(err)
	}
	der, err := os.ReadFile(filepath.Join(dir, "client", "cert.der"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pki, "trusted", "certs", "client.der"), der, 0o600); err != nil {
		t.Fatal(err)
	}
	fx, err := loadFixture(filepath.Join(filepath.Dir(filepath.Dir(fixturePath(t))), "gds", "fixture.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !fx.hasGDSRole() {
		t.Fatal("fixtures/gds makes no GDS")
	}
	port := freePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	f := &serverFlags{bindAddress: "127.0.0.1", bindPort: port, advertisedHost: "127.0.0.1",
		certificate: serverCert, privateKey: serverKey, pkiDir: pki}
	_, cleanup, code := startServer(ctx, f, fx)
	if code != exitOK {
		t.Fatalf("startServer: exit %d", code)
	}
	t.Cleanup(cleanup)
	admin := []string{"--security-policy", "Basic256Sha256", "--security-mode", "SignAndEncrypt",
		"--certificate", clientCert, "--private-key", clientKey,
		"--username", "gds-admin", "--password", "gds-admin-password"}
	return fmt.Sprintf("opc.tcp://127.0.0.1:%d/opcua-interop", port), admin
}

// The first request of an application is issued: since go-opcua v1.50.0 AutoApprove
// holds it, and the lab CertificateAuthority approves it. A second request of the same
// application, a renewal of an approved certificate, is issued as well.
func TestGDSIssuesTheFirstRequest(t *testing.T) {
	ep, admin := gdsServer(t)
	// Well below the 30 s default: the approval comes within gdsApproveInterval.
	finish := []string{"--finish-timeout-ms", "5000"}
	for _, kind := range []string{"csr", "new-key-pair"} {
		uri := "urn:opcua-interop:gds-pull:own-" + kind
		args := append(append([]string{"gds-pull", "--endpoint", ep, "--app-uri", uri, "--request", kind}, admin...), finish...)
		code, doc := client(t, append(args, "--revoke", "--unregister")...)
		r := first(t, doc)
		if code != exitOK || doc["success"] != true {
			t.Fatalf("%s: exit %d: %v", kind, code, doc)
		}
		if r["registered"] != true || r["certificate"] == "" || r["finishRequestStatus"].(map[string]any)["code"].(float64) != 0 {
			t.Errorf("%s: %v", kind, r)
		}
	}

	uri := "urn:opcua-interop:gds-pull:own-twice"
	args := append(append([]string{"gds-pull", "--endpoint", ep, "--app-uri", uri}, admin...), finish...)
	if code, doc := client(t, args...); code != exitOK {
		t.Fatalf("first request: exit %d: %v", code, doc)
	}
	code, doc := client(t, append(args, "--unregister")...)
	if code != exitOK || first(t, doc)["registered"] != false {
		t.Fatalf("second request: exit %d: %v", code, doc)
	}
}

// The approver stops when asked, also more than once, and after the GDS is closed.
func TestApproverStops(t *testing.T) {
	s, err := server.New(server.ListenOn("127.0.0.1:0"), server.EndPoint("127.0.0.1", 0), server.InsecureNoSecurity())
	if err != nil {
		t.Fatal(err)
	}
	g, err := attachGDS(s)
	if err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	stop := approveEveryRequest(g, time.Millisecond, &log)
	time.Sleep(5 * time.Millisecond)
	stop()
	stop()
	stop = approveEveryRequest(g, time.Millisecond, &log)
	g.Close()
	time.Sleep(5 * time.Millisecond)
	stop()
	if log.Len() != 0 {
		t.Errorf("log without requests: %q", log.String())
	}
}

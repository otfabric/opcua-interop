// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/ua"
)

// The privileged user that scripts/pubsub-smoke.sh adds to the baseline fixture of an
// own server (pubsub_admin), and the application of the client certificate it calls
// SetSecurityKeys with (open62541-client of the test PKI).
const (
	pubsubAdmin         = "pubsub-admin"
	pubsubAdminPassword = "pubsub-admin-password"
	pushingSKS          = "urn:otfabric:opcua-interop:client:open62541"
)

var pubsubAdminRoles = []string{"AuthenticatedUser", "ConfigureAdmin", "SecurityKeyServerAdmin", "SecurityKeyServerPush"}

// pubsubFixturePath is the file of fixtures/pubsub: in /fixtures in the image build,
// in the repository's otherwise.
func pubsubFixturePath(t *testing.T, name string) string {
	t.Helper()
	return filepath.Join(filepath.Dir(filepath.Dir(fixturePath(t))), "pubsub", name)
}

// testCertificate writes a self-signed application certificate of uri and its key to
// dir, as cert.der and cert.pem / key.pem.
func testCertificate(t *testing.T, dir, uri string) (certPath, keyPath string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	app, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: uri},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment | x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		URIs:                  []*url.URL{app},
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	certPath, keyPath = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	write := func(path, typ string, b []byte) {
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b}), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(certPath, "CERTIFICATE", der)
	write(keyPath, "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key))
	if err := os.WriteFile(filepath.Join(dir, "cert.der"), der, 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

// pubsubRoleServer runs the server with the baseline fixture, the user pubsubAdmin and
// the PubSub file config, secured with a certificate whose trust list has the
// certificate of the client. It returns the URL and the client's security flags.
func pubsubRoleServer(t *testing.T, config []byte) (string, []string) {
	t.Helper()
	dir := t.TempDir()
	clientCert, clientKey := testCertificate(t, filepath.Join(dir, "client"), pushingSKS)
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
	configPath := filepath.Join(dir, "pubsub.json")
	if err := os.WriteFile(configPath, config, 0o600); err != nil {
		t.Fatal(err)
	}

	fx, err := loadFixture(fixturePath(t))
	if err != nil {
		t.Fatal(err)
	}
	fx.Users = append(fx.Users, struct {
		Username string   `json:"username"`
		Password string   `json:"password"`
		Roles    []string `json:"roles"`
	}{pubsubAdmin, pubsubAdminPassword, pubsubAdminRoles})
	port := freePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	f := &serverFlags{bindAddress: "127.0.0.1", bindPort: port, advertisedHost: "127.0.0.1", pubsubConfig: configPath,
		certificate: serverCert, privateKey: serverKey, pkiDir: pki}
	_, cleanup, code := startServer(ctx, f, fx)
	if code != exitOK {
		t.Fatalf("startServer: exit %d", code)
	}
	t.Cleanup(cleanup)
	secure := []string{"--security-policy", "Basic256Sha256", "--security-mode", "SignAndEncrypt",
		"--certificate", clientCert, "--private-key", clientKey}
	return fmt.Sprintf("opc.tcp://127.0.0.1:%d/opcua-interop", port), secure
}

// pubsubConfig is a file of fixtures/pubsub with the UDP addresses on free ports of
// this host, and edit applied to its configuration.
func pubsubConfig(t *testing.T, name string, edit func(cfg map[string]any)) []byte {
	t.Helper()
	raw, err := os.ReadFile(pubsubFixturePath(t, name))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, host := range []string{"opc.udp://localhost:4840", "opc.udp://pubsub-subscriber:4841", "opc.udp://0.0.0.0:4841"} {
		text = strings.ReplaceAll(text, host, fmt.Sprintf("opc.udp://127.0.0.1:%d", freeUDPPort(t)))
	}
	var file map[string]any
	if err := json.Unmarshal([]byte(text), &file); err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(file["configuration"].(map[string]any))
	}
	out, err := json.Marshal(file)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	return c.LocalAddr().(*net.UDPAddr).Port
}

// callStatus calls a Method and returns the name of the StatusCode of its result.
func callStatus(t *testing.T, args ...string) (string, map[string]any) {
	t.Helper()
	_, doc := client(t, append([]string{"call"}, args...)...)
	results, _ := doc["results"].([]any)
	if len(results) == 0 {
		return fmt.Sprint(doc["serviceResult"]), doc
	}
	r := results[0].(map[string]any)
	return r["statusCode"].(map[string]any)["name"].(string), r
}

// browseChild returns the NodeId of the child of node with the BrowseName name.
func browseChild(t *testing.T, ep, node, name string) string {
	t.Helper()
	_, doc := client(t, "browse", "--endpoint", ep, "--node", node)
	for _, r := range doc["results"].([]any) {
		ref := r.(map[string]any)
		if ref["browseName"].(map[string]any)["name"] == name {
			return ref["nodeId"].(string)
		}
	}
	t.Fatalf("%s has no child %s: %v", node, name, doc)
	return ""
}

func TestPubSubMethodsNeedTheirRoles(t *testing.T) {
	ep, secure := pubsubRoleServer(t, pubsubConfig(t, "sks-publisher.json", nil))
	admin := []string{"--username", pubsubAdmin, "--password", pubsubAdminPassword}
	plain := []string{"--username", "test-user", "--password", "test-password"}
	with := func(parts ...[]string) []string {
		var out []string
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	addGroup := []string{"--object", "i=15443", "--method", "i=15444", "--input", "String:SmokeGroup", "--input", "Double:30000",
		"--input", "String:http://opcfoundation.org/UA/SecurityPolicy#PubSub-Aes128-CTR", "--input", "UInt32:2", "--input", "UInt32:1"}
	endpoint := []string{"--endpoint", ep}

	t.Run("AddSecurityGroup", func(t *testing.T) {
		for _, c := range []struct {
			name string
			args []string
			want string
		}{
			// The user may call it: only the channel refuses (Part 14 §8.5.2).
			{"admin over None", with(endpoint, admin, addGroup), "BadSecurityModeInsufficient"},
			{"anonymous over SignAndEncrypt", with(endpoint, secure, addGroup), "BadUserAccessDenied"},
			{"test-user over SignAndEncrypt", with(endpoint, secure, plain, addGroup), "BadUserAccessDenied"},
			{"admin over SignAndEncrypt", with(endpoint, secure, admin, addGroup), "Good"},
		} {
			if got, doc := callStatus(t, c.args...); got != c.want {
				t.Errorf("%s: %s, want %s: %v", c.name, got, c.want, doc)
			}
		}
		get := with(endpoint, secure, plain, []string{"--object", "i=14443", "--method", "i=15215", "--input", "String:SmokeGroup", "--input", "UInt32:0", "--input", "UInt32:2"})
		if got, doc := callStatus(t, get...); got != "Good" {
			t.Errorf("GetSecurityKeys of the added group: %s: %v", got, doc)
		}
	})

	t.Run("AddConnection and RemoveConnection", func(t *testing.T) {
		conn := &ua.PubSubConnectionDataType{
			Name: "ViaMethod", Enabled: true, PublisherID: ua.MustVariant(uint16(77)),
			TransportProfileURI: "http://opcfoundation.org/UA-Profile/Transport/pubsub-udp-uadp",
			Address:             ua.NewExtensionObject(&ua.NetworkAddressURLDataType{URL: fmt.Sprintf("opc.udp://127.0.0.1:%d", freeUDPPort(t))}),
		}
		body, err := ua.Encode(conn)
		if err != nil {
			t.Fatal(err)
		}
		add := []string{"--object", "i=14443", "--method", "i=17366", "--input", "ExtensionObject:i=15694|" + base64.StdEncoding.EncodeToString(body)}
		if got, doc := callStatus(t, with(endpoint, add)...); got != "BadUserAccessDenied" {
			t.Errorf("anonymous AddConnection: %s: %v", got, doc)
		}
		got, res := callStatus(t, with(endpoint, admin, add)...)
		if got != "Good" {
			t.Fatalf("AddConnection: %s: %v", got, res)
		}
		id := res["outputArguments"].([]any)[0].(string)
		remove := []string{"--object", "i=14443", "--method", "i=17369", "--input", "NodeId:" + id}
		if got, doc := callStatus(t, with(endpoint, remove)...); got != "BadUserAccessDenied" {
			t.Errorf("anonymous RemoveConnection: %s: %v", got, doc)
		}
		if got, doc := callStatus(t, with(endpoint, admin, remove)...); got != "Good" {
			t.Errorf("RemoveConnection: %s: %v", got, doc)
		}
	})

	t.Run("Disable and Enable", func(t *testing.T) {
		conn := browseChild(t, ep, "i=14443", "InteropPublisher")
		wg := browseChild(t, ep, conn, "InteropWriterGroup")
		status := browseChild(t, ep, wg, "Status")
		state := browseChild(t, ep, status, "State")
		readState := func() any {
			_, doc := client(t, "read", "--endpoint", ep, "--node", state)
			return first(t, doc)["value"]
		}
		for _, step := range []struct {
			method string
			state  float64
		}{{"i=14646", 0}, {"i=14645", 2}} {
			call := []string{"--object", status, "--method", step.method}
			if got, doc := callStatus(t, with(endpoint, call)...); got != "BadUserAccessDenied" {
				t.Errorf("anonymous %s: %s: %v", step.method, got, doc)
			}
			if got, doc := callStatus(t, with(endpoint, admin, call)...); got != "Good" {
				t.Errorf("%s: %s: %v", step.method, got, doc)
			}
			if got := readState(); got != step.state {
				t.Errorf("after %s: State %v, want %v", step.method, got, step.state)
			}
		}
	})
}

func TestSetSecurityKeysNeedsTheRoleAndTheSKS(t *testing.T) {
	raw, err := os.ReadFile(pubsubFixturePath(t, "udp-secure-publisher.json"))
	if err != nil {
		t.Fatal(err)
	}
	var publisher struct {
		SecurityGroups []struct {
			Keys []struct {
				Key string `json:"key"`
			} `json:"keys"`
		} `json:"securityGroups"`
	}
	if err := json.Unmarshal(raw, &publisher); err != nil {
		t.Fatal(err)
	}
	set := []string{"--object", "i=14443", "--method", "i=17364", "--input", "String:InteropGroup",
		"--input", "String:http://opcfoundation.org/UA/SecurityPolicy#PubSub-Aes256-CTR", "--input", "UInt32:1",
		"--input", "ByteString:" + publisher.SecurityGroups[0].Keys[0].Key, "--input", "ByteString[]:",
		"--input", "Double:0", "--input", "Double:60000"}
	admin := []string{"--username", pubsubAdmin, "--password", pubsubAdminPassword}

	// The ReaderGroup names the pushing SKS, as scripts/pubsub-smoke.sh derives it for
	// an own subscriber.
	named := func(cfg map[string]any) {
		for _, c := range cfg["Connections"].([]any) {
			for _, g := range c.(map[string]any)["ReaderGroups"].([]any) {
				g.(map[string]any)["SecurityKeyServices"] = []any{map[string]any{"Server": map[string]any{"ApplicationUri": pushingSKS}}}
			}
		}
	}
	t.Run("the group names the SKS", func(t *testing.T) {
		ep, secure := pubsubRoleServer(t, pubsubConfig(t, "sks-push-subscriber.json", named))
		args := append([]string{"--endpoint", ep}, secure...)
		if got, doc := callStatus(t, append(append([]string{}, args...), set...)...); got != "BadUserAccessDenied" {
			t.Errorf("anonymous: %s: %v", got, doc)
		}
		if got, doc := callStatus(t, append(append(append([]string{}, args...), "--username", "test-user", "--password", "test-password"), set...)...); got != "BadUserAccessDenied" {
			t.Errorf("test-user: %s: %v", got, doc)
		}
		if got, doc := callStatus(t, append(append(append([]string{}, args...), admin...), set...)...); got != "Good" {
			t.Errorf("admin: %s: %v", got, doc)
		}
	})
	// Part 14 §9.1.3.3: the caller is the SKS that the configuration names.
	t.Run("the group names no SKS", func(t *testing.T) {
		ep, secure := pubsubRoleServer(t, pubsubConfig(t, "sks-push-subscriber.json", nil))
		args := append(append([]string{"--endpoint", ep}, secure...), admin...)
		if got, doc := callStatus(t, append(args, set...)...); got != "BadUserAccessDenied" {
			t.Errorf("admin: %s: %v", got, doc)
		}
	})
}

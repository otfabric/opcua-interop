// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/awcullen/opcua/client"
	"github.com/awcullen/opcua/ua"
)

// policyURIs are the SecurityPolicies of securityProfiles.
var policyURIs = map[string]string{
	"None":                  ua.SecurityPolicyURINone,
	"Basic256Sha256":        ua.SecurityPolicyURIBasic256Sha256,
	"Aes128_Sha256_RsaOaep": ua.SecurityPolicyURIAes128Sha256RsaOaep,
	"Aes256_Sha256_RsaPss":  ua.SecurityPolicyURIAes256Sha256RsaPss,
}

var securityModes = map[string]ua.MessageSecurityMode{
	"None": ua.MessageSecurityModeNone, "Sign": ua.MessageSecurityModeSign, "SignAndEncrypt": ua.MessageSecurityModeSignAndEncrypt,
}

// options are the options of the session. The stack selects the endpoint of exactly
// this policy and mode, without a fallback (§9), and connects to the host of the URL
// it was given.
func (g *globals) options() ([]client.Option, error) {
	opts := []client.Option{
		client.WithSecurityPolicyURI(policyURIs[g.policy], securityModes[g.mode]),
		client.WithApplicationName("opcua-interop " + adapterName + " client"),
		client.WithConnectTimeoutDuration(seconds(g.connect)),
		client.WithTimeoutHintDuration(seconds(g.request)),
		// The trust list is checked by verifyServer; see there.
		client.WithInsecureSkipVerify(),
	}
	if g.lifetimeMS > 0 {
		opts = append(opts, client.WithTokenLifetimeDuration(millis(g.lifetimeMS)))
	}
	if g.cert != "" && g.key != "" {
		cert, key, err := readIdentity(g.cert, g.key)
		if err != nil {
			return nil, err
		}
		opts = append(opts, client.WithClientCertificate(cert, key))
	}
	switch {
	case g.userCert != "":
		cert, key, err := readIdentity(g.userCert, g.userKey)
		if err != nil {
			return nil, err
		}
		opts = append(opts, client.WithX509Identity(cert, key))
	case g.userSet:
		opts = append(opts, client.WithUserNameIdentity(g.user, g.password))
	}
	return opts, nil
}

// bounded runs a call of the stack that may take longer than its context says, or
// panic in this goroutine's stead, and returns when the context is done.
func bounded[T any](ctx context.Context, call func() (T, error)) (T, error) {
	type result struct {
		value T
		err   error
	}
	done := make(chan result, 1)
	go func() {
		var r result
		defer func() {
			if v := recover(); v != nil {
				r.err = fmt.Errorf("%w: the stack stopped with: %v", errStack, v)
			}
			done <- r
		}()
		r.value, r.err = call()
	}()
	select {
	case r := <-done:
		return r.value, r.err
	case <-ctx.Done():
		var zero T
		return zero, ctx.Err()
	}
}

// errStack is a runtime error of the stack: an internal failure.
var errStack = errors.New("internal")

// classifyConnect is classify for the time before a session exists, where running out
// of time (§3: hello timeout) and a server without the requested endpoint (§9) are
// transport failures.
func classifyConnect(err error) outcome {
	if errors.Is(err, errStack) {
		return internalError(err)
	}
	res := classify(err)
	if res.exit == exitTimeout || res.status == ua.BadSecurityPolicyRejected || res.status == ua.BadSecurityModeRejected {
		return failure(exitConnect, "transport", res.err.Message, res.status)
	}
	return res
}

func getEndpoints(ctx context.Context, url string) ([]ua.EndpointDescription, error) {
	resp, err := bounded(ctx, func() (*ua.GetEndpointsResponse, error) {
		return client.GetEndpoints(ctx, &ua.GetEndpointsRequest{EndpointURL: url})
	})
	if err != nil {
		return nil, err
	}
	return resp.Endpoints, nil
}

// verifyServer checks the certificate of the chosen endpoint against --trust-list, with
// the validation of the stack. It is not left to Dial: with a trust list Dial also
// compares the host name and requires a CRL of every issuer, and its only switch
// (WithInsecureSkipVerify) turns the trust list off with them. The stack compares the
// certificate of the session with the one of the endpoint, so it is the one checked
// here. §9: without --trust-list every certificate is accepted.
func (g *globals) verifyServer(ctx context.Context, url string) *outcome {
	if g.policy == "None" || len(g.trust) == 0 {
		return nil
	}
	endpoints, err := getEndpoints(ctx, url)
	if err != nil {
		res := classifyConnect(err)
		return &res
	}
	for _, ep := range endpoints {
		if ep.SecurityPolicyURI != policyURIs[g.policy] || ep.SecurityMode != securityModes[g.mode] {
			continue
		}
		if err := validateChain([]byte(ep.ServerCertificate), nil, strings.Join(g.trust, ","), "", ""); err != nil {
			res := failure(exitConnect, "transport", "server certificate: "+err.Error(), statusOr(err, ua.BadCertificateUntrusted))
			return &res
		}
		return nil
	}
	res := failure(exitConnect, "transport", fmt.Sprintf("the server has no endpoint %s/%s", g.policy, g.mode), ua.BadSecurityPolicyRejected)
	return &res
}

func statusOr(err error, status ua.StatusCode) ua.StatusCode {
	_ = errors.As(err, &status)
	return status
}

// dial opens the session.
func (g *globals) dial() (*client.Client, *outcome) {
	opts, err := g.options()
	if err != nil {
		res := internalError(err)
		return nil, &res
	}
	if g.reverseListen > 0 {
		return g.dialReverse(opts)
	}
	ctx, cancel := context.WithTimeout(context.Background(), seconds(g.connect))
	defer cancel()
	if res := g.verifyServer(ctx, g.endpoint); res != nil {
		return nil, res
	}
	c, err := bounded(ctx, func() (*client.Client, error) { return client.Dial(ctx, g.endpoint, opts...) })
	if err != nil {
		res := classifyConnect(err)
		return nil, &res
	}
	return c, nil
}

// dialReverse waits for the server on --reverse-listen (§1). The stack matches a
// ReverseHello by an EndpointUrl it has to know beforehand, so the first connection is
// only read for the URL the server announces, and closed. The stack then takes two
// more: one for GetEndpoints and one for the session.
func (g *globals) dialReverse(opts []client.Option) (*client.Client, *outcome) {
	if len(g.trust) > 0 && g.policy != "None" {
		res := inputError("--trust-list with --reverse-listen: the stack does not hand out the endpoints it reads on a reverse connection, so the server certificate cannot be checked")
		return nil, &res
	}
	ctx, cancel := context.WithTimeout(context.Background(), millis(g.reverseTimeoutMS))
	defer cancel()
	address := fmt.Sprintf(":%d", g.reverseListen)
	url, err := announcedURL(ctx, address)
	if err != nil {
		res := classifyReverse(ctx, err)
		return nil, &res
	}
	ln, err := client.Listen(address)
	if err != nil {
		res := internalError(err)
		return nil, &res
	}
	defer ln.Close()
	c, err := bounded(ctx, func() (*client.Client, error) { return ln.Accept(url, opts...) })
	if err != nil {
		res := classifyReverse(ctx, err)
		return nil, &res
	}
	if res := g.checkServerURI(ctx, c); res != nil {
		_ = c.Close(ctx)
		return nil, res
	}
	return c, nil
}

// classifyReverse is classifyConnect, except that running out of time waiting for a
// server to dial in is a timeout (§1).
func classifyReverse(ctx context.Context, err error) outcome {
	if ctx.Err() != nil {
		return failure(exitTimeout, "timeout", "no reverse connection in time: "+err.Error(), ua.BadTimeout)
	}
	return classifyConnect(err)
}

// maxReverseHello is generous for a header and two strings of at most 4096 bytes
// (Part 6 §7.1.2.6).
const maxReverseHello = 16384

// announcedURL is the EndpointUrl of the first ReverseHello on address.
func announcedURL(ctx context.Context, address string) (string, error) {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", address)
	if err != nil {
		return "", err
	}
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	defer func() { _ = ln.Close() }()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return "", err
		}
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		server, url, err := readReverseHello(conn)
		_ = conn.Close()
		if err == nil {
			fmt.Fprintf(os.Stderr, "ReverseHello from %s for %s\n", server, url)
			return url, nil
		}
		fmt.Fprintln(os.Stderr, "not a ReverseHello:", err)
	}
}

func readReverseHello(r io.Reader) (server, url string, err error) {
	var header [8]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return "", "", err
	}
	size := binary.LittleEndian.Uint32(header[4:])
	if binary.LittleEndian.Uint32(header[:]) != ua.MessageTypeReverseHello || size < 16 || size > maxReverseHello {
		return "", "", ua.BadTCPMessageTypeInvalid
	}
	body := make([]byte, size-8)
	if _, err := io.ReadFull(r, body); err != nil {
		return "", "", err
	}
	dec := ua.NewBinaryDecoder(bytes.NewReader(body), ua.NewEncodingContext())
	if err := dec.ReadString(&server); err != nil {
		return "", "", err
	}
	if err := dec.ReadString(&url); err != nil {
		return "", "", err
	}
	return server, url, nil
}

// checkServerURI is --reverse-server-uri: ServerArray[0] of the server that dialled
// in (§1).
func (g *globals) checkServerURI(ctx context.Context, c *client.Client) *outcome {
	if g.reverseServerURI == "" {
		return nil
	}
	uris, err := readStrings(ctx, c, ua.VariableIDServerServerArray)
	if err == nil {
		if len(uris) > 0 && uris[0] == g.reverseServerURI {
			return nil
		}
		err = errors.New("the server that connected is not " + g.reverseServerURI)
	}
	res := failure(exitConnect, "transport", err.Error(), ua.BadServerURIInvalid)
	return &res
}

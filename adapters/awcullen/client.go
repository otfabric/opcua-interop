// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/awcullen/opcua/client"
	"github.com/awcullen/opcua/ua"
)

// cliError is the `error` member of the envelope (§3).
type cliError struct {
	Category string `json:"category"`
	Message  string `json:"message"`
}

// envelope is the one JSON object a client command writes (§3).
type envelope struct {
	SchemaVersion string     `json:"schemaVersion"`
	Adapter       string     `json:"adapter"`
	Operation     string     `json:"operation"`
	Success       bool       `json:"success"`
	ServiceResult statusJSON `json:"serviceResult"`
	Results       []any      `json:"results"`
	Error         *cliError  `json:"error"`
}

// outcome is what an operation ends with.
type outcome struct {
	status  ua.StatusCode
	results []any
	exit    int
	err     *cliError
}

func failure(exit int, category, message string, status ua.StatusCode) outcome {
	return outcome{status: status, exit: exit, err: &cliError{category, message}}
}

func inputError(message string) outcome {
	return failure(exitInput, "input", message, ua.BadInvalidArgument)
}

func internalError(err error) outcome {
	return failure(exitInternal, "internal", err.Error(), ua.BadInternalError)
}

// serviceBad is the outcome of an item that is not Good while the service was.
func serviceBad(status ua.StatusCode, results []any) outcome {
	res := failure(exitService, "service", statusOf(status).Name+": "+status.Error(), status)
	res.results = results
	return res
}

// countMismatch is the outcome of a response with another number of results than the
// request had items: an internal failure.
func countMismatch(service string, got, want int) outcome {
	return failure(exitInternal, "internal", fmt.Sprintf("%s returned %d results for %d items", service, got, want), ua.BadUnknownResponse)
}

// classify maps an error of the stack to an outcome. Whatever the server answered
// with a status is a service failure, except the status codes that mean the
// connection is gone or the time is up.
func classify(err error) outcome {
	var status ua.StatusCode
	if errors.As(err, &status) {
		message := statusOf(status).Name + ": " + err.Error()
		switch status {
		case ua.BadTimeout, ua.BadRequestTimeout:
			return failure(exitTimeout, "timeout", message, status)
		case ua.BadCommunicationError, ua.BadConnectionRejected, ua.BadConnectionClosed, ua.BadNotConnected,
			ua.BadSecureChannelClosed, ua.BadServerNotConnected, ua.BadTCPEndpointURLInvalid:
			return failure(exitConnect, "transport", message, status)
		}
		return failure(exitService, "service", message, status)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return failure(exitTimeout, "timeout", err.Error(), ua.BadTimeout)
	}
	return failure(exitConnect, "transport", err.Error(), ua.BadCommunicationError)
}

// globals are the flags of every command (§1).
type globals struct {
	endpoint, policy, mode, cert, key, user string
	password, transportEncoding             string
	userSet                                 bool
	trust                                   repeated
	connect, request, disconnect            float64
	lifetimeMS                              int64
	userCert, userKey                       string
	reverseListen                           int
	reverseTimeoutMS                        int64
	reverseServerURI                        string
}

func (g *globals) define(fs *flag.FlagSet) {
	fs.StringVar(&g.endpoint, "endpoint", "", "OPC UA endpoint URL")
	fs.StringVar(&g.policy, "security-policy", "None", "security policy")
	fs.StringVar(&g.mode, "security-mode", "None", "security mode")
	fs.StringVar(&g.transportEncoding, "transport-encoding", "binary", "encoding of the transport: binary")
	fs.StringVar(&g.cert, "certificate", "", "application certificate")
	fs.StringVar(&g.key, "private-key", "", "private key")
	fs.Var(&g.trust, "trust-list", "trusted certificate, repeatable")
	fs.StringVar(&g.user, "username", "", "user name")
	fs.StringVar(&g.password, "password", "", "password")
	fs.Float64Var(&g.connect, "connect-timeout", 5, "connection timeout in seconds")
	fs.Float64Var(&g.request, "request-timeout", 5, "request timeout in seconds")
	fs.Float64Var(&g.disconnect, "disconnect-timeout", 2, "disconnect timeout in seconds")
	fs.Int64Var(&g.lifetimeMS, "channel-lifetime-ms", 0, "requested SecureChannel lifetime")
	fs.StringVar(&g.userCert, "user-certificate", "", "certificate of an X509IdentityToken")
	fs.StringVar(&g.userKey, "user-private-key", "", "private key of the user certificate")
	fs.IntVar(&g.reverseListen, "reverse-listen", 0, "wait for the server's ReverseHello on this port")
	fs.Int64Var(&g.reverseTimeoutMS, "reverse-timeout-ms", 30000, "how long to wait for the reverse connection")
	fs.StringVar(&g.reverseServerURI, "reverse-server-uri", "", "required ServerArray[0] of the server that dials in")
}

func seconds(s float64) time.Duration { return time.Duration(s * float64(time.Second)) }

func millis(ms int64) time.Duration { return time.Duration(ms) * time.Millisecond }

// validate checks what needs no network.
func (g *globals) validate() error {
	if g.endpoint == "" {
		return errors.New("--endpoint is required")
	}
	if scheme, _, _ := strings.Cut(strings.ToLower(g.endpoint), "://"); scheme != "opc.tcp" {
		return fmt.Errorf("--endpoint %s: this image has the transport opc.tcp only", g.endpoint)
	}
	if g.transportEncoding != "binary" {
		return fmt.Errorf("--transport-encoding %s is not provided by this image (binary)", g.transportEncoding)
	}
	if !slices.Contains(securityProfiles, securityProfile{g.policy, g.mode}) {
		return fmt.Errorf("security policy %s with mode %s is not declared by this image", g.policy, g.mode)
	}
	if g.policy != "None" && (g.cert == "" || g.key == "") {
		return errors.New("--certificate and --private-key are required with a security policy")
	}
	if (g.userCert == "") != (g.userKey == "") {
		return errors.New("--user-certificate and --user-private-key go together")
	}
	if g.userCert != "" && g.userSet {
		return errors.New("--user-certificate and --username exclude each other")
	}
	return nil
}

// command is one client operation.
type command struct {
	validate func() error
	run      func(ctx context.Context, c *client.Client) outcome
	// discovery runs without a session.
	discovery func(ctx context.Context) outcome
	// budget replaces the request timeout as the time of the whole command, for a
	// command of many requests. The timeout still applies to each request.
	budget func() time.Duration
}

// commands are the operations of this image: the clientOperations of
// print-capabilities.
var commands = map[string]func(g *globals, fs *flag.FlagSet) command{
	"endpoints":              func(g *globals, _ *flag.FlagSet) command { return command{discovery: g.endpoints} },
	"find-servers":           func(g *globals, _ *flag.FlagSet) command { return command{discovery: g.findServers} },
	"read":                   func(_ *globals, fs *flag.FlagSet) command { return readCommand(fs) },
	"write":                  func(_ *globals, fs *flag.FlagSet) command { return writeCommand(fs) },
	"browse":                 func(_ *globals, fs *flag.FlagSet) command { return browseCommand(fs) },
	"translate":              func(_ *globals, fs *flag.FlagSet) command { return translateCommand(fs) },
	"call":                   func(_ *globals, fs *flag.FlagSet) command { return callCommand(fs) },
	"register-nodes":         func(_ *globals, fs *flag.FlagSet) command { return registerCommand(fs) },
	"node-management":        func(_ *globals, fs *flag.FlagSet) command { return nodeManagementCommand(fs) },
	"subscribe":              func(_ *globals, fs *flag.FlagSet) command { return subscribeCommand(fs) },
	"subscription-lifecycle": func(_ *globals, fs *flag.FlagSet) command { return lifecycleCommand(fs) },
	"republish":              func(_ *globals, fs *flag.FlagSet) command { return republishCommand(fs) },
	"transfer-subscriptions": func(_ *globals, fs *flag.FlagSet) command { return transferCommand(fs) },
	"event-subscribe":        func(_ *globals, fs *flag.FlagSet) command { return eventSubscribeCommand(fs) },
	"alarms":                 func(_ *globals, fs *flag.FlagSet) command { return alarmsCommand(fs) },
	"history-read":           func(_ *globals, fs *flag.FlagSet) command { return historyReadCommand(fs) },
	"history-read-events":    func(_ *globals, fs *flag.FlagSet) command { return historyReadEventsCommand(fs) },
	"history-update-data":    func(_ *globals, fs *flag.FlagSet) command { return historyUpdateDataCommand(fs) },
	"history-update-events":  func(_ *globals, fs *flag.FlagSet) command { return historyUpdateEventsCommand(fs) },
}

func runClient(args []string, out io.Writer) int {
	op := ""
	if len(args) > 0 {
		op = args[0]
	}
	res := clientOutcome(op, args)
	results := res.results
	if results == nil {
		results = []any{}
	}
	if err := writeJSON(out, envelope{contractVersion, adapterName, op, res.err == nil, statusOf(res.status), results, res.err}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return exitInternal
	}
	return res.exit
}

func clientOutcome(op string, args []string) outcome {
	build, ok := commands[op]
	if !ok {
		return inputError("operation " + op + " is not provided by this image (print-capabilities)")
	}
	g := &globals{}
	fs := flag.NewFlagSet("client "+op, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	g.define(fs)
	cmd := build(g, fs)
	if err := fs.Parse(presenceFlags(args[1:])); err != nil {
		return inputError(err.Error())
	}
	if fs.NArg() > 0 {
		// The flag package stops at the first word that is not a flag: what follows
		// it would be ignored.
		return inputError(fmt.Sprintf("unexpected argument %q", fs.Arg(0)))
	}
	fs.Visit(func(f *flag.Flag) { g.userSet = g.userSet || f.Name == "username" })
	return execute(cmd, g)
}

// presenceFlags writes the presence flags that may be followed by true or false
// (§1) in the one form the flag package reads.
func presenceFlags(args []string) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		out = append(out, args[i])
		switch args[i] {
		case "--acknowledge", "--confirm", "--add-comment", "--release-continuation-point", "--return-bounds", "--modified", "--use-simple-bounds", "--send-initial-values", "--republish-available":
			if i+1 < len(args) {
				switch args[i+1] {
				case "true", "false", "1", "0":
					out[len(out)-1] = args[i] + "=" + args[i+1]
					i++
				}
			}
		}
	}
	return out
}

// execute runs one command. A panic ends as an internal failure (§3, exit 6), with a
// result document like any other.
func execute(cmd command, g *globals) (out outcome) {
	defer func() {
		if v := recover(); v != nil {
			fmt.Fprintf(os.Stderr, "opcua-interop: %v\n%s", v, debug.Stack())
			out = failure(exitInternal, "internal", fmt.Sprintf("unexpected adapter failure: %v", v), ua.BadInternalError)
		}
	}()
	if err := g.validate(); err != nil {
		return inputError(err.Error())
	}
	if cmd.validate != nil {
		if err := cmd.validate(); err != nil {
			return inputError(err.Error())
		}
	}
	if cmd.discovery != nil {
		if g.reverseListen > 0 {
			return inputError("--reverse-listen: the stack has no discovery service on a reverse connection")
		}
		ctx, cancel := context.WithTimeout(context.Background(), seconds(g.connect))
		defer cancel()
		return cmd.discovery(ctx)
	}
	c, res := g.dial()
	if res != nil {
		return *res
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), seconds(g.disconnect))
		defer cancel()
		if err := c.Close(ctx); err != nil {
			fmt.Fprintln(os.Stderr, "close:", err)
			_ = c.Abort(ctx)
		}
	}()
	limit := seconds(g.request)
	if cmd.budget != nil {
		limit = cmd.budget()
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	return cmd.run(ctx, c)
}

// resolve gives the NodeId on this server, or the failure of §8. A URI the server
// does not have is input (exit 2); a failure to read its NamespaceArray is
// classified like that of any other request.
func resolve(ctx context.Context, c *client.Client, ref nodeRef) (ua.NodeID, *outcome) {
	if ref.uri == "" {
		return ref.id, nil
	}
	uris, err := readStrings(ctx, c, ua.VariableIDServerNamespaceArray)
	if err != nil {
		res := classify(err)
		return nil, &res
	}
	ns := slices.Index(uris, ref.uri)
	if ns < 0 {
		res := inputError("unknown namespace URI " + ref.uri)
		return nil, &res
	}
	return inNamespace(ref.id, uint16(ns)), nil
}

// readStrings reads a String array of the Server object.
func readStrings(ctx context.Context, c *client.Client, id ua.NodeID) ([]string, error) {
	resp, err := c.Read(ctx, &ua.ReadRequest{NodesToRead: []ua.ReadValueID{{NodeID: id, AttributeID: ua.AttributeIDValue}}})
	if err != nil {
		return nil, err
	}
	if len(resp.Results) != 1 {
		return nil, ua.BadUnknownResponse
	}
	if !isGood(resp.Results[0].StatusCode) {
		return nil, resp.Results[0].StatusCode
	}
	values, ok := resp.Results[0].Value.([]string)
	if !ok {
		return nil, ua.BadTypeMismatch
	}
	return values, nil
}

func resolveAll(ctx context.Context, c *client.Client, refs []nodeRef) ([]ua.NodeID, *outcome) {
	ids := make([]ua.NodeID, len(refs))
	for i, ref := range refs {
		id, res := resolve(ctx, c, ref)
		if res != nil {
			return nil, res
		}
		ids[i] = id
	}
	return ids, nil
}

// parseRefs is the flag parser of a list of --node arguments.
func parseRefs(args []string) ([]nodeRef, error) {
	if len(args) == 0 {
		return nil, errors.New("--node is required")
	}
	refs := make([]nodeRef, len(args))
	for i, arg := range args {
		ref, err := parseNodeRef(arg)
		if err != nil {
			return nil, err
		}
		refs[i] = ref
	}
	return refs, nil
}

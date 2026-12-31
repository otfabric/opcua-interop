// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/awcullen/opcua/server"
	"github.com/awcullen/opcua/ua"
)

const (
	compatibilityFolder = "Compatibility"
	historyFolder       = "History"
	historyTemperature  = "History.Temperature"
	historyEventsNode   = "History.Events"
	eventsSource        = "Events.Source"
	eventInterval       = 2 * time.Second
)

// addressSpace builds the nodes of the fixture, and what the contract creates in code.
type addressSpace struct {
	s    *server.Server
	nm   *server.NamespaceManager
	ns   uint16
	uri  string
	fx   *fixture
	hist *historian
}

func newAddressSpace(s *server.Server, fx *fixture, hist *historian) *addressSpace {
	uri := fx.Namespaces[0].URI
	return &addressSpace{s: s, nm: s.NamespaceManager(), ns: s.NamespaceManager().Add(uri), uri: uri, fx: fx, hist: hist}
}

// nodeID resolves a fixture NodeId: nsu= of the model namespace, or namespace 0.
func (a *addressSpace) nodeID(s string) (ua.NodeID, error) {
	rest, model := strings.CutPrefix(s, "nsu="+a.uri+";")
	id := ua.ParseNodeID(rest)
	if id == nil {
		return nil, fmt.Errorf("malformed NodeId %q", s)
	}
	if model {
		id = inNamespace(id, a.ns)
	}
	return id, nil
}

func (a *addressSpace) model(name string) ua.NodeID { return ua.NewNodeIDString(a.ns, name) }

// key is the name of a node of the model.
func key(id ua.NodeID) string {
	if s, ok := id.(ua.NodeIDString); ok {
		return s.ID
	}
	return ""
}

func (a *addressSpace) build() error {
	for i := range a.fx.Nodes {
		if err := a.addNode(&a.fx.Nodes[i]); err != nil {
			return fmt.Errorf("node %s: %w", a.fx.Nodes[i].NodeID, err)
		}
	}
	return a.addHistoryEvents()
}

func reference(typ ua.NodeID, inverse bool, target ua.NodeID) ua.Reference {
	return ua.Reference{ReferenceTypeID: typ, IsInverse: inverse, TargetID: ua.NewExpandedNodeID(target)}
}

func english(s string) ua.LocalizedText { return ua.LocalizedText{Text: s, Locale: "en"} }

func (a *addressSpace) addNode(n *fixtureNode) error {
	nodeID, err := a.nodeID(n.NodeID)
	if err != nil {
		return err
	}
	parentID, err := a.nodeID(n.ParentNodeID)
	if err != nil {
		return err
	}
	if _, ok := a.nm.FindNode(parentID); !ok {
		return errors.New("no parent node " + n.ParentNodeID)
	}
	browse := ua.QualifiedName{NamespaceIndex: a.ns, Name: n.BrowseName}
	if _, name, ok := strings.Cut(n.BrowseName, ":"); ok {
		browse.Name = name
	}
	display := english(browse.Name)
	if n.DisplayName != "" {
		display = english(n.DisplayName)
	}
	refs := []ua.Reference{reference(ua.ReferenceTypeIDOrganizes, true, parentID)}
	if n.ReferenceType == "HasComponent" {
		refs[0].ReferenceTypeID = ua.ReferenceTypeIDHasComponent
	}
	if n.TypeDefinition != "" {
		typeID, err := a.nodeID(n.TypeDefinition)
		if err != nil {
			return err
		}
		refs = append(refs, reference(ua.ReferenceTypeIDHasTypeDefinition, false, typeID))
	}

	switch n.NodeClass {
	case "Object":
		var notifier byte
		if key(nodeID) == eventsSource {
			notifier = ua.EventNotifierSubscribeToEvents
		}
		return a.nm.AddNodes(server.NewObjectNode(a.s, nodeID, browse, display, english(n.Description), nil, refs, notifier))
	case "Method":
		method := server.NewMethodNode(a.s, nodeID, browse, display, english(n.Description), nil, refs, true)
		handler, err := methodHandler(n)
		if err != nil {
			return err
		}
		method.SetCallMethodHandler(handler)
		if err := a.nm.AddNodes(method); err != nil {
			return err
		}
		return errors.Join(a.addArguments(nodeID, "InputArguments", n.InputArguments), a.addArguments(nodeID, "OutputArguments", n.OutputArguments))
	case "Variable":
		return a.addVariable(n, nodeID, browse, display, refs)
	}
	return errors.New("unknown node class " + n.NodeClass)
}

func (a *addressSpace) addVariable(n *fixtureNode, nodeID ua.NodeID, browse ua.QualifiedName, display ua.LocalizedText, refs []ua.Reference) error {
	value, err := a.variableValue(n, key(nodeID))
	if err != nil {
		return err
	}
	dataType := builtInID(n.DataType)
	if dataType == 0 {
		return errors.New("unknown data type " + n.DataType)
	}
	var access byte
	for _, level := range n.AccessLevel {
		access |= map[string]byte{
			"CurrentRead": ua.AccessLevelsCurrentRead, "CurrentWrite": ua.AccessLevelsCurrentWrite, "HistoryRead": ua.AccessLevelsHistoryRead,
		}[level]
	}
	dims := make([]uint32, len(n.ArrayDimensions))
	for i, d := range n.ArrayDimensions {
		dims[i] = uint32(d)
	}
	now := time.Now()
	dv := ua.NewDataValue(value, ua.Good, now, 0, now, 0)
	var history server.HistoryReadWriter
	if key(nodeID) == historyTemperature {
		history = a.hist
		a.hist.addValues(nodeID)
	}
	variable := server.NewVariableNode(a.s, nodeID, browse, display, english(n.Description), nil, refs, dv,
		ua.NewNodeIDNumeric(0, dataType), n.ValueRank, dims, access, 0, history != nil, history)
	if key(nodeID) == "DataValues.GoodWithTimestamps" {
		variable.SetReadValueHandler(func(*server.Session, ua.ReadValueID) ua.DataValue {
			now := time.Now()
			return ua.NewDataValue(value, ua.Good, now, 0, now, 0)
		})
	}
	if err := a.nm.AddNodes(variable); err != nil || n.EURange == nil {
		return err
	}
	return a.addProperty(nodeID, "EURange", *n.EURange, ua.DataTypeIDRange, ua.ValueRankScalar)
}

func (a *addressSpace) variableValue(n *fixtureNode, name string) (any, error) {
	switch name {
	case "Diagnostics.AdapterName":
		return adapterName, nil
	case "Diagnostics.StackVersion":
		return stackVersion, nil
	case "Diagnostics.FixtureId":
		return a.fx.ID, nil
	}
	return initialValue(n)
}

// addProperty adds a property of namespace 0 with a constant value.
func (a *addressSpace) addProperty(owner ua.NodeID, name string, value ua.Variant, dataType ua.NodeID, rank int32) error {
	now := time.Now()
	refs := []ua.Reference{reference(ua.ReferenceTypeIDHasProperty, true, owner), reference(ua.ReferenceTypeIDHasTypeDefinition, false, ua.VariableTypeIDPropertyType)}
	return a.nm.AddNodes(server.NewVariableNode(a.s, a.model(key(owner)+"."+name), ua.QualifiedName{Name: name}, english(name), ua.LocalizedText{}, nil, refs,
		ua.NewDataValue(value, ua.Good, now, 0, now, 0), dataType, rank, nil, ua.AccessLevelsCurrentRead, 0, false, nil))
}

func (a *addressSpace) addArguments(method ua.NodeID, property string, args []fixtureArg) error {
	if len(args) == 0 {
		return nil
	}
	objects := make([]ua.ExtensionObject, len(args))
	for i, arg := range args {
		objects[i] = ua.Argument{Name: arg.Name, DataType: ua.NewNodeIDNumeric(0, builtInID(arg.DataType)), ValueRank: arg.ValueRank, Description: english(arg.Description)}
	}
	return a.addProperty(method, property, objects, ua.DataTypeIDArgument, 1)
}

// methods are the methods of docs/FIXTURES.md "Methods".
var methods = map[string]func(args []ua.Variant) []ua.Variant{
	"Add":         func(args []ua.Variant) []ua.Variant { return []ua.Variant{args[0].(int32) + args[1].(int32)} },
	"Multiply":    func(args []ua.Variant) []ua.Variant { return []ua.Variant{args[0].(float64) * args[1].(float64)} },
	"Echo":        func(args []ua.Variant) []ua.Variant { return []ua.Variant{args[0].(string)} },
	"NoArguments": func([]ua.Variant) []ua.Variant { return []ua.Variant{true} },
	"MultipleOutputs": func(args []ua.Variant) []ua.Variant {
		return []ua.Variant{args[0].(int32) * 2, fmt.Sprint(args[0])}
	},
	"Fail": nil,
}

// methodHandler checks the arguments, which the stack leaves to the handler, and runs
// the method.
func methodHandler(n *fixtureNode) (func(*server.Session, ua.CallMethodRequest) ua.CallMethodResult, error) {
	method, ok := methods[n.MethodBehavior]
	if !ok {
		return nil, errors.New("unknown method behavior " + n.MethodBehavior)
	}
	return func(_ *server.Session, req ua.CallMethodRequest) ua.CallMethodResult {
		switch {
		case len(req.InputArguments) < len(n.InputArguments):
			return ua.CallMethodResult{StatusCode: ua.BadArgumentsMissing}
		case len(req.InputArguments) > len(n.InputArguments):
			return ua.CallMethodResult{StatusCode: ua.BadTooManyArguments}
		case method == nil:
			return ua.CallMethodResult{StatusCode: ua.BadInternalError}
		}
		results := make([]ua.StatusCode, len(req.InputArguments))
		for i, arg := range req.InputArguments {
			if builtInNames[builtInOf(arg)] != n.InputArguments[i].DataType {
				results[i] = ua.BadTypeMismatch
			}
		}
		if slices.Contains(results, ua.BadTypeMismatch) {
			return ua.CallMethodResult{StatusCode: ua.BadInvalidArgument, InputArgumentResults: results}
		}
		return ua.CallMethodResult{StatusCode: ua.Good, InputArgumentResults: results, OutputArguments: method(req.InputArguments)}
	}, nil
}

// start runs the value generators of the fixture and the events of Events.Source until
// ctx ends.
func (a *addressSpace) start(ctx context.Context) error {
	for _, b := range a.fx.Behaviors {
		id, err := a.nodeID(b.Target)
		if err != nil {
			return err
		}
		node, ok := a.nm.FindVariable(id)
		if !ok {
			return errors.New("behavior of a node that is not a variable: " + b.Target)
		}
		var step func(v any) any
		switch b.Kind {
		case "fixed-status":
			status, err := b.Initial.Int64()
			if err != nil {
				return err
			}
			dv := node.Value()
			dv.StatusCode = ua.StatusCode(status)
			node.SetValue(dv)
			continue
		case "counter":
			step = func(v any) any { return v.(int64) + int64(b.Increment) }
		case "toggle":
			step = func(v any) any { return !v.(bool) }
		case "ramp":
			step = func(v any) any {
				if next := v.(float64) + b.Increment; next <= b.Maximum {
					return next
				}
				return b.Minimum
			}
		default:
			return errors.New("unknown behavior " + b.Kind)
		}
		value := node.Value().Value
		go every(ctx, millis(b.Interval), func(now time.Time) {
			value = step(value)
			node.SetValue(ua.NewDataValue(value, ua.Good, now, 0, now, 0))
		})
	}
	return a.emitEvents(ctx)
}

func every(ctx context.Context, interval time.Duration, do func(now time.Time)) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			do(now)
		}
	}
}

// emitEvents reports the BaseEvents of Events.Source, on it and on the Server object
// (§1 event-subscribe). A fixture without that object has no events.
func (a *addressSpace) emitEvents(ctx context.Context) error {
	source, ok := a.nm.FindObject(a.model(eventsSource))
	if !ok {
		return nil
	}
	serverObject, ok := a.nm.FindObject(ua.ObjectIDServer)
	if !ok {
		return errors.New("no Server object")
	}
	sequence := 0
	go every(ctx, eventInterval, func(now time.Time) {
		sequence++
		event := &ua.BaseEvent{
			EventID: ua.ByteString(fmt.Sprintf("peer-event-%d", sequence)), EventType: ua.ObjectTypeIDBaseEventType,
			SourceNode: source.NodeID(), SourceName: eventsSource, Time: now, ReceiveTime: now, Message: english("peer-event"), Severity: 500,
		}
		_ = a.nm.OnEvent(source, event)
		_ = a.nm.OnEvent(serverObject, event)
	})
	return nil
}

// addHistoryEvents creates History.Events with its seed (§17.1). A fixture without the
// folder History has no history.
func (a *addressSpace) addHistoryEvents() error {
	folder := a.model(historyFolder)
	if _, ok := a.nm.FindObject(folder); !ok {
		return nil
	}
	id := a.model(historyEventsNode)
	refs := []ua.Reference{reference(ua.ReferenceTypeIDOrganizes, true, folder), reference(ua.ReferenceTypeIDHasTypeDefinition, false, ua.ObjectTypeIDBaseObjectType)}
	a.hist.addEvents(id)
	return a.nm.AddNodes(server.NewObjectNode(a.s, id, ua.QualifiedName{NamespaceIndex: a.ns, Name: historyEventsNode}, english(historyEventsNode),
		ua.LocalizedText{}, nil, refs, ua.EventNotifierSubscribeToEvents|ua.EventNotifierHistoryRead))
}

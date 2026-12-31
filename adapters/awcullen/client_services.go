// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"math"
	"strings"

	"github.com/awcullen/opcua/client"
	"github.com/awcullen/opcua/ua"
)

func (g *globals) endpoints(ctx context.Context) outcome {
	eps, err := getEndpoints(ctx, g.endpoint)
	if err != nil {
		return classifyConnect(err)
	}
	results := make([]any, len(eps))
	for i, ep := range eps {
		var cert any
		if ep.ServerCertificate != "" {
			cert = encodeValue(ep.ServerCertificate)
		}
		results[i] = map[string]any{"url": ep.EndpointURL, "securityPolicy": ep.SecurityPolicyURI, "securityMode": ep.SecurityMode.String(), "serverCertificate": cert}
	}
	return outcome{results: results}
}

func (g *globals) findServers(ctx context.Context) outcome {
	resp, err := bounded(ctx, func() (*ua.FindServersResponse, error) {
		return client.FindServers(ctx, &ua.FindServersRequest{EndpointURL: g.endpoint})
	})
	if err != nil {
		return classifyConnect(err)
	}
	results := make([]any, len(resp.Servers))
	for i, app := range resp.Servers {
		urls := app.DiscoveryURLs
		if urls == nil {
			urls = []string{}
		}
		results[i] = map[string]any{"applicationUri": app.ApplicationURI, "applicationName": localizedText(app.ApplicationName), "productUri": app.ProductURI, "discoveryUrls": urls}
	}
	return outcome{results: results}
}

func readResult(nodeID string, dv ua.DataValue) map[string]any {
	r := typed(map[string]any{"nodeId": nodeID, "statusCode": statusOf(dv.StatusCode)}, dv.Value)
	if !isNullTime(dv.SourceTimestamp) {
		r["sourceTimestamp"] = timeString(dv.SourceTimestamp)
	}
	return r
}

func readCommand(fs *flag.FlagSet) command {
	var nodes repeated
	var refs []nodeRef
	fs.Var(&nodes, "node", "NodeId, repeatable")
	indexRange := fs.String("index-range", "", "NumericRange")
	return command{
		validate: func() (err error) { refs, err = parseRefs(nodes); return err },
		run: func(ctx context.Context, c *client.Client) outcome {
			ids, failed := resolveAll(ctx, c, refs)
			if failed != nil {
				return *failed
			}
			values, err := readValues(ctx, c, ids, *indexRange)
			if err != nil {
				return classify(err)
			}
			return readResults(ids, values)
		},
	}
}

// readValues reads the Value of nodes.
func readValues(ctx context.Context, c *client.Client, ids []ua.NodeID, indexRange string) ([]ua.DataValue, error) {
	req := &ua.ReadRequest{TimestampsToReturn: ua.TimestampsToReturnBoth}
	for _, id := range ids {
		req.NodesToRead = append(req.NodesToRead, ua.ReadValueID{NodeID: id, AttributeID: ua.AttributeIDValue, IndexRange: indexRange})
	}
	resp, err := c.Read(ctx, req)
	if err != nil {
		return nil, err
	}
	return resp.Results, nil
}

// readResults are the results of `read`: one per requested node, in request order.
func readResults(ids []ua.NodeID, dvs []ua.DataValue) outcome {
	if len(dvs) != len(ids) {
		return countMismatch("Read", len(dvs), len(ids))
	}
	results := make([]any, len(dvs))
	bad := ua.Good
	for i, dv := range dvs {
		results[i] = readResult(nodeIDString(ids[i]), dv)
		if !isGood(dv.StatusCode) && bad == ua.Good {
			bad = dv.StatusCode
		}
	}
	return itemsEnd(bad, results)
}

// itemsEnd is the outcome of a service whose first item that is not Good is bad.
func itemsEnd(bad ua.StatusCode, results []any) outcome {
	if !isGood(bad) {
		return serviceBad(bad, results)
	}
	return outcome{results: results}
}

func writeCommand(fs *flag.FlagSet) command {
	node := fs.String("node", "", "NodeId")
	typ := fs.String("type", "", "type name")
	value := fs.String("value", "", "value literal")
	indexRange := fs.String("index-range", "", "NumericRange")
	var ref nodeRef
	return command{
		validate: func() (err error) {
			if *typ == "" {
				return errors.New("--type is required")
			}
			ref, err = parseNodeRef(*node)
			return err
		},
		run: func(ctx context.Context, c *client.Client) outcome {
			nodeID, failed := resolve(ctx, c, ref)
			if failed != nil {
				return *failed
			}
			status, err := writeValue(ctx, c, nodeID, literalValue(*typ, *value), *indexRange)
			if err != nil {
				return classify(err)
			}
			return itemsEnd(status, []any{map[string]any{"nodeId": nodeIDString(nodeID), "statusCode": statusOf(status)}})
		},
	}
}

func writeValue(ctx context.Context, c *client.Client, id ua.NodeID, value ua.Variant, indexRange string) (ua.StatusCode, error) {
	dv, ok := value.(ua.DataValue)
	if !ok {
		dv = ua.DataValue{Value: value}
	}
	resp, err := c.Write(ctx, &ua.WriteRequest{NodesToWrite: []ua.WriteValue{{NodeID: id, AttributeID: ua.AttributeIDValue, IndexRange: indexRange, Value: dv}}})
	if err != nil {
		return 0, err
	}
	if len(resp.Results) != 1 {
		return 0, ua.BadUnknownResponse
	}
	return resp.Results[0], nil
}

func browseCommand(fs *flag.FlagSet) command {
	node := fs.String("node", "i=85", "starting node")
	maxRefs := fs.Uint("max-refs", 0, "maximum references per Browse request")
	var ref nodeRef
	return command{
		validate: func() (err error) { ref, err = parseNodeRef(*node); return err },
		run: func(ctx context.Context, c *client.Client) outcome {
			nodeID, failed := resolve(ctx, c, ref)
			if failed != nil {
				return *failed
			}
			resp, err := c.Browse(ctx, &ua.BrowseRequest{
				RequestedMaxReferencesPerNode: uint32(*maxRefs),
				NodesToBrowse: []ua.BrowseDescription{{
					NodeID: nodeID, BrowseDirection: ua.BrowseDirectionForward, ReferenceTypeID: ua.ReferenceTypeIDHierarchicalReferences,
					IncludeSubtypes: true, ResultMask: uint32(ua.BrowseResultMaskAll),
				}},
			})
			if err != nil {
				return classify(err)
			}
			page := resp.Results
			results := []any{}
			for {
				if len(page) != 1 {
					return countMismatch("Browse", len(page), 1)
				}
				if !isGood(page[0].StatusCode) {
					return serviceBad(page[0].StatusCode, results)
				}
				results = append(results, browseRefs(page[0].References)...)
				if page[0].ContinuationPoint == "" {
					return outcome{results: results}
				}
				next, err := c.BrowseNext(ctx, &ua.BrowseNextRequest{ContinuationPoints: []ua.ByteString{page[0].ContinuationPoint}})
				if err != nil {
					return classify(err)
				}
				page = next.Results
			}
		},
	}
}

func browseRefs(refs []ua.ReferenceDescription) []any {
	results := make([]any, len(refs))
	for i, ref := range refs {
		results[i] = map[string]any{
			"referenceTypeId": nodeIDString(ref.ReferenceTypeID),
			"isForward":       ref.IsForward,
			"nodeId":          nodeIDString(ref.NodeID.NodeID),
			"browseName":      encodeValue(ref.BrowseName),
			"displayName":     localizedText(ref.DisplayName),
			"nodeClass":       ref.NodeClass.String(),
		}
	}
	return results
}

func translateCommand(fs *flag.FlagSet) command {
	start := fs.String("starting-node", "i=85", "starting node")
	path := fs.String("path", "", "BrowseNames separated by dots")
	namespace := fs.Uint("namespace", 0, "namespace index of every BrowseName")
	var ref nodeRef
	return command{
		validate: func() (err error) {
			if *path == "" {
				return errors.New("--path is required")
			}
			if *namespace > math.MaxUint16 {
				return errors.New("--namespace is a UInt16")
			}
			ref, err = parseNodeRef(*start)
			return err
		},
		run: func(ctx context.Context, c *client.Client) outcome {
			nodeID, failed := resolve(ctx, c, ref)
			if failed != nil {
				return *failed
			}
			var elements []ua.RelativePathElement
			for _, name := range strings.Split(*path, ".") {
				elements = append(elements, ua.RelativePathElement{
					ReferenceTypeID: ua.ReferenceTypeIDHierarchicalReferences, IncludeSubtypes: true,
					TargetName: ua.QualifiedName{NamespaceIndex: uint16(*namespace), Name: name},
				})
			}
			resp, err := c.TranslateBrowsePathsToNodeIDs(ctx, &ua.TranslateBrowsePathsToNodeIDsRequest{
				BrowsePaths: []ua.BrowsePath{{StartingNode: nodeID, RelativePath: ua.RelativePath{Elements: elements}}},
			})
			if err != nil {
				return classify(err)
			}
			if len(resp.Results) != 1 {
				return countMismatch("TranslateBrowsePathsToNodeIds", len(resp.Results), 1)
			}
			targets := []any{}
			for _, target := range resp.Results[0].Targets {
				targets = append(targets, nodeIDString(target.TargetID.NodeID))
			}
			status := resp.Results[0].StatusCode
			return itemsEnd(status, []any{map[string]any{"statusCode": statusOf(status), "targets": targets}})
		},
	}
}

func callCommand(fs *flag.FlagSet) command {
	object := fs.String("object", "", "NodeId of the object")
	method := fs.String("method", "", "NodeId of the method")
	var inputs repeated
	fs.Var(&inputs, "input", "input argument Type:value, repeatable")
	var refs []nodeRef
	return command{
		validate: func() (err error) { refs, err = parseRefs([]string{*object, *method}); return err },
		run: func(ctx context.Context, c *client.Client) outcome {
			ids, failed := resolveAll(ctx, c, refs)
			if failed != nil {
				return *failed
			}
			args := make([]ua.Variant, len(inputs))
			for i, input := range inputs {
				typ, lit, _ := strings.Cut(input, ":")
				args[i] = literalValue(typ, lit)
			}
			res, err := callMethod(ctx, c, ids[0], ids[1], args)
			if err != nil {
				return classify(err)
			}
			outputs := make([]any, len(res.OutputArguments))
			for i, v := range res.OutputArguments {
				outputs[i] = encodeValue(v)
			}
			return itemsEnd(res.StatusCode, []any{map[string]any{
				"objectNodeId": nodeIDString(ids[0]), "methodNodeId": nodeIDString(ids[1]),
				"statusCode": statusOf(res.StatusCode), "outputArguments": outputs,
			}})
		},
	}
}

func callMethod(ctx context.Context, c *client.Client, object, method ua.NodeID, args []ua.Variant) (ua.CallMethodResult, error) {
	resp, err := c.Call(ctx, &ua.CallRequest{MethodsToCall: []ua.CallMethodRequest{{ObjectID: object, MethodID: method, InputArguments: args}}})
	if err != nil {
		return ua.CallMethodResult{}, err
	}
	if len(resp.Results) != 1 {
		return ua.CallMethodResult{}, ua.BadUnknownResponse
	}
	return resp.Results[0], nil
}

func registerCommand(fs *flag.FlagSet) command {
	var nodes repeated
	var refs []nodeRef
	fs.Var(&nodes, "node", "NodeId, repeatable")
	return command{
		validate: func() (err error) { refs, err = parseRefs(nodes); return err },
		run: func(ctx context.Context, c *client.Client) outcome {
			ids, failed := resolveAll(ctx, c, refs)
			if failed != nil {
				return *failed
			}
			reg, err := c.RegisterNodes(ctx, &ua.RegisterNodesRequest{NodesToRegister: ids})
			if err != nil {
				return classify(err)
			}
			if len(reg.RegisteredNodeIDs) != len(ids) {
				return countMismatch("RegisterNodes", len(reg.RegisteredNodeIDs), len(ids))
			}
			values, err := readValues(ctx, c, reg.RegisteredNodeIDs, "")
			if err != nil {
				return classify(err)
			}
			unregistered := ua.Good
			if _, err := c.UnregisterNodes(ctx, &ua.UnregisterNodesRequest{NodesToUnregister: reg.RegisteredNodeIDs}); err != nil {
				unregistered = classify(err).status
			}
			return registerResults(ids, reg.RegisteredNodeIDs, values, unregistered)
		},
	}
}

// registerResults are the results of `register-nodes`: one per requested node, in
// request order, read through its alias.
func registerResults(ids, aliases []ua.NodeID, dvs []ua.DataValue, unregistered ua.StatusCode) outcome {
	if len(dvs) != len(ids) {
		return countMismatch("Read", len(dvs), len(ids))
	}
	results := make([]any, len(ids))
	bad := unregistered
	for i, dv := range dvs {
		r := map[string]any{
			"nodeId": nodeIDString(ids[i]), "registeredNodeId": nodeIDString(aliases[i]),
			"statusCode": statusOf(dv.StatusCode), "unregisterStatusCode": statusOf(unregistered),
		}
		if isGood(dv.StatusCode) {
			typed(r, dv.Value)
		} else if isGood(bad) {
			bad = dv.StatusCode
		}
		results[i] = r
	}
	return itemsEnd(bad, results)
}

// specifiedVariableAttributes says which VariableAttributes AddNodes sets (Part 4
// §7.24.1): AccessLevel, DataType, Description, DisplayName, UserAccessLevel, Value and
// ValueRank.
const specifiedVariableAttributes = 1<<0 | 1<<4 | 1<<5 | 1<<6 | 1<<17 | 1<<19 | 1<<21

func nodeManagementCommand(fs *flag.FlagSet) command {
	parent := fs.String("parent", "", "parent node")
	node := fs.String("node", "", "NodeId of the new Variable")
	name := fs.String("browse-name", "InteropAdded", "BrowseName and DisplayName")
	value := fs.Int("value", 42, "initial Int32 value")
	var refs []nodeRef
	return command{
		validate: func() (err error) {
			if *value < math.MinInt32 || *value > math.MaxInt32 {
				return errors.New("--value is an Int32")
			}
			refs, err = parseRefs([]string{*parent, *node})
			return err
		},
		run: func(ctx context.Context, c *client.Client) outcome {
			ids, failed := resolveAll(ctx, c, refs)
			if failed != nil {
				return *failed
			}
			return addReadDelete(ctx, c, ids[0], ids[1], *name, int32(*value))
		},
	}
}

func addReadDelete(ctx context.Context, c *client.Client, parent, node ua.NodeID, name string, value int32) outcome {
	added, err := c.AddNodes(ctx, &ua.AddNodesRequest{NodesToAdd: []ua.AddNodesItem{{
		ParentNodeID: ua.ExpandedNodeID{NodeID: parent}, ReferenceTypeID: ua.ReferenceTypeIDHasComponent,
		RequestedNewNodeID: ua.ExpandedNodeID{NodeID: node}, NodeClass: ua.NodeClassVariable,
		BrowseName:     ua.QualifiedName{NamespaceIndex: namespaceOf(node), Name: name},
		TypeDefinition: ua.ExpandedNodeID{NodeID: ua.VariableTypeIDBaseDataVariableType},
		NodeAttributes: ua.VariableAttributes{
			SpecifiedAttributes: specifiedVariableAttributes, DisplayName: ua.LocalizedText{Text: name},
			Value: value, DataType: ua.DataTypeIDInt32, ValueRank: ua.ValueRankScalar,
			AccessLevel: ua.AccessLevelsCurrentRead, UserAccessLevel: ua.AccessLevelsCurrentRead,
		},
	}}})
	if err != nil {
		return classify(err)
	}
	if len(added.Results) != 1 {
		return countMismatch("AddNodes", len(added.Results), 1)
	}
	result := map[string]any{"parentNodeId": nodeIDString(parent), "requestedNodeId": nodeIDString(node), "addStatusCode": statusOf(added.Results[0].StatusCode)}
	results := []any{result}
	if status := added.Results[0].StatusCode; !isGood(status) {
		return serviceBad(status, results)
	}
	id := added.Results[0].AddedNodeID
	result["addedNodeId"] = nodeIDString(id)

	read, err := readValues(ctx, c, []ua.NodeID{id}, "")
	if err == nil && len(read) != 1 {
		err = ua.BadUnknownResponse
	}
	if err != nil {
		return withResults(classify(err), results)
	}
	result["readStatusCode"] = statusOf(read[0].StatusCode)
	typed(result, read[0].Value)
	deleted, err := c.DeleteNodes(ctx, &ua.DeleteNodesRequest{NodesToDelete: []ua.DeleteNodesItem{{NodeID: id, DeleteTargetReferences: true}}})
	if err == nil && len(deleted.Results) != 1 {
		err = ua.BadUnknownResponse
	}
	if err != nil {
		return withResults(classify(err), results)
	}
	result["deleteStatusCode"] = statusOf(deleted.Results[0])
	after, err := readValues(ctx, c, []ua.NodeID{id}, "")
	if err == nil && len(after) != 1 {
		err = ua.BadUnknownResponse
	}
	if err != nil {
		return withResults(classify(err), results)
	}
	result["readAfterDeleteStatusCode"] = statusOf(after[0].StatusCode)
	switch {
	case !isGood(read[0].StatusCode):
		return serviceBad(read[0].StatusCode, results)
	case !isGood(deleted.Results[0]):
		return serviceBad(deleted.Results[0], results)
	case read[0].Value != value:
		return withResults(failure(exitService, "service", "the value read back is another one", ua.BadUnexpectedError), results)
	case !isBad(after[0].StatusCode):
		return withResults(failure(exitService, "service", "the node is still there after DeleteNodes", ua.BadUnexpectedError), results)
	}
	return outcome{results: results}
}

func namespaceOf(id ua.NodeID) uint16 {
	switch n := id.(type) {
	case ua.NodeIDNumeric:
		return n.NamespaceIndex
	case ua.NodeIDString:
		return n.NamespaceIndex
	case ua.NodeIDGUID:
		return n.NamespaceIndex
	case ua.NodeIDOpaque:
		return n.NamespaceIndex
	}
	return 0
}

// withResults is an outcome with the results of the command so far.
func withResults(res outcome, results []any) outcome {
	res.results = results
	return res
}

func base64Bytes(s string) (ua.ByteString, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	return ua.ByteString(b), err
}

// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/awcullen/opcua/client"
	"github.com/awcullen/opcua/ua"
)

// historyTime is a --start or --end. Without one, the null DateTime.
func historyTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	return time.Parse(time.RFC3339Nano, s)
}

// continuationJSON is a continuation point in a result: Base64 or null.
func continuationJSON(cp ua.ByteString) any {
	if cp == "" {
		return nil
	}
	return encodeValue(cp)
}

// historyReader is one HistoryRead of a node, whatever its details are.
type historyReader struct {
	c          *client.Client
	details    ua.ExtensionObject
	timestamps ua.TimestampsToReturn
	nodeID     ua.NodeID
	items      func(data ua.ExtensionObject) ([]any, error)
	// itemsKey names the items in the result: values or events.
	itemsKey string
}

// page reads one page, or releases a continuation point. A fault of the service is the
// error; the status of the node is in the result.
func (h *historyReader) page(ctx context.Context, cp ua.ByteString, release bool) (ua.HistoryReadResult, error) {
	resp, err := h.c.HistoryRead(ctx, &ua.HistoryReadRequest{
		HistoryReadDetails: h.details, TimestampsToReturn: h.timestamps, ReleaseContinuationPoints: release,
		NodesToRead: []ua.HistoryReadValueID{{NodeID: h.nodeID, ContinuationPoint: cp}},
	})
	if err != nil {
		return ua.HistoryReadResult{}, err
	}
	if len(resp.Results) != 1 {
		return ua.HistoryReadResult{}, ua.BadUnknownResponse
	}
	return resp.Results[0], nil
}

// nodeResult is the result of one node without a scenario.
func (h *historyReader) nodeResult(ctx context.Context, cp ua.ByteString, release bool) (map[string]any, ua.StatusCode, error) {
	r, err := h.page(ctx, cp, release)
	if err != nil {
		return nil, 0, err
	}
	items := []any{}
	if !release {
		if items, err = h.items(r.HistoryData); err != nil {
			return nil, 0, err
		}
	}
	return map[string]any{
		"nodeId": nodeIDString(h.nodeID), "statusCode": statusOf(r.StatusCode),
		"continuationPoint": continuationJSON(r.ContinuationPoint), h.itemsKey: items,
	}, r.StatusCode, nil
}

// continueScenario pages to the end, releases the last continuation point the server
// returned and sends it once more (§1, --scenario continue).
func (h *historyReader) continueScenario(ctx context.Context, maxPages int) (map[string]any, ua.StatusCode, error) {
	pages := []any{}
	all := []any{}
	var cp, last ua.ByteString
	status := ua.Good
	for n := 0; n < maxPages; n++ {
		r, err := h.page(ctx, cp, false)
		if err != nil {
			return nil, 0, err
		}
		items, err := h.items(r.HistoryData)
		if err != nil {
			return nil, 0, err
		}
		status = r.StatusCode
		pages = append(pages, map[string]any{"statusCode": statusOf(r.StatusCode), "continuationPoint": continuationJSON(r.ContinuationPoint), h.itemsKey: items})
		all = append(all, items...)
		cp = r.ContinuationPoint
		if cp == "" {
			break
		}
		last = cp
	}
	result := map[string]any{
		"nodeId": nodeIDString(h.nodeID), "statusCode": statusOf(status), "continuationPoint": continuationJSON(cp),
		h.itemsKey: all, "scenario": "continue", "pages": pages, "releaseStatusCode": nil, "reuseAfterReleaseStatusCode": nil,
	}
	if h.itemsKey == "values" { // raw: the pages are the result (§ history-read flags)
		delete(result, "statusCode")
		delete(result, "continuationPoint")
		delete(result, h.itemsKey)
	}
	if last == "" {
		return result, status, nil
	}
	released, err := h.page(ctx, last, true)
	if err != nil {
		return nil, 0, err
	}
	result["releaseStatusCode"] = statusOf(released.StatusCode)
	r, err := h.page(ctx, last, false)
	if err != nil {
		return nil, 0, err
	}
	result["reuseAfterReleaseStatusCode"] = statusOf(r.StatusCode)
	return result, status, nil
}

// historyEnd is the outcome of a read: 4 for a Bad node, and the results either way.
func historyEnd(status ua.StatusCode, results []any) outcome {
	if isBad(status) {
		return serviceBad(status, results)
	}
	return outcome{results: results}
}

// dataValues are the items of a raw read (§4 history-read).
func dataValues(data ua.ExtensionObject) ([]any, error) {
	values := []any{}
	if data == nil {
		return values, nil
	}
	switch history := data.(type) {
	case ua.HistoryData:
		for _, dv := range history.DataValues {
			values = append(values, dataValueJSON(dv))
		}
	case ua.HistoryModifiedData:
		if len(history.ModificationInfos) != len(history.DataValues) {
			return nil, fmt.Errorf("HistoryModifiedData with %d values and %d ModificationInfos", len(history.DataValues), len(history.ModificationInfos))
		}
		for i, dv := range history.DataValues {
			value, info := dataValueJSON(dv), history.ModificationInfos[i]
			value["modification"] = map[string]any{
				"modificationTime": timeString(info.ModificationTime), "updateType": int(info.UpdateType), "userName": info.UserName,
			}
			values = append(values, value)
		}
	default:
		return nil, fmt.Errorf("HistoryData of type %T", data)
	}
	return values, nil
}

// requestTimes are the --at-time flags.
func requestTimes(flags []string) ([]time.Time, error) {
	times := make([]time.Time, len(flags))
	for i, s := range flags {
		t, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			return nil, fmt.Errorf("--at-time: %w", err)
		}
		times[i] = t
	}
	return times, nil
}

// historyFlags are the flags history-read and history-read-events share.
type historyFlags struct {
	start, end, continuation, timestamps, scenario *string
	numValues                                      *uint
	release                                        *bool

	startTime, endTime time.Time
	point              ua.ByteString
	ts                 ua.TimestampsToReturn
}

func defineHistoryFlags(fs *flag.FlagSet) *historyFlags {
	return &historyFlags{
		start: fs.String("start", "", "start time"), end: fs.String("end", "", "end time"),
		numValues:    fs.Uint("num-values", 0, "NumValuesPerNode"),
		continuation: fs.String("continuation-point", "", "continuation point"),
		release:      fs.Bool("release-continuation-point", false, "release it instead of reading"),
		timestamps:   fs.String("timestamps", "Both", "TimestampsToReturn"),
		scenario:     fs.String("scenario", "", "continue"),
	}
}

func (f *historyFlags) validate() (err error) {
	if *f.scenario != "" && *f.scenario != "continue" {
		return errors.New("--scenario: " + *f.scenario)
	}
	ok := false
	for name, ts := range timestampNames {
		if strings.EqualFold(name, *f.timestamps) {
			f.ts, ok = ts, true
		}
	}
	if !ok {
		return errors.New("--timestamps: " + *f.timestamps)
	}
	if *f.numValues > math.MaxUint32 {
		return errors.New("--num-values is a UInt32")
	}
	if f.startTime, err = historyTime(*f.start); err != nil {
		return fmt.Errorf("--start: %w", err)
	}
	if f.endTime, err = historyTime(*f.end); err != nil {
		return fmt.Errorf("--end: %w", err)
	}
	if f.point, err = base64Bytes(*f.continuation); err != nil {
		return fmt.Errorf("--continuation-point: %w", err)
	}
	if *f.release && f.point == "" {
		return errors.New("--release-continuation-point needs --continuation-point")
	}
	return nil
}

// read is one node of a history command.
func (f *historyFlags) read(ctx context.Context, h *historyReader, maxPages int) (map[string]any, ua.StatusCode, error) {
	h.timestamps = f.ts
	if *f.scenario == "continue" {
		return h.continueScenario(ctx, maxPages)
	}
	return h.nodeResult(ctx, f.point, *f.release)
}

func historyReadCommand(fs *flag.FlagSet) command {
	node := fs.String("node", "", "node to read")
	bounds := fs.Bool("return-bounds", false, "ReturnBounds")
	modified := fs.Bool("modified", false, "IsReadModified")
	simple := fs.Bool("use-simple-bounds", false, "UseSimpleBounds of --at-time")
	aggregate := fs.String("aggregate", "", "AggregateType: ReadProcessedDetails")
	interval := fs.Float64("processing-interval-ms", 0, "ProcessingInterval of --aggregate")
	var atTimes repeated
	fs.Var(&atTimes, "at-time", "a time of ReadAtTimeDetails, repeatable")
	flags := defineHistoryFlags(fs)
	var ref, aggregateRef nodeRef
	var times []time.Time
	return command{
		validate: func() (err error) {
			if *flags.scenario == "continue" && *flags.numValues == 0 {
				*flags.numValues = 2
			}
			if err := flags.validate(); err != nil {
				return err
			}
			kinds := 0
			for _, set := range []bool{*modified, len(atTimes) > 0, *aggregate != ""} {
				if set {
					kinds++
				}
			}
			if kinds > 1 {
				return errors.New("--modified, --at-time and --aggregate exclude each other")
			}
			if times, err = requestTimes(atTimes); err != nil {
				return err
			}
			if *aggregate != "" {
				if aggregateRef, err = parseNodeRef(*aggregate); err != nil {
					return err
				}
			}
			ref, err = parseNodeRef(*node)
			return err
		},
		run: func(ctx context.Context, c *client.Client) outcome {
			nodeID, failed := resolve(ctx, c, ref)
			if failed != nil {
				return *failed
			}
			var details ua.ExtensionObject
			switch {
			case len(times) > 0:
				details = ua.ReadAtTimeDetails{ReqTimes: times, UseSimpleBounds: *simple}
			case *aggregate != "":
				aggregateID, failed := resolve(ctx, c, aggregateRef)
				if failed != nil {
					return *failed
				}
				details = ua.ReadProcessedDetails{
					StartTime: flags.startTime, EndTime: flags.endTime, ProcessingInterval: *interval, AggregateType: []ua.NodeID{aggregateID},
					AggregateConfiguration: ua.AggregateConfiguration{UseServerCapabilitiesDefaults: true},
				}
			default:
				details = ua.ReadRawModifiedDetails{
					IsReadModified: *modified, StartTime: flags.startTime, EndTime: flags.endTime, NumValuesPerNode: uint32(*flags.numValues), ReturnBounds: *bounds,
				}
			}
			result, status, err := flags.read(ctx, &historyReader{c: c, details: details, nodeID: nodeID, items: dataValues, itemsKey: "values"}, 64)
			if err != nil {
				return classify(err)
			}
			return historyEnd(status, []any{result})
		},
	}
}

// defaultEventSelect are the SelectClauses of history-read-events without --select.
var defaultEventSelect = []string{"EventId", "EventType", "SourceNode", "SourceName", "Time", "ReceiveTime", "Message", "Severity"}

// selectOperands turns --select paths into operands.
func selectOperands(paths []string) ([]ua.SimpleAttributeOperand, error) {
	clauses := make([]ua.SimpleAttributeOperand, len(paths))
	for i, path := range paths {
		clause, err := selectOperand(path)
		if err != nil {
			return nil, err
		}
		clauses[i] = clause
	}
	return clauses, nil
}

func historyReadEventsCommand(fs *flag.FlagSet) command {
	var nodes, selects repeated
	fs.Var(&nodes, "node", "event notifier, repeatable")
	fs.Var(&selects, "select", "SelectClause, repeatable")
	maxPages := fs.Int("max-pages", 8, "most requests of the scenario")
	flags := defineHistoryFlags(fs)
	filter := defineEventFilter(fs)
	var refs []nodeRef
	var clauses []ua.SimpleAttributeOperand
	return command{
		validate: func() (err error) {
			if len(selects) == 0 {
				selects = defaultEventSelect
			}
			if clauses, err = selectOperands(selects); err != nil {
				return err
			}
			if err := errors.Join(flags.validate(), filter.validate()); err != nil {
				return err
			}
			if flags.point != "" && len(nodes) != 1 {
				return errors.New("--continuation-point needs one --node")
			}
			refs, err = parseRefs(nodes)
			return err
		},
		run: func(ctx context.Context, c *client.Client) outcome {
			where, failed := filter.whereClause(ctx, c)
			if failed != nil {
				return *failed
			}
			ids, failed := resolveAll(ctx, c, refs)
			if failed != nil {
				return *failed
			}
			details := ua.ReadEventDetails{
				NumValuesPerNode: uint32(*flags.numValues), StartTime: flags.startTime, EndTime: flags.endTime,
				Filter: ua.EventFilter{SelectClauses: clauses, WhereClause: where},
			}
			events := func(data ua.ExtensionObject) ([]any, error) { return historyEvents(selects, data) }
			results := make([]any, 0, len(ids))
			bad := ua.Good
			for _, nodeID := range ids {
				result, status, err := flags.read(ctx, &historyReader{c: c, details: details, nodeID: nodeID, items: events, itemsKey: "events"}, *maxPages)
				if err != nil {
					return classify(err)
				}
				result["selectClauses"] = selects
				results = append(results, result)
				if !isBad(bad) && isBad(status) {
					bad = status
				}
			}
			return historyEnd(bad, results)
		},
	}
}

// historyEvents are the items of an event read (§4 history-read-events).
func historyEvents(names []string, data ua.ExtensionObject) ([]any, error) {
	events := []any{}
	if data == nil {
		return events, nil
	}
	history, ok := data.(ua.HistoryEvent)
	if !ok {
		return nil, fmt.Errorf("HistoryData of type %T", data)
	}
	for _, ev := range history.Events {
		events = append(events, map[string]any{"fields": eventFields(names, ev.EventFields)})
	}
	return events, nil
}

// orderedKeys are the keys of a JSON object in the order of the document, for the
// default SelectClauses of history-update-events.
func orderedKeys(doc string) ([]string, error) {
	dec := json.NewDecoder(strings.NewReader(doc))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, fmt.Errorf("--event: not a JSON object: %q", doc)
	}
	var keys []string
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		keys = append(keys, tok.(string))
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return nil, err
		}
	}
	return keys, nil
}

// eventValue is a field of --event (§1 history-update-events) as a Variant.
func eventValue(ctx context.Context, c *client.Client, raw json.RawMessage) (ua.Variant, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	switch x := v.(type) {
	case string, bool:
		return x, nil
	case json.Number:
		if n, err := strconv.ParseInt(x.String(), 10, 32); err == nil {
			return int32(n), nil
		}
		return x.Float64()
	case map[string]any:
		if typ, ok := x["type"].(string); ok {
			return typedEventValue(ctx, c, typ, x["value"])
		}
		return localizedValue(x), nil
	}
	return nil, fmt.Errorf("--event: cannot read the value %s", raw)
}

func localizedValue(x map[string]any) ua.LocalizedText {
	locale, _ := x["locale"].(string)
	text, _ := x["text"].(string)
	return ua.LocalizedText{Text: text, Locale: locale}
}

// typedEventValue is a {"type", "value"} field.
func typedEventValue(ctx context.Context, c *client.Client, typ string, value any) (ua.Variant, error) {
	object, isObject := value.(map[string]any)
	switch {
	case typ == "NodeId":
		s, _ := value.(string)
		ref, err := parseNodeRef(s)
		if err != nil {
			return nil, err
		}
		nodeID, failed := resolve(ctx, c, ref)
		if failed != nil {
			return nil, errors.New(failed.err.Message)
		}
		return nodeID, nil
	case typ == "LocalizedText" && isObject:
		return localizedValue(object), nil
	case typ == "LocalizedText":
		s, _ := value.(string)
		return ua.LocalizedText{Text: s}, nil
	case typ == "QualifiedName" && isObject:
		value = fmt.Sprintf("%v:%v", object["ns"], object["name"])
	case typ == "StatusCode" && isObject:
		value = object["code"]
	}
	parsed, err := parseLiteral(typ, fmt.Sprint(value))
	if err != nil {
		return nil, fmt.Errorf("--event: %s: %w", typ, err)
	}
	return parsed, nil
}

// eventData is the UpdateEventDetails content of the --event documents. The fields
// are in --select order; a path an event does not have is a null Variant.
func eventData(ctx context.Context, c *client.Client, selects []string, events []string) ([]ua.HistoryEventFieldList, *outcome) {
	lists := make([]ua.HistoryEventFieldList, len(events))
	for i, doc := range events {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal([]byte(doc), &fields); err != nil {
			res := inputError("--event: " + err.Error())
			return nil, &res
		}
		values := make([]ua.Variant, len(selects))
		for j, path := range selects {
			raw, ok := fields[path]
			if !ok {
				continue
			}
			v, err := eventValue(ctx, c, raw)
			if err != nil {
				res := inputError(err.Error())
				return nil, &res
			}
			values[j] = v
		}
		lists[i] = ua.HistoryEventFieldList{EventFields: values}
	}
	return lists, nil
}

var performTypes = map[string]ua.PerformUpdateType{
	"insert": ua.PerformUpdateTypeInsert, "replace": ua.PerformUpdateTypeReplace, "update": ua.PerformUpdateTypeUpdate,
}

func historyUpdateEventsCommand(fs *flag.FlagSet) command {
	node := fs.String("node", "", "historizing notifier")
	perform := fs.String("perform", "", "insert, replace, update or delete")
	var selects, events, eventIDs repeated
	fs.Var(&selects, "select", "SelectClause, repeatable")
	fs.Var(&events, "event", "EventData entry, repeatable")
	fs.Var(&eventIDs, "event-id", "EventId, repeatable")
	var ref nodeRef
	var clauses []ua.SimpleAttributeOperand
	var ids []ua.ByteString
	return command{
		validate: func() (err error) {
			if ref, err = parseNodeRef(*node); err != nil {
				return err
			}
			if *perform == "delete" {
				for _, s := range eventIDs {
					id, err := base64Bytes(s)
					if err != nil {
						return fmt.Errorf("--event-id: %w", err)
					}
					ids = append(ids, id)
				}
				return nil
			}
			if _, ok := performTypes[*perform]; !ok {
				return errors.New("--perform: " + *perform)
			}
			derived := len(selects) == 0 // the paths come from the events
			for _, doc := range events {
				keys, err := orderedKeys(doc)
				if err != nil {
					return err
				}
				for _, key := range keys {
					if slices.Contains(selects, key) {
						continue
					}
					if !derived {
						return fmt.Errorf("--event: %s is not a --select path", key)
					}
					selects = append(selects, key)
				}
			}
			clauses, err = selectOperands(selects)
			return err
		},
		run: func(ctx context.Context, c *client.Client) outcome {
			nodeID, failed := resolve(ctx, c, ref)
			if failed != nil {
				return *failed
			}
			var details ua.ExtensionObject = ua.DeleteEventDetails{NodeID: nodeID, EventIDs: ids}
			if *perform != "delete" {
				data, failed := eventData(ctx, c, selects, events)
				if failed != nil {
					return *failed
				}
				details = ua.UpdateEventDetails{
					NodeID: nodeID, PerformInsertReplace: performTypes[*perform], Filter: ua.EventFilter{SelectClauses: clauses}, EventData: data,
				}
			}
			return historyUpdate(ctx, c, nodeID, *perform, details)
		},
	}
}

// historyValue is a --value of history-update-data: <literal>@<source timestamp>.
func historyValue(typ, s string) (ua.DataValue, error) {
	at := strings.LastIndex(s, "@")
	if at < 0 {
		return ua.DataValue{}, errors.New("--value: want <literal>@<source timestamp>")
	}
	t, err := time.Parse(time.RFC3339Nano, s[at+1:])
	if err != nil {
		return ua.DataValue{}, fmt.Errorf("--value: %w", err)
	}
	v, err := parseLiteral(typ, s[:at])
	if err != nil {
		return ua.DataValue{}, fmt.Errorf("--value: %w", err)
	}
	return ua.DataValue{Value: v, SourceTimestamp: t}, nil
}

func historyUpdateDataCommand(fs *flag.FlagSet) command {
	node := fs.String("node", "", "historizing variable")
	perform := fs.String("perform", "", "insert, replace, update or delete")
	typ := fs.String("type", "Double", "type of the values")
	start := fs.String("start", "", "StartTime of a delete")
	end := fs.String("end", "", "EndTime of a delete")
	modified := fs.Bool("modified", false, "IsDeleteModified")
	var literals, atTimes repeated
	fs.Var(&literals, "value", "<literal>@<source timestamp>, repeatable")
	fs.Var(&atTimes, "at-time", "a time of DeleteAtTimeDetails, repeatable")
	var ref nodeRef
	var values []ua.DataValue
	var times []time.Time
	var startTime, endTime time.Time
	return command{
		validate: func() (err error) {
			if ref, err = parseNodeRef(*node); err != nil {
				return err
			}
			if *perform == "delete" {
				if times, err = requestTimes(atTimes); err != nil || len(times) > 0 {
					return err
				}
				if *start == "" || *end == "" {
					return errors.New("--perform delete needs --at-time, or --start and --end")
				}
				if startTime, err = historyTime(*start); err != nil {
					return fmt.Errorf("--start: %w", err)
				}
				if endTime, err = historyTime(*end); err != nil {
					return fmt.Errorf("--end: %w", err)
				}
				return nil
			}
			if _, ok := performTypes[*perform]; !ok {
				return errors.New("--perform: " + *perform)
			}
			if len(literals) == 0 {
				return errors.New("--perform " + *perform + " needs --value")
			}
			for _, s := range literals {
				v, err := historyValue(*typ, s)
				if err != nil {
					return err
				}
				values = append(values, v)
			}
			return nil
		},
		run: func(ctx context.Context, c *client.Client) outcome {
			nodeID, failed := resolve(ctx, c, ref)
			if failed != nil {
				return *failed
			}
			var details ua.ExtensionObject
			switch {
			case *perform != "delete":
				details = ua.UpdateDataDetails{NodeID: nodeID, PerformInsertReplace: performTypes[*perform], UpdateValues: values}
			case len(times) > 0:
				details = ua.DeleteAtTimeDetails{NodeID: nodeID, ReqTimes: times}
			default:
				details = ua.DeleteRawModifiedDetails{NodeID: nodeID, IsDeleteModified: *modified, StartTime: startTime, EndTime: endTime}
			}
			return historyUpdate(ctx, c, nodeID, *perform, details)
		},
	}
}

// historyUpdate sends one HistoryUpdateDetails; its result is that of
// history-update-events and history-update-data (§4).
func historyUpdate(ctx context.Context, c *client.Client, nodeID ua.NodeID, perform string, details ua.ExtensionObject) outcome {
	resp, err := c.HistoryUpdate(ctx, &ua.HistoryUpdateRequest{HistoryUpdateDetails: []ua.ExtensionObject{details}})
	if err != nil {
		return classify(err)
	}
	if len(resp.Results) != 1 {
		return countMismatch("HistoryUpdate", len(resp.Results), 1)
	}
	r := resp.Results[0]
	operations := make([]any, len(r.OperationResults))
	for i, status := range r.OperationResults {
		operations[i] = statusOf(status)
	}
	return historyEnd(r.StatusCode, []any{map[string]any{
		"nodeId": nodeIDString(nodeID), "performUpdateType": strings.ToUpper(perform[:1]) + perform[1:],
		"statusCode": statusOf(r.StatusCode), "operationResults": operations,
	}})
}

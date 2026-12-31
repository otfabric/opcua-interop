// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"crypto/rand"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/awcullen/opcua/server"
	"github.com/awcullen/opcua/ua"
)

// historian is the archive of the fixture (docs/FIXTURES.md "History (events)" and
// History.Temperature). The stack has the services and leaves the archive, the paging and
// the filters to this interface. It is read only.
type historian struct {
	isSubtype func(subtype, supertype ua.NodeID) bool

	mu     sync.Mutex
	values map[ua.NodeID][]ua.DataValue
	events map[ua.NodeID][]*ua.BaseEvent
	// pages are the continuation points: what is left of a read.
	pages map[ua.ByteString]page
}

type page struct {
	node  ua.NodeID
	rest  []any
	limit int
}

var _ server.HistoryReadWriter = (*historian)(nil)

// maxPages bounds the continuation points that nobody came back for.
const maxPages = 100

// historyBase is the time of the first sample and of the first event.
var historyBase = time.Date(2026, 7, 24, 10, 0, 0, 0, time.UTC)

func historyTimeOf(n int) time.Time { return historyBase.Add(time.Duration(n) * 5 * time.Second) }

func newHistorian() *historian {
	return &historian{values: map[ua.NodeID][]ua.DataValue{}, events: map[ua.NodeID][]*ua.BaseEvent{}, pages: map[ua.ByteString]page{}}
}

// addValues seeds five samples, 20 to 24.
func (h *historian) addValues(node ua.NodeID) {
	for n := range 5 {
		at := historyTimeOf(n)
		h.values[node] = append(h.values[node], ua.NewDataValue(float64(20+n), ua.Good, at, 0, at, 0))
	}
}

// addEvents seeds five events, the fourth a SystemEventType.
func (h *historian) addEvents(node ua.NodeID) {
	for n := range 5 {
		at := historyTimeOf(n)
		event := &ua.BaseEvent{
			EventID: ua.ByteString("hist-evt-" + strconv.Itoa(n)), EventType: ua.ObjectTypeIDBaseEventType, SourceNode: node, SourceName: historyEventsNode,
			Time: at, ReceiveTime: at, Message: english("history-event-" + strconv.Itoa(n)), Severity: uint16(100 * (n + 1)),
		}
		if n == 3 {
			event.EventType = ua.ObjectTypeIDSystemEventType
		}
		h.events[node] = append(h.events[node], event)
	}
}

// inRange selects the items between start and end, the later of the two excluded, newest
// first when end is before start. Without a start or an end the range is open there, and
// without a start it is read backwards.
func inRange[T any](items []T, at func(T) time.Time, start, end time.Time) []T {
	backwards := isNullTime(start) || (!isNullTime(end) && end.Before(start))
	from, to := start, end
	if backwards {
		from, to = end, start
	}
	var out []T
	for _, item := range items {
		t := at(item)
		if (!isNullTime(from) && t.Before(from)) || (!isNullTime(to) && !t.Before(to) && !(backwards && t.Equal(to))) || (backwards && !isNullTime(from) && t.Equal(from)) {
			continue
		}
		out = append(out, item)
	}
	if backwards {
		slices.Reverse(out)
	}
	return out
}

// read answers one node: the first page of a new read, the next one of a continuation
// point, or its release.
func (h *historian) read(node ua.HistoryReadValueID, release bool, limit uint32, start func() ([]any, ua.StatusCode), wrap func([]any) ua.ExtensionObject) ua.HistoryReadResult {
	h.mu.Lock()
	defer h.mu.Unlock()
	next := page{node: node.NodeID, limit: int(limit)}
	if node.ContinuationPoint != "" {
		known, ok := h.pages[node.ContinuationPoint]
		if !ok || known.node != node.NodeID {
			return ua.HistoryReadResult{StatusCode: ua.BadContinuationPointInvalid}
		}
		delete(h.pages, node.ContinuationPoint)
		if release {
			return ua.HistoryReadResult{StatusCode: ua.Good}
		}
		next = known
	} else {
		if release {
			return ua.HistoryReadResult{StatusCode: ua.BadContinuationPointInvalid}
		}
		items, status := start()
		if !isGood(status) {
			return ua.HistoryReadResult{StatusCode: status}
		}
		if len(items) == 0 {
			return ua.HistoryReadResult{StatusCode: ua.GoodNoData, HistoryData: wrap(nil)}
		}
		next.rest = items
	}
	items := next.rest
	result := ua.HistoryReadResult{StatusCode: ua.Good}
	if next.limit > 0 && len(items) > next.limit {
		if len(h.pages) >= maxPages {
			return ua.HistoryReadResult{StatusCode: ua.BadNoContinuationPoints}
		}
		items, next.rest = items[:next.limit], items[next.limit:]
		result.ContinuationPoint = ua.ByteString(rand.Text())
		h.pages[result.ContinuationPoint] = next
	}
	result.HistoryData = wrap(items)
	return result
}

func (h *historian) ReadRawModified(_ context.Context, nodes []ua.HistoryReadValueID, details ua.ReadRawModifiedDetails, ts ua.TimestampsToReturn, release bool) ([]ua.HistoryReadResult, ua.StatusCode) {
	results := make([]ua.HistoryReadResult, len(nodes))
	for i, node := range nodes {
		start := func() ([]any, ua.StatusCode) {
			values, ok := h.values[node.NodeID]
			if !ok || details.IsReadModified {
				return nil, ua.BadHistoryOperationUnsupported
			}
			var items []any
			for _, dv := range inRange(values, func(dv ua.DataValue) time.Time { return dv.SourceTimestamp }, details.StartTime, details.EndTime) {
				switch ts {
				case ua.TimestampsToReturnSource:
					dv.ServerTimestamp = time.Time{}
				case ua.TimestampsToReturnServer:
					dv.SourceTimestamp = time.Time{}
				}
				items = append(items, dv)
			}
			return items, ua.Good
		}
		results[i] = h.read(node, release, details.NumValuesPerNode, start, func(items []any) ua.ExtensionObject {
			data := ua.HistoryData{DataValues: []ua.DataValue{}}
			for _, item := range items {
				data.DataValues = append(data.DataValues, item.(ua.DataValue))
			}
			return data
		})
	}
	return results, ua.Good
}

func (h *historian) ReadEvent(_ context.Context, nodes []ua.HistoryReadValueID, details ua.ReadEventDetails, _ ua.TimestampsToReturn, release bool) ([]ua.HistoryReadResult, ua.StatusCode) {
	results := make([]ua.HistoryReadResult, len(nodes))
	for i, node := range nodes {
		start := func() ([]any, ua.StatusCode) {
			events, ok := h.events[node.NodeID]
			if !ok {
				return nil, ua.BadHistoryOperationUnsupported
			}
			var items []any
			for _, event := range inRange(events, func(e *ua.BaseEvent) time.Time { return e.Time }, details.StartTime, details.EndTime) {
				match, status := h.matches(event, details.Filter.WhereClause.Elements, 0)
				if !isGood(status) {
					return nil, status
				}
				if !match {
					continue
				}
				fields := make([]ua.Variant, len(details.Filter.SelectClauses))
				for j, clause := range details.Filter.SelectClauses {
					fields[j] = event.GetAttribute(clause)
				}
				items = append(items, ua.HistoryEventFieldList{EventFields: fields})
			}
			return items, ua.Good
		}
		results[i] = h.read(node, release, details.NumValuesPerNode, start, func(items []any) ua.ExtensionObject {
			data := ua.HistoryEvent{Events: []ua.HistoryEventFieldList{}}
			for _, item := range items {
				data.Events = append(data.Events, item.(ua.HistoryEventFieldList))
			}
			return data
		})
	}
	return results, ua.Good
}

// matches evaluates the WhereClauses of the contract (§1 history-read-events): OfType,
// Severity >= a UInt16, and an And of two elements. Any other is not supported.
func (h *historian) matches(event *ua.BaseEvent, elements []ua.ContentFilterElement, index int) (bool, ua.StatusCode) {
	if len(elements) == 0 {
		return true, ua.Good
	}
	element := elements[index]
	switch operands := element.FilterOperands; {
	case element.FilterOperator == ua.FilterOperatorOfType && len(operands) == 1:
		if literal, ok := operands[0].(ua.LiteralOperand); ok {
			if typ, ok := literal.Value.(ua.NodeID); ok {
				return event.EventType == typ || h.isSubtype(event.EventType, typ), ua.Good
			}
		}
	case element.FilterOperator == ua.FilterOperatorGreaterThanOrEqual && len(operands) == 2:
		field, isField := operands[0].(ua.SimpleAttributeOperand)
		literal, isLiteral := operands[1].(ua.LiteralOperand)
		if isField && isLiteral {
			value, ok := event.GetAttribute(field).(uint16)
			limit, okLimit := literal.Value.(uint16)
			if ok && okLimit {
				return value >= limit, ua.Good
			}
		}
	case element.FilterOperator == ua.FilterOperatorAnd && len(operands) == 2:
		all := true
		for _, operand := range operands {
			// An operand refers to a later element, which ends the recursion.
			ref, ok := operand.(ua.ElementOperand)
			if !ok || int64(ref.Index) <= int64(index) || int64(ref.Index) >= int64(len(elements)) {
				return false, ua.BadFilterOperandInvalid
			}
			match, status := h.matches(event, elements, int(ref.Index))
			if !isGood(status) {
				return false, status
			}
			all = all && match
		}
		return all, ua.Good
	}
	return false, ua.BadFilterOperatorUnsupported
}

func unsupported(nodes []ua.HistoryReadValueID) ([]ua.HistoryReadResult, ua.StatusCode) {
	results := make([]ua.HistoryReadResult, len(nodes))
	for i := range results {
		results[i].StatusCode = ua.BadHistoryOperationUnsupported
	}
	return results, ua.Good
}

func (h *historian) ReadProcessed(_ context.Context, nodes []ua.HistoryReadValueID, _ ua.ReadProcessedDetails, _ ua.TimestampsToReturn, _ bool) ([]ua.HistoryReadResult, ua.StatusCode) {
	return unsupported(nodes)
}

func (h *historian) ReadAtTime(_ context.Context, nodes []ua.HistoryReadValueID, _ ua.ReadAtTimeDetails, _ ua.TimestampsToReturn, _ bool) ([]ua.HistoryReadResult, ua.StatusCode) {
	return unsupported(nodes)
}

func (h *historian) WriteEvent(context.Context, ua.NodeID, []ua.Variant) error {
	return ua.BadHistoryOperationUnsupported
}

func (h *historian) WriteValue(context.Context, ua.NodeID, ua.DataValue) error {
	return ua.BadHistoryOperationUnsupported
}

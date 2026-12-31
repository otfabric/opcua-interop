// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/awcullen/opcua/client"
	"github.com/awcullen/opcua/ua"
)

// operand is a SimpleAttributeOperand of the Value of a field of an event type.
func operand(eventType ua.NodeID, path ...string) ua.SimpleAttributeOperand {
	names := make([]ua.QualifiedName, len(path))
	for i, name := range path {
		names[i] = ua.QualifiedName{Name: name}
	}
	return ua.SimpleAttributeOperand{TypeDefinitionID: eventType, BrowsePath: names, AttributeID: ua.AttributeIDValue}
}

// selectOperand is a --select path (§1 history-read-events): names separated by /,
// each `ns:Name` in another namespace.
func selectOperand(path string) (ua.SimpleAttributeOperand, error) {
	op := operand(ua.ObjectTypeIDBaseEventType, strings.Split(path, "/")...)
	for i, q := range op.BrowsePath {
		if ns, name, ok := strings.Cut(q.Name, ":"); ok {
			n, err := strconv.ParseUint(ns, 10, 16)
			if err != nil {
				return op, fmt.Errorf("--select %q: %w", path, err)
			}
			op.BrowsePath[i] = ua.QualifiedName{NamespaceIndex: uint16(n), Name: name}
		}
	}
	return op, nil
}

// eventFilter is the flags --of-type and --min-severity.
type eventFilter struct {
	ofType      *string
	minSeverity *int
	ref         nodeRef
}

func defineEventFilter(fs *flag.FlagSet) *eventFilter {
	return &eventFilter{ofType: fs.String("of-type", "", "OfType element"), minSeverity: fs.Int("min-severity", -1, "Severity threshold")}
}

func (f *eventFilter) validate() (err error) {
	if *f.minSeverity > math.MaxUint16 {
		return errors.New("--min-severity is a UInt16")
	}
	if *f.ofType != "" {
		f.ref, err = parseNodeRef(*f.ofType)
	}
	return err
}

// whereClause is empty, one element, or an And in front of both, since element 0 is the
// root of a ContentFilter and an ElementOperand refers to a later element (§1
// history-read-events, Part 4 §7.7.1).
func (f *eventFilter) whereClause(ctx context.Context, c *client.Client) (ua.ContentFilter, *outcome) {
	var elements []ua.ContentFilterElement
	if *f.ofType != "" {
		nodeID, failed := resolve(ctx, c, f.ref)
		if failed != nil {
			return ua.ContentFilter{}, failed
		}
		elements = append(elements, ua.ContentFilterElement{
			FilterOperator: ua.FilterOperatorOfType,
			FilterOperands: []ua.ExtensionObject{ua.LiteralOperand{Value: nodeID}},
		})
	}
	if *f.minSeverity >= 0 {
		elements = append(elements, ua.ContentFilterElement{
			FilterOperator: ua.FilterOperatorGreaterThanOrEqual,
			FilterOperands: []ua.ExtensionObject{operand(ua.ObjectTypeIDBaseEventType, "Severity"), ua.LiteralOperand{Value: uint16(*f.minSeverity)}},
		})
	}
	if len(elements) == 2 {
		and := ua.ContentFilterElement{FilterOperator: ua.FilterOperatorAnd, FilterOperands: []ua.ExtensionObject{ua.ElementOperand{Index: 1}, ua.ElementOperand{Index: 2}}}
		elements = append([]ua.ContentFilterElement{and}, elements...)
	}
	return ua.ContentFilter{Elements: elements}, nil
}

// eventItem is the monitored item of a notifier with an EventFilter.
func eventItem(nodeID ua.NodeID, filter ua.EventFilter, queue uint32) ua.MonitoredItemCreateRequest {
	return ua.MonitoredItemCreateRequest{
		ItemToMonitor:       ua.ReadValueID{NodeID: nodeID, AttributeID: ua.AttributeIDEventNotifier},
		MonitoringMode:      ua.MonitoringModeReporting,
		RequestedParameters: ua.MonitoringParameters{ClientHandle: 1, QueueSize: queue, DiscardOldest: true, Filter: filter},
	}
}

// eventFields are the selected fields of an event in a result (§4 event-subscribe).
func eventFields(names []string, values []ua.Variant) []any {
	fields := make([]any, 0, len(values))
	for i, v := range values {
		if i < len(names) {
			fields = append(fields, typed(map[string]any{"name": names[i]}, v))
		}
	}
	return fields
}

// eventsOf are the events of a notification message.
func eventsOf(data []ua.ExtensionObject) []ua.EventFieldList {
	var events []ua.EventFieldList
	for _, d := range data {
		if list, ok := d.(ua.EventNotificationList); ok {
			events = append(events, list.Events...)
		}
	}
	return events
}

// eventSubscribeNames are the SelectClauses of event-subscribe (§1).
var eventSubscribeNames = []string{"EventId", "EventType", "SourceName", "Message", "Severity", "Time"}

func eventSubscribeCommand(fs *flag.FlagSet) command {
	node := fs.String("node", "", "EventNotifier")
	count := fs.Int("events", 1, "events to collect")
	timeoutMS := fs.Int64("timeout-ms", 10000, "command timeout")
	publishing := fs.Int64("publishing-interval-ms", 500, "publishing interval")
	queue := fs.Uint("queue-size", 10, "queue size")
	filter := defineEventFilter(fs)
	var ref nodeRef
	return command{
		budget: func() time.Duration { return millis(*timeoutMS) + 5*time.Second },
		validate: func() (err error) {
			if err := filter.validate(); err != nil {
				return err
			}
			ref, err = parseNodeRef(*node)
			return err
		},
		run: func(ctx context.Context, c *client.Client) outcome {
			nodeID, failed := resolve(ctx, c, ref)
			if failed != nil {
				return *failed
			}
			where, failed := filter.whereClause(ctx, c)
			if failed != nil {
				return *failed
			}
			clauses := make([]ua.SimpleAttributeOperand, len(eventSubscribeNames))
			for i, name := range eventSubscribeNames {
				clauses[i] = operand(ua.ObjectTypeIDBaseEventType, name)
			}
			sub, err := createSubscription(ctx, c, float64(*publishing), true)
			if err != nil {
				return classify(err)
			}
			defer sub.delete()
			item, err := sub.monitor(ctx, ua.TimestampsToReturnBoth, eventItem(nodeID, ua.EventFilter{SelectClauses: clauses, WhereClause: where}, uint32(*queue)))
			if err != nil {
				return classify(err)
			}
			result := map[string]any{
				"nodeId": nodeIDString(nodeID), "subscriptionId": sub.id,
				"revisedPublishingInterval": sub.created.RevisedPublishingInterval,
				"monitoredItemStatusCode":   statusOf(item.StatusCode),
				"selectClauses":             eventSubscribeNames,
				"events":                    []any{},
			}
			if !isGood(item.StatusCode) {
				return serviceBad(item.StatusCode, []any{result})
			}
			events, res := sub.collectEvents(ctx, *count, millis(*timeoutMS))
			result["events"] = events
			res.results = []any{result}
			return res
		},
	}
}

func (s *subscription) collectEvents(ctx context.Context, count int, timeout time.Duration) ([]any, outcome) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	events := []any{}
	for len(events) < count {
		data, err := s.next(ctx)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				return events, failure(exitTimeout, "timeout", fmt.Sprintf("%d of %d events after %v", len(events), count, timeout), ua.BadTimeout)
			}
			return events, classify(err)
		}
		for _, ev := range eventsOf(data) {
			if len(events) < count {
				events = append(events, map[string]any{"sequenceNumber": len(events) + 1, "fields": eventFields(eventSubscribeNames, ev.EventFields)})
			}
		}
	}
	return events, outcome{}
}

// conditionEntry is a condition in the result of `alarms` (§4), keys in this order.
// A field the event does not carry as the expected type is null.
type conditionEntry struct {
	ConditionID   string  `json:"conditionId"`
	EventID       string  `json:"eventId"`
	EventType     *string `json:"eventType"`
	SourceNode    *string `json:"sourceNode"`
	SourceName    *string `json:"sourceName"`
	ConditionName *string `json:"conditionName"`
	Time          *string `json:"time"`
	Message       *string `json:"message"`
	Severity      *uint16 `json:"severity"`
	Retain        *bool   `json:"retain"`
	Enabled       *bool   `json:"enabled"`
	Acked         *bool   `json:"acked"`
	Confirmed     *bool   `json:"confirmed"`
	Active        *bool   `json:"active"`
	Comment       *string `json:"comment"`

	eventID ua.ByteString
}

// alarmClauses are the SelectClauses of `alarms`, in the order of §1.
func alarmClauses() []ua.SimpleAttributeOperand {
	conditionID := ua.SimpleAttributeOperand{TypeDefinitionID: ua.ObjectTypeIDConditionType, AttributeID: ua.AttributeIDNodeID}
	return []ua.SimpleAttributeOperand{
		operand(ua.ObjectTypeIDBaseEventType, "EventId"),
		operand(ua.ObjectTypeIDBaseEventType, "EventType"),
		operand(ua.ObjectTypeIDBaseEventType, "SourceNode"),
		operand(ua.ObjectTypeIDBaseEventType, "SourceName"),
		operand(ua.ObjectTypeIDBaseEventType, "Time"),
		operand(ua.ObjectTypeIDBaseEventType, "Message"),
		operand(ua.ObjectTypeIDBaseEventType, "Severity"),
		operand(ua.ObjectTypeIDConditionType, "ConditionName"),
		operand(ua.ObjectTypeIDConditionType, "BranchId"),
		operand(ua.ObjectTypeIDConditionType, "Retain"),
		operand(ua.ObjectTypeIDConditionType, "EnabledState", "Id"),
		operand(ua.ObjectTypeIDConditionType, "Comment"),
		operand(ua.ObjectTypeIDAcknowledgeableConditionType, "AckedState", "Id"),
		operand(ua.ObjectTypeIDAcknowledgeableConditionType, "ConfirmedState", "Id"),
		operand(ua.ObjectTypeIDAlarmConditionType, "ActiveState", "Id"),
		conditionID,
	}
}

func fieldString(v ua.Variant) *string {
	var s string
	switch x := v.(type) {
	case string:
		s = x
	case ua.LocalizedText:
		s = x.Text
	case ua.NodeID:
		s = nodeIDString(x)
	case time.Time:
		if isNullTime(x) {
			return nil
		}
		s = timeString(x)
	default:
		return nil
	}
	return &s
}

// field is the value of an event field if it has the type T.
func field[T any](v ua.Variant) *T {
	if x, ok := v.(T); ok {
		return &x
	}
	return nil
}

// parseCondition is the entry of an event with a ConditionId, or nil.
func parseCondition(fields []ua.Variant) *conditionEntry {
	if len(fields) < 16 {
		return nil
	}
	conditionID, ok := fields[15].(ua.NodeID)
	if !ok {
		return nil
	}
	e := &conditionEntry{
		ConditionID: nodeIDString(conditionID), EventType: fieldString(fields[1]), SourceNode: fieldString(fields[2]),
		SourceName: fieldString(fields[3]), Time: fieldString(fields[4]), Message: fieldString(fields[5]), Severity: field[uint16](fields[6]),
		ConditionName: fieldString(fields[7]), Retain: field[bool](fields[9]), Enabled: field[bool](fields[10]),
		Comment: fieldString(fields[11]), Acked: field[bool](fields[12]), Confirmed: field[bool](fields[13]), Active: field[bool](fields[14]),
	}
	if id, ok := fields[0].(ua.ByteString); ok {
		e.eventID = id
		e.EventID, _ = encodeValue(id).(string)
	}
	return e
}

// alarmRun is one `alarms` command: its subscription and the condition events seen.
type alarmRun struct {
	c      *client.Client
	sub    *subscription
	latest map[string]*conditionEntry
	// pending are the events of the last notification not handed out yet, in the
	// order of the server.
	pending []ua.EventFieldList
}

// next returns the next event of a condition, or nil for one without a ConditionId,
// with its type.
func (r *alarmRun) next(ctx context.Context) (*conditionEntry, ua.NodeID, error) {
	for len(r.pending) == 0 {
		data, err := r.sub.next(ctx)
		if err != nil {
			return nil, nil, err
		}
		r.pending = eventsOf(data)
	}
	fields := r.pending[0].EventFields
	r.pending = r.pending[1:]
	var eventType ua.NodeID
	if len(fields) > 1 {
		eventType, _ = fields[1].(ua.NodeID)
	}
	entry := parseCondition(fields)
	if entry != nil {
		r.latest[entry.ConditionID] = entry
	}
	return entry, eventType, nil
}

// waitFor returns the next event of the condition that matches.
func (r *alarmRun) waitFor(ctx context.Context, conditionID string, match func(*conditionEntry) bool) (*conditionEntry, error) {
	for {
		entry, _, err := r.next(ctx)
		if err != nil {
			return nil, err
		}
		if entry != nil && entry.ConditionID == conditionID && match(entry) {
			return entry, nil
		}
	}
}

// action calls a method of the condition with EventId and comment (§1 step 5).
func (r *alarmRun) action(ctx context.Context, target *conditionEntry, method ua.NodeID, eventID ua.ByteString, comment string) (ua.StatusCode, error) {
	ref, err := parseNodeRef(target.ConditionID)
	if err != nil {
		return ua.BadNodeIDInvalid, err
	}
	res, err := callMethod(ctx, r.c, ref.id, method, []ua.Variant{eventID, ua.LocalizedText{Text: comment, Locale: "en"}})
	return res.StatusCode, err
}

// actionResult is `acknowledge`, `confirm` or `addComment` of the result.
type actionResult struct {
	StatusCode statusJSON      `json:"statusCode"`
	Event      *conditionEntry `json:"event"`
	Repeat     *statusJSON     `json:"repeatStatusCode,omitempty"`
}

// perform calls one action and waits for its event. It says the outcome the command
// ends with, nil while nothing failed: a failed call is classified like any other
// request (§5), a Bad status of the method is a service failure.
func (r *alarmRun) perform(ctx context.Context, target *conditionEntry, method ua.NodeID, comment string, match func(*conditionEntry) bool) (*actionResult, *outcome) {
	latest := r.latest[target.ConditionID]
	status, err := r.action(ctx, target, method, latest.eventID, comment)
	if err != nil {
		res := classify(err)
		return &actionResult{StatusCode: statusOf(res.status)}, &res
	}
	result := &actionResult{StatusCode: statusOf(status)}
	if !isGood(status) {
		res := serviceBad(status, nil)
		return result, &res
	}
	event, err := r.waitFor(ctx, target.ConditionID, match)
	if err != nil {
		res := noEvent(err)
		return result, &res
	}
	result.Event = event
	return result, nil
}

// noEvent is the outcome of an event that did not arrive within --timeout-ms, or of a
// subscription that failed.
func noEvent(err error) outcome {
	if errors.Is(err, context.DeadlineExceeded) {
		return failure(exitTimeout, "timeout", "no event in time", ua.BadTimeout)
	}
	return classify(err)
}

func alarmsCommand(fs *flag.FlagSet) command {
	node := fs.String("node", "i=2253", "EventNotifier")
	name := fs.String("condition-name", "", "ConditionName of the target")
	acknowledge := fs.Bool("acknowledge", false, "Acknowledge the target")
	confirm := fs.Bool("confirm", false, "Confirm the target")
	addComment := fs.Bool("add-comment", false, "AddComment on the target")
	comment := fs.String("comment", "interop-comment", "comment of the methods")
	timeoutMS := fs.Int64("timeout-ms", 15000, "command budget")
	publishing := fs.Int64("publishing-interval-ms", 200, "publishing interval")
	var ref nodeRef
	return command{
		validate: func() (err error) { ref, err = parseNodeRef(*node); return err },
		budget:   func() time.Duration { return millis(*timeoutMS) },
		run: func(ctx context.Context, c *client.Client) outcome {
			nodeID, failed := resolve(ctx, c, ref)
			if failed != nil {
				return *failed
			}
			sub, err := createSubscription(ctx, c, float64(*publishing), true)
			if err != nil {
				return classify(err)
			}
			defer sub.delete()
			r := &alarmRun{c: c, sub: sub, latest: map[string]*conditionEntry{}}
			item, err := sub.monitor(ctx, ua.TimestampsToReturnBoth, eventItem(nodeID, ua.EventFilter{SelectClauses: alarmClauses()}, 1000))
			if err != nil {
				return classify(err)
			}
			result := map[string]any{
				"nodeId": nodeIDString(nodeID), "subscriptionId": sub.id,
				"monitoredItemStatusCode": statusOf(item.StatusCode),
				"refresh":                 map[string]any{"statusCode": statusOf(item.StatusCode), "startSeen": false, "endSeen": false},
				"conditions":              []any{}, "target": nil, "acknowledge": nil, "confirm": nil, "addComment": nil,
			}
			results := []any{result}
			if !isGood(item.StatusCode) {
				return serviceBad(item.StatusCode, results)
			}
			return r.run(ctx, result, results, alarmActions{*name, *comment, *acknowledge, *confirm, *addComment})
		},
	}
}

// alarmActions is what `alarms` was asked to do.
type alarmActions struct {
	name, comment                string
	acknowledge, confirm, addCom bool
}

// refresh is steps 2 and 3 of §1: ConditionRefresh, then the conditions up to the
// RefreshEnd. It says the outcome the command ends with, nil while nothing failed: a
// failed ConditionRefresh is classified like any other request (§5).
func (r *alarmRun) refresh(ctx context.Context, result map[string]any) ([]*conditionEntry, *outcome) {
	status := ua.Good
	var stop *outcome
	if res, err := callMethod(ctx, r.c, ua.ObjectTypeIDConditionType, ua.MethodIDConditionTypeConditionRefresh, []ua.Variant{r.sub.id}); err != nil {
		failed := classify(err)
		status, stop = failed.status, &failed
	} else if status = res.StatusCode; !isGood(status) {
		failed := serviceBad(status, nil)
		stop = &failed
	}
	refresh := map[string]any{"statusCode": statusOf(status), "startSeen": false, "endSeen": false}
	result["refresh"] = refresh
	if stop != nil {
		return nil, stop
	}
	var conditions []*conditionEntry
	byID := map[string]int{}
	for {
		entry, eventType, err := r.next(ctx)
		if err != nil {
			res := noEvent(err)
			return conditions, &res
		}
		switch eventType {
		case ua.ObjectTypeIDRefreshStartEventType:
			refresh["startSeen"] = true
			continue
		case ua.ObjectTypeIDRefreshEndEventType:
			refresh["endSeen"] = true
			return conditions, nil
		}
		if entry == nil {
			continue
		}
		if i, ok := byID[entry.ConditionID]; ok {
			conditions[i] = entry
		} else {
			byID[entry.ConditionID] = len(conditions)
			conditions = append(conditions, entry)
		}
	}
}

// run is everything after the event monitored item exists.
func (r *alarmRun) run(ctx context.Context, result map[string]any, results []any, do alarmActions) outcome {
	conditions, stop := r.refresh(ctx, result)
	entries := make([]any, len(conditions))
	for i, entry := range conditions {
		entries[i] = entry
	}
	result["conditions"] = entries
	if stop != nil {
		return withResults(*stop, results)
	}
	var target *conditionEntry
	for _, entry := range conditions {
		if (do.name != "" && entry.ConditionName != nil && *entry.ConditionName == do.name) ||
			(do.name == "" && entry.Retain != nil && *entry.Retain) {
			target = entry
			break
		}
	}
	if target != nil {
		result["target"] = target
	}
	if !do.acknowledge && !do.confirm && !do.addCom {
		return outcome{results: results}
	}
	if target == nil {
		return serviceBad(ua.BadNodeIDUnknown, results)
	}

	if do.acknowledge {
		stale := r.latest[target.ConditionID].eventID
		res, stop := r.perform(ctx, target, ua.MethodIDAcknowledgeableConditionTypeAcknowledge, do.comment, func(e *conditionEntry) bool { return e.Acked != nil && *e.Acked })
		result["acknowledge"] = res
		if stop != nil {
			return withResults(*stop, results)
		}
		// The EventId is stale now: what the server says is reported, never judged.
		if repeat, err := r.action(ctx, target, ua.MethodIDAcknowledgeableConditionTypeAcknowledge, stale, do.comment); err == nil {
			s := statusOf(repeat)
			res.Repeat = &s
		}
	}
	if do.confirm {
		res, stop := r.perform(ctx, target, ua.MethodIDAcknowledgeableConditionTypeConfirm, do.comment, func(e *conditionEntry) bool { return e.Confirmed != nil && *e.Confirmed })
		result["confirm"] = res
		if stop != nil {
			return withResults(*stop, results)
		}
	}
	if do.addCom {
		res, stop := r.perform(ctx, target, ua.MethodIDConditionTypeAddComment, do.comment, func(e *conditionEntry) bool { return e.Comment != nil && *e.Comment == do.comment })
		result["addComment"] = res
		if stop != nil {
			return withResults(*stop, results)
		}
	}
	return outcome{results: results}
}

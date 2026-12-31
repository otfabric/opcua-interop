// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"slices"
	"time"

	"github.com/awcullen/opcua/client"
	"github.com/awcullen/opcua/ua"
)

// subscription is a subscription of the session. The stack has the services of the
// subscription only: this adds the Publish loop with its acknowledgements.
type subscription struct {
	c       *client.Client
	id      uint32
	created *ua.CreateSubscriptionResponse
	stop    context.CancelFunc
	// messages are the NotificationMessages with data, in the order of the server; the
	// loop closes it when it ends, and err says why.
	messages chan []ua.ExtensionObject
	err      error
}

// createSubscription asks for a keep-alive every 20 intervals and a lifetime of 60.
func createSubscription(ctx context.Context, c *client.Client, intervalMS float64, enabled bool) (*subscription, error) {
	return createSubscriptionWith(ctx, c, &ua.CreateSubscriptionRequest{
		RequestedPublishingInterval: intervalMS, RequestedLifetimeCount: 60, RequestedMaxKeepAliveCount: 20, PublishingEnabled: enabled,
	})
}

func createSubscriptionWith(ctx context.Context, c *client.Client, req *ua.CreateSubscriptionRequest) (*subscription, error) {
	resp, err := c.CreateSubscription(ctx, req)
	if err != nil {
		return nil, err
	}
	loop, stop := context.WithCancel(context.Background())
	s := &subscription{c: c, id: resp.SubscriptionID, created: resp, stop: stop, messages: make(chan []ua.ExtensionObject, 1024)}
	go s.publish(loop)
	return s, nil
}

// publishTimeoutHint is longer than any command: a Publish waits for a notification.
const publishTimeoutHint = 10 * 60 * 1000

// publish keeps one Publish request at the server until the loop is stopped or fails. It
// does not depend on who waits for a notification: the server answers the oldest
// request, so a request nobody waits for any more would lose its notifications.
func (s *subscription) publish(ctx context.Context) {
	defer close(s.messages)
	var acks []ua.SubscriptionAcknowledgement
	for {
		resp, err := s.c.Publish(ctx, &ua.PublishRequest{RequestHeader: ua.RequestHeader{TimeoutHint: publishTimeoutHint}, SubscriptionAcknowledgements: acks})
		if err != nil {
			s.err = err
			return
		}
		acks = nil
		data := resp.NotificationMessage.NotificationData
		if len(data) == 0 {
			continue // keep-alive
		}
		acks = []ua.SubscriptionAcknowledgement{{SubscriptionID: resp.SubscriptionID, SequenceNumber: resp.NotificationMessage.SequenceNumber}}
		for _, d := range data {
			if change, ok := d.(ua.StatusChangeNotification); ok {
				s.err = change.Status
				return
			}
		}
		select {
		case s.messages <- data:
		case <-ctx.Done():
			s.err = ctx.Err()
			return
		}
	}
}

// next returns the notifications of the next message, or the error of the context or of
// the Publish loop.
func (s *subscription) next(ctx context.Context) ([]ua.ExtensionObject, error) {
	select {
	case data, ok := <-s.messages:
		if !ok {
			return nil, s.err
		}
		return data, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// delete deletes the subscription at the end of a command.
func (s *subscription) delete() {
	defer s.stop()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := s.c.DeleteSubscriptions(ctx, &ua.DeleteSubscriptionsRequest{SubscriptionIDs: []uint32{s.id}}); err != nil {
		fmt.Fprintln(os.Stderr, "DeleteSubscriptions:", err)
	}
}

// monitor creates one monitored item.
func (s *subscription) monitor(ctx context.Context, ts ua.TimestampsToReturn, item ua.MonitoredItemCreateRequest) (ua.MonitoredItemCreateResult, error) {
	resp, err := s.c.CreateMonitoredItems(ctx, &ua.CreateMonitoredItemsRequest{SubscriptionID: s.id, TimestampsToReturn: ts, ItemsToCreate: []ua.MonitoredItemCreateRequest{item}})
	if err != nil {
		return ua.MonitoredItemCreateResult{}, err
	}
	if len(resp.Results) != 1 {
		return ua.MonitoredItemCreateResult{}, ua.BadUnknownResponse
	}
	return resp.Results[0], nil
}

func monitoredValue(id ua.NodeID, params ua.MonitoringParameters) ua.MonitoredItemCreateRequest {
	return ua.MonitoredItemCreateRequest{
		ItemToMonitor:  ua.ReadValueID{NodeID: id, AttributeID: ua.AttributeIDValue},
		MonitoringMode: ua.MonitoringModeReporting, RequestedParameters: params,
	}
}

var timestampNames = map[string]ua.TimestampsToReturn{
	"Source": ua.TimestampsToReturnSource, "Server": ua.TimestampsToReturnServer, "Both": ua.TimestampsToReturnBoth, "Neither": ua.TimestampsToReturnNeither,
}

var triggerNames = map[string]ua.DataChangeTrigger{
	"Status": ua.DataChangeTriggerStatus, "StatusValue": ua.DataChangeTriggerStatusValue, "StatusValueTimestamp": ua.DataChangeTriggerStatusValueTimestamp,
}

func subscribeCommand(fs *flag.FlagSet) command {
	node := fs.String("node", "", "node to monitor")
	publishing := fs.Int64("publishing-interval-ms", 500, "publishing interval")
	sampling := fs.Int64("sampling-interval-ms", 100, "sampling interval")
	count := fs.Int("notifications", 5, "notifications to collect")
	timeoutMS := fs.Int64("timeout-ms", 10000, "command timeout")
	queueSize := fs.Uint("queue-size", 1, "queue size")
	discardOldest := fs.String("discard-oldest", "true", "queue overflow policy")
	timestamps := fs.String("timestamps", "Both", "TimestampsToReturn")
	absolute := fs.Float64("deadband-absolute", 0, "absolute deadband")
	percent := fs.Float64("deadband-percent", 0, "percent deadband")
	trigger := fs.String("trigger", "StatusValue", "DataChangeFilter trigger")
	var ref nodeRef
	var ts ua.TimestampsToReturn
	var filter *ua.DataChangeFilter
	deadband := "None"
	return command{
		budget: func() time.Duration { return millis(*timeoutMS) + 5*time.Second },
		validate: func() (err error) {
			set := map[string]bool{}
			fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
			var ok bool
			if ts, ok = timestampNames[*timestamps]; !ok {
				return errors.New("--timestamps: " + *timestamps)
			}
			triggerValue, ok := triggerNames[*trigger]
			if !ok {
				return errors.New("--trigger: " + *trigger)
			}
			// A filter only when one was asked for: the result then says so (§4).
			if set["deadband-absolute"] || set["deadband-percent"] || set["trigger"] {
				filter = &ua.DataChangeFilter{Trigger: triggerValue}
			}
			switch {
			case set["deadband-absolute"] && set["deadband-percent"]:
				return errors.New("--deadband-absolute and --deadband-percent exclude each other")
			case set["deadband-absolute"]:
				filter.DeadbandType, filter.DeadbandValue, deadband = uint32(ua.DeadbandTypeAbsolute), *absolute, "Absolute"
			case set["deadband-percent"]:
				filter.DeadbandType, filter.DeadbandValue, deadband = uint32(ua.DeadbandTypePercent), *percent, "Percent"
			}
			ref, err = parseNodeRef(*node)
			return err
		},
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
			params := ua.MonitoringParameters{ClientHandle: 1, SamplingInterval: float64(*sampling), QueueSize: uint32(*queueSize), DiscardOldest: *discardOldest != "false"}
			if filter != nil {
				params.Filter = *filter
			}
			item, err := sub.monitor(ctx, ts, monitoredValue(nodeID, params))
			if err != nil {
				return classify(err)
			}
			result := map[string]any{
				"nodeId":                    nodeIDString(nodeID),
				"subscriptionId":            sub.id,
				"revisedPublishingInterval": sub.created.RevisedPublishingInterval,
				"revisedLifetimeCount":      sub.created.RevisedLifetimeCount,
				"revisedMaxKeepAliveCount":  sub.created.RevisedMaxKeepAliveCount,
				"monitoredItemStatusCode":   statusOf(item.StatusCode),
				"notifications":             []any{},
			}
			if filter != nil {
				result["monitoredItemId"] = item.MonitoredItemID
				result["revisedSamplingInterval"] = item.RevisedSamplingInterval
				result["revisedQueueSize"] = item.RevisedQueueSize
				result["filter"] = map[string]any{"trigger": *trigger, "deadbandType": deadband, "deadbandValue": filter.DeadbandValue}
				result["filterResult"] = nil
				if item.FilterResult != nil {
					result["filterResult"] = encodeValue(item.FilterResult)
				}
			}
			results := []any{result}
			if !isGood(item.StatusCode) {
				return serviceBad(item.StatusCode, results)
			}
			notifications, res := sub.collectValues(ctx, *count, millis(*timeoutMS))
			result["notifications"] = notifications
			return withResults(res, results)
		},
	}
}

// collectValues reads data-change notifications until there are enough, or the timeout
// has passed.
func (s *subscription) collectValues(ctx context.Context, count int, timeout time.Duration) ([]any, outcome) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	notifications := []any{}
	for len(notifications) < count {
		data, err := s.next(ctx)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				return notifications, failure(exitTimeout, "timeout", fmt.Sprintf("%d of %d notifications after %v", len(notifications), count, timeout), ua.BadTimeout)
			}
			return notifications, classify(err)
		}
		for _, item := range dataChanges(data) {
			if len(notifications) < count {
				notifications = append(notifications, notification(len(notifications)+1, item.Value))
			}
		}
	}
	return notifications, outcome{}
}

func dataChanges(data []ua.ExtensionObject) []ua.MonitoredItemNotification {
	var items []ua.MonitoredItemNotification
	for _, d := range data {
		if change, ok := d.(ua.DataChangeNotification); ok {
			items = append(items, change.MonitoredItems...)
		}
	}
	return items
}

func notification(sequence int, dv ua.DataValue) map[string]any {
	n := typed(map[string]any{"sequenceNumber": sequence, "statusCode": statusOf(dv.StatusCode)}, dv.Value)
	timestamps(n, dv)
	return n
}

func lifecycleCommand(fs *flag.FlagSet) command {
	node := fs.String("node", "", "writable Int32 node")
	scenario := fs.String("scenario", "", "revise, publishing-mode, monitoring-mode or delete")
	timeoutMS := fs.Int64("timeout-ms", 15000, "command timeout")
	scenarios := map[string]func(ctx context.Context, c *client.Client, id ua.NodeID) outcome{
		"revise": reviseScenario, "publishing-mode": publishingModeScenario, "monitoring-mode": monitoringModeScenario, "delete": deleteScenario,
	}
	var ref nodeRef
	return command{
		budget: func() time.Duration { return millis(*timeoutMS) },
		validate: func() (err error) {
			if scenarios[*scenario] == nil {
				return errors.New("--scenario: " + *scenario)
			}
			ref, err = parseNodeRef(*node)
			return err
		},
		run: func(ctx context.Context, c *client.Client) outcome {
			nodeID, failed := resolve(ctx, c, ref)
			if failed != nil {
				return *failed
			}
			return scenarios[*scenario](ctx, c, nodeID)
		},
	}
}

// notMet is the outcome of a scenario whose services were Good and whose condition for
// success (§4) was not met.
func notMet(message string, results []any) outcome {
	return withResults(failure(exitService, "service", message, ua.BadUnexpectedError), results)
}

func reviseScenario(ctx context.Context, c *client.Client, _ ua.NodeID) outcome {
	req := &ua.CreateSubscriptionRequest{RequestedPublishingInterval: 1, RequestedLifetimeCount: 5, RequestedMaxKeepAliveCount: 10, PublishingEnabled: true}
	sub, err := createSubscriptionWith(ctx, c, req)
	if err != nil {
		return classify(err)
	}
	defer sub.delete()
	r := sub.created
	results := []any{map[string]any{
		"subscriptionId": sub.id, "requestedPublishingInterval": req.RequestedPublishingInterval,
		"requestedLifetimeCount": req.RequestedLifetimeCount, "requestedMaxKeepAliveCount": req.RequestedMaxKeepAliveCount,
		"revisedPublishingInterval": r.RevisedPublishingInterval, "revisedLifetimeCount": r.RevisedLifetimeCount, "revisedMaxKeepAliveCount": r.RevisedMaxKeepAliveCount,
	}}
	if uint64(r.RevisedLifetimeCount) < 3*uint64(r.RevisedMaxKeepAliveCount) || r.RevisedPublishingInterval < 10 {
		return notMet("the revised lifetime count or publishing interval is too small", results)
	}
	return outcome{results: results}
}

func publishingModeScenario(ctx context.Context, c *client.Client, id ua.NodeID) outcome {
	sub, err := createSubscription(ctx, c, 500, false)
	if err != nil {
		return classify(err)
	}
	defer sub.delete()
	item, err := sub.monitor(ctx, ua.TimestampsToReturnBoth, monitoredValue(id, ua.MonitoringParameters{ClientHandle: 1, QueueSize: 3, DiscardOldest: true}))
	if err != nil {
		return classify(err)
	}
	if !isGood(item.StatusCode) {
		return serviceBad(item.StatusCode, nil)
	}
	for i := int32(1); i <= 5; i++ {
		status, err := writeValue(ctx, c, id, i, "")
		if err != nil {
			return classify(err)
		}
		if !isGood(status) {
			return serviceBad(status, nil)
		}
	}
	mode, err := c.SetPublishingMode(ctx, &ua.SetPublishingModeRequest{PublishingEnabled: true, SubscriptionIDs: []uint32{sub.id}})
	if err != nil {
		return classify(err)
	}
	if len(mode.Results) != 1 || !isGood(mode.Results[0]) {
		return serviceBad(append(mode.Results, ua.BadUnknownResponse)[0], nil)
	}
	values, overflow := []any{}, false
	want := []any{int32(3), int32(4), int32(5)}
	window := func() bool { return len(values) >= 3 && slices.Equal(values[len(values)-3:], want) }
	collect, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for !window() {
		data, err := sub.next(collect)
		if errors.Is(err, context.DeadlineExceeded) {
			break
		}
		if err != nil {
			return classify(err)
		}
		for _, change := range dataChanges(data) {
			values = append(values, change.Value.Value)
			// The Overflow bit of the InfoBits of a DataValue (Part 4 §7.39.1).
			overflow = overflow || uint32(change.Value.StatusCode)&0x480 == 0x480
		}
	}
	results := []any{map[string]any{
		"subscriptionId": sub.id, "revisedPublishingInterval": sub.created.RevisedPublishingInterval,
		"revisedLifetimeCount": sub.created.RevisedLifetimeCount, "revisedMaxKeepAliveCount": sub.created.RevisedMaxKeepAliveCount,
		"overflow": overflow, "values": encodeEach(values),
	}}
	if !window() {
		return notMet("the values received do not end with 3, 4, 5", results)
	}
	return outcome{results: results}
}

func encodeEach(values []any) []any {
	out := make([]any, len(values))
	for i, v := range values {
		out[i] = encodeValue(v)
	}
	return out
}

func monitoringModeScenario(ctx context.Context, c *client.Client, id ua.NodeID) outcome {
	sub, err := createSubscription(ctx, c, 100, true)
	if err != nil {
		return classify(err)
	}
	defer sub.delete()
	req := monitoredValue(id, ua.MonitoringParameters{ClientHandle: 1, QueueSize: 10, DiscardOldest: true})
	req.MonitoringMode = ua.MonitoringModeDisabled
	item, err := sub.monitor(ctx, ua.TimestampsToReturnBoth, req)
	if err != nil {
		return classify(err)
	}
	if !isGood(item.StatusCode) {
		return serviceBad(item.StatusCode, nil)
	}
	counts := map[string]int{}
	steps := []any{}
	for i, step := range []struct {
		name string
		mode ua.MonitoringMode
	}{{"Disabled", ua.MonitoringModeDisabled}, {"Sampling", ua.MonitoringModeSampling}, {"Reporting", ua.MonitoringModeReporting}} {
		mode, err := c.SetMonitoringMode(ctx, &ua.SetMonitoringModeRequest{SubscriptionID: sub.id, MonitoringMode: step.mode, MonitoredItemIDs: []uint32{item.MonitoredItemID}})
		if err != nil {
			return classify(err)
		}
		if len(mode.Results) != 1 || !isGood(mode.Results[0]) {
			return serviceBad(append(mode.Results, ua.BadUnknownResponse)[0], nil)
		}
		if status, err := writeValue(ctx, c, id, int32(1000+i), ""); err != nil {
			return classify(err)
		} else if !isGood(status) {
			return serviceBad(status, nil)
		}
		window, cancel := context.WithTimeout(ctx, time.Second)
		for {
			data, err := sub.next(window)
			if errors.Is(err, context.DeadlineExceeded) {
				break
			}
			if err != nil {
				cancel()
				return classify(err)
			}
			counts[step.name] += len(dataChanges(data))
		}
		cancel()
		steps = append(steps, map[string]any{"mode": step.name, "notificationCount": counts[step.name]})
	}
	results := []any{map[string]any{"subscriptionId": sub.id, "modeSteps": steps}}
	if counts["Disabled"] != 0 || counts["Reporting"] < 1 {
		return notMet("notifications while Disabled, or none while Reporting", results)
	}
	return outcome{results: results}
}

func deleteScenario(ctx context.Context, c *client.Client, id ua.NodeID) outcome {
	sub, err := createSubscription(ctx, c, 500, true)
	if err != nil {
		return classify(err)
	}
	defer sub.stop()
	item, err := sub.monitor(ctx, ua.TimestampsToReturnBoth, monitoredValue(id, ua.MonitoringParameters{ClientHandle: 1, SamplingInterval: 100, QueueSize: 1, DiscardOldest: true}))
	if err != nil {
		return classify(err)
	}
	// A server may answer the second call with a fault of the service (Bad_NothingToDo
	// or the like): that is its status.
	statuses := func(call func() ([]ua.StatusCode, error)) (first, second ua.StatusCode, err error) {
		var got [2]ua.StatusCode
		for i := range got {
			results, err := call()
			var fault ua.StatusCode
			switch {
			case i == 1 && errors.As(err, &fault):
				got[i] = fault
			case err != nil:
				return 0, 0, err
			case len(results) != 1:
				return 0, 0, ua.BadUnknownResponse
			default:
				got[i] = results[0]
			}
		}
		return got[0], got[1], nil
	}
	item1, item2, err := statuses(func() ([]ua.StatusCode, error) {
		resp, err := c.DeleteMonitoredItems(ctx, &ua.DeleteMonitoredItemsRequest{SubscriptionID: sub.id, MonitoredItemIDs: []uint32{item.MonitoredItemID}})
		if err != nil {
			return nil, err
		}
		return resp.Results, nil
	})
	if err != nil {
		return classify(err)
	}
	sub1, sub2, err := statuses(func() ([]ua.StatusCode, error) {
		resp, err := c.DeleteSubscriptions(ctx, &ua.DeleteSubscriptionsRequest{SubscriptionIDs: []uint32{sub.id}})
		if err != nil {
			return nil, err
		}
		return resp.Results, nil
	})
	if err != nil {
		return classify(err)
	}
	results := []any{map[string]any{
		"subscriptionId":      sub.id,
		"deleteMonitoredItem": map[string]any{"first": statusOf(item1), "second": statusOf(item2)},
		"deleteSubscription":  map[string]any{"first": statusOf(sub1), "second": statusOf(sub2)},
	}}
	if !isBad(item2) || !isBad(sub2) {
		return notMet("a second delete was not refused", results)
	}
	return outcome{results: results}
}

func republishCommand(fs *flag.FlagSet) command {
	id := fs.Uint("subscription-id", 0, "subscription")
	sequence := fs.Uint("sequence-number", 0, "RetransmitSequenceNumber")
	return command{
		validate: func() error {
			if *id == 0 || *id > math.MaxUint32 || *sequence == 0 || *sequence > math.MaxUint32 {
				return errors.New("--subscription-id and --sequence-number are required")
			}
			return nil
		},
		run: func(ctx context.Context, c *client.Client) outcome {
			result := map[string]any{"subscriptionId": *id, "retransmitSequenceNumber": *sequence}
			resp, err := c.Republish(ctx, &ua.RepublishRequest{SubscriptionID: uint32(*id), RetransmitSequenceNumber: uint32(*sequence)})
			if err != nil {
				return withResults(classify(err), []any{result})
			}
			m := resp.NotificationMessage
			result["sequenceNumber"], result["publishTime"], result["notificationDataCount"] = m.SequenceNumber, timeString(m.PublishTime), len(m.NotificationData)
			return outcome{results: []any{result}}
		},
	}
}

func transferCommand(fs *flag.FlagSet) command {
	var args repeated
	fs.Var(&args, "subscription-id", "subscription, repeatable")
	initial := fs.Bool("send-initial-values", false, "SendInitialValues")
	republish := fs.Bool("republish-available", false, "Republish every sequence number the TransferResult lists")
	want := fs.Int("notifications", 0, "values to wait for after the transfer")
	timeoutMS := fs.Int64("timeout-ms", 10000, "time for the values of --notifications")
	var ids []uint32
	return command{
		budget: func() time.Duration { return millis(*timeoutMS) },
		validate: func() error {
			for _, arg := range args {
				v, err := parseLiteral("UInt32", arg)
				if err != nil {
					return fmt.Errorf("--subscription-id: %w", err)
				}
				ids = append(ids, v.(uint32))
			}
			if len(ids) == 0 {
				return errors.New("--subscription-id is required")
			}
			return nil
		},
		run: func(ctx context.Context, c *client.Client) outcome {
			resp, err := c.TransferSubscriptions(ctx, &ua.TransferSubscriptionsRequest{SubscriptionIDs: ids, SendInitialValues: *initial})
			if err != nil {
				return classify(err)
			}
			if len(resp.Results) != len(ids) {
				return countMismatch("TransferSubscriptions", len(resp.Results), len(ids))
			}
			results := make([]any, len(ids))
			transferred := map[uint32]map[string]any{}
			bad := ua.Good
			for i, r := range resp.Results {
				numbers := r.AvailableSequenceNumbers
				if numbers == nil {
					numbers = []uint32{}
				}
				result := map[string]any{"subscriptionId": ids[i], "statusCode": statusOf(r.StatusCode), "availableSequenceNumbers": numbers}
				results[i] = result
				status := r.StatusCode
				if isGood(status) {
					transferred[ids[i]] = result
					if *republish {
						result["republished"], status = republishAll(ctx, c, ids[i], numbers)
					}
				}
				if isGood(bad) {
					bad = status
				}
			}
			if *want > 0 && len(transferred) > 0 {
				if err := collectTransferred(ctx, c, transferred, *want, millis(*timeoutMS)); err != nil {
					if errors.Is(err, context.DeadlineExceeded) {
						return withResults(failure(exitTimeout, "timeout", "timeout waiting for notifications of the transferred subscriptions", ua.BadTimeout), results)
					}
					return withResults(classify(err), results)
				}
			}
			return itemsEnd(bad, results)
		},
	}
}

// messageJSON is a NotificationMessage as the stack decoded it.
func messageJSON(m ua.NotificationMessage) map[string]any {
	values := []any{}
	for _, item := range dataChanges(m.NotificationData) {
		values = append(values, map[string]any{"clientHandle": item.ClientHandle, "dataValue": dataValueJSON(item.Value)})
	}
	r := map[string]any{"sequenceNumber": m.SequenceNumber, "values": values}
	if !isNullTime(m.PublishTime) {
		r["publishTime"] = timeString(m.PublishTime)
	}
	return r
}

// republishAll asks for the messages the server kept, and returns the first status that
// is not Good.
func republishAll(ctx context.Context, c *client.Client, id uint32, numbers []uint32) ([]any, ua.StatusCode) {
	out, bad := []any{}, ua.Good
	for _, n := range numbers {
		entry := map[string]any{}
		status := ua.Good
		resp, err := c.Republish(ctx, &ua.RepublishRequest{SubscriptionID: id, RetransmitSequenceNumber: n})
		if err != nil {
			status = classify(err).status
		} else {
			entry = messageJSON(resp.NotificationMessage)
		}
		entry["retransmitSequenceNumber"], entry["statusCode"] = n, statusOf(status)
		out = append(out, entry)
		if isGood(bad) {
			bad = status
		}
	}
	return out, bad
}

// collectTransferred publishes in the session that took the subscriptions over until want
// values have arrived; each message is added to the result of its subscription.
func collectTransferred(ctx context.Context, c *client.Client, transferred map[uint32]map[string]any, want int, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for _, r := range transferred {
		r["notifications"] = []any{}
	}
	var acks []ua.SubscriptionAcknowledgement
	for got := 0; got < want; {
		resp, err := c.Publish(ctx, &ua.PublishRequest{RequestHeader: ua.RequestHeader{TimeoutHint: publishTimeoutHint}, SubscriptionAcknowledgements: acks})
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			return err
		}
		acks = nil
		m := resp.NotificationMessage
		if len(m.NotificationData) == 0 {
			continue // keep-alive
		}
		acks = []ua.SubscriptionAcknowledgement{{SubscriptionID: resp.SubscriptionID, SequenceNumber: m.SequenceNumber}}
		if r, ok := transferred[resp.SubscriptionID]; ok {
			r["notifications"] = append(r["notifications"].([]any), messageJSON(m))
			got += len(dataChanges(m.NotificationData))
		}
	}
	return nil
}

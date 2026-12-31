package io.otfabric.opcuainterop;

import org.eclipse.milo.opcua.sdk.client.OpcUaClient;
import org.eclipse.milo.opcua.stack.core.types.builtin.*;
import org.eclipse.milo.opcua.stack.core.types.builtin.unsigned.UInteger;
import org.eclipse.milo.opcua.stack.core.types.enumerated.PerformUpdateType;
import org.eclipse.milo.opcua.stack.core.types.structured.*;

import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.*;

import static org.eclipse.milo.opcua.stack.core.types.builtin.unsigned.Unsigned.ubyte;

/**
 * The history of data beyond a raw read (docs/CONTAINER_CONTRACT.md): the options
 * --modified, --at-time and --aggregate of client history-read, and client
 * history-update-data.
 */
final class HistoryDataCommand {

    private HistoryDataCommand() {}

    private static DateTime time(String flag, String s) throws ClientCommand.InputException {
        try {
            return new DateTime(Instant.parse(s));
        } catch (DateTimeParseException e) {
            throw new ClientCommand.InputException(flag + ": " + e.getMessage());
        }
    }

    private static DateTime[] times(String[] args) throws ClientCommand.InputException {
        List<DateTime> out = new ArrayList<>();
        for (String s : ClientCommand.findAllArgs(args, "--at-time")) out.add(time("--at-time", s));
        return out.toArray(new DateTime[0]);
    }

    private static double interval(String[] args) throws ClientCommand.InputException {
        String s = ClientCommand.findArg(args, "--processing-interval-ms");
        try {
            return s == null ? 0 : Double.parseDouble(s);
        } catch (NumberFormatException e) {
            throw new ClientCommand.InputException("--processing-interval-ms: " + s);
        }
    }

    private static boolean isTrue(String[] args, String flag) {
        return "true".equals(ClientCommand.findArg(args, flag));
    }

    static void validateRead(String[] args) throws ClientCommand.InputException {
        int kinds = 0;
        if (isTrue(args, "--modified")) kinds++;
        if (times(args).length > 0) kinds++;
        if (ClientCommand.findArg(args, "--aggregate") != null) kinds++;
        if (kinds > 1) {
            throw new ClientCommand.InputException("--modified, --at-time and --aggregate exclude each other");
        }
        interval(args);
    }

    /** The HistoryReadDetails that the options of history-read ask for. */
    static HistoryReadDetails readDetails(String[] args, OpcUaClient client, long rto, DateTime start, DateTime end,
                                          int numValues, boolean bounds) throws Exception {
        DateTime[] times = times(args);
        if (times.length > 0) {
            return new ReadAtTimeDetails(times, isTrue(args, "--use-simple-bounds"));
        }
        String aggregate = ClientCommand.findArg(args, "--aggregate");
        if (aggregate != null) {
            NodeId id = NodeIdParser.resolveWithClient(aggregate, client, rto);
            return new ReadProcessedDetails(start, end, interval(args), new NodeId[]{ id },
                new AggregateConfiguration(true, false, ubyte(0), ubyte(0), false));
        }
        return new ReadRawModifiedDetails(
            isTrue(args, "--modified"), start, end, UInteger.valueOf(Math.max(0, numValues)), bounds);
    }

    static Map<String, Object> modification(ModificationInfo info) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("modificationTime", info.getModificationTime() != null
            ? info.getModificationTime().getJavaInstant().toString() : null);
        m.put("updateType", info.getUpdateType() != null ? info.getUpdateType().getValue() : null);
        m.put("userName", info.getUserName() != null ? info.getUserName() : "");
        return m;
    }

    private static final Map<String, PerformUpdateType> PERFORM = Map.of(
        "insert", PerformUpdateType.Insert, "replace", PerformUpdateType.Replace, "update", PerformUpdateType.Update);

    static int cmdUpdate(String[] args) throws Exception {
        String endpoint = ClientCommand.findArg(args, "--endpoint");
        String node     = ClientCommand.findArg(args, "--node");
        String perform  = ClientCommand.findArg(args, "--perform");
        if (endpoint == null || node == null || perform == null) {
            throw new ClientCommand.InputException("missing --endpoint, --node or --perform");
        }
        boolean delete = perform.equals("delete");
        DateTime[] times = times(args);
        DateTime start = null;
        DateTime end = null;
        List<DataValue> values = new ArrayList<>();
        if (delete) {
            if (times.length == 0) {
                String s = ClientCommand.findArg(args, "--start");
                String e = ClientCommand.findArg(args, "--end");
                if (s == null || e == null) {
                    throw new ClientCommand.InputException("--perform delete needs --at-time, or --start and --end");
                }
                start = time("--start", s);
                end   = time("--end", e);
            }
        } else {
            if (!PERFORM.containsKey(perform)) throw new ClientCommand.InputException("--perform: " + perform);
            String type = ClientCommand.findArg(args, "--type");
            for (String s : ClientCommand.findAllArgs(args, "--value")) {
                int at = s.lastIndexOf('@');
                if (at < 0) throw new ClientCommand.InputException("--value: want <literal>@<source timestamp>");
                Variant v;
                try {
                    v = ValueParser.parse(type != null ? type : "Double", s.substring(0, at), null);
                } catch (IllegalArgumentException e) {
                    throw new ClientCommand.InputException("--value: " + e.getMessage());
                }
                values.add(new DataValue(v, StatusCode.GOOD, time("--value", s.substring(at + 1)), null));
            }
            if (values.isEmpty()) throw new ClientCommand.InputException("--perform " + perform + " needs --value");
        }

        long rto = ClientCommand.requestTimeoutMs(args);
        OpcUaClient client = ClientCommand.connectClient(endpoint, ClientCommand.connectTimeoutMs(args), rto, args);
        try {
            NodeId id = NodeIdParser.resolveWithClient(node, client, rto);
            HistoryUpdateDetails details;
            if (!delete) {
                details = new UpdateDataDetails(id, PERFORM.get(perform), values.toArray(new DataValue[0]));
            } else if (times.length > 0) {
                details = new DeleteAtTimeDetails(id, times);
            } else {
                details = new DeleteRawModifiedDetails(id, isTrue(args, "--modified"), start, end);
            }
            return HistoryEventsCommand.sendUpdate("history-update-data", client, rto, id,
                perform.substring(0, 1).toUpperCase(Locale.ROOT) + perform.substring(1),
                ExtensionObject.encode(client.getStaticEncodingContext(), details));
        } finally {
            ClientCommand.safeDisconnect(client, ClientCommand.disconnectTimeoutMs(args));
        }
    }
}

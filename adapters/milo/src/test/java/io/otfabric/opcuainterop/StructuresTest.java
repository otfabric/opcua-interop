package io.otfabric.opcuainterop;

import org.eclipse.milo.opcua.stack.core.NamespaceTable;
import org.eclipse.milo.opcua.stack.core.encoding.DefaultEncodingContext;
import org.eclipse.milo.opcua.stack.core.encoding.EncodingContext;
import org.eclipse.milo.opcua.stack.core.types.UaStructuredType;
import org.eclipse.milo.opcua.stack.core.types.builtin.ByteString;
import org.eclipse.milo.opcua.stack.core.types.builtin.DateTime;
import org.eclipse.milo.opcua.stack.core.types.builtin.ExtensionObject;
import org.eclipse.milo.opcua.stack.core.types.builtin.LocalizedText;
import org.eclipse.milo.opcua.stack.core.types.builtin.NodeId;
import org.eclipse.milo.opcua.stack.core.types.builtin.Variant;
import org.eclipse.milo.opcua.stack.core.types.builtin.unsigned.UInteger;
import org.eclipse.milo.opcua.stack.core.types.enumerated.ServerState;
import org.eclipse.milo.opcua.stack.core.types.structured.Argument;
import org.eclipse.milo.opcua.stack.core.types.structured.BuildInfo;
import org.eclipse.milo.opcua.stack.core.types.structured.EUInformation;
import org.eclipse.milo.opcua.stack.core.types.structured.ServerStatusDataType;
import org.junit.jupiter.api.Test;

import java.util.Base64;
import java.util.List;
import java.util.Map;

import static org.eclipse.milo.opcua.stack.core.types.builtin.unsigned.Unsigned.uint;
import static org.junit.jupiter.api.Assertions.*;

/** Structured values (docs/CONTAINER_CONTRACT.md §7.1). */
public class StructuresTest {

    private static final EncodingContext CTX = DefaultEncodingContext.INSTANCE;

    private static final EUInformation EU =
        new EUInformation("urn:u", -1, new LocalizedText("en", "pc/min"), LocalizedText.english("pieces per minute"));

    @SuppressWarnings("unchecked")
    private static Map<String, Object> json(UaStructuredType v) {
        return (Map<String, Object>) ResultBuilder.encodeVariantValue(new Variant(ExtensionObject.encode(CTX, v)));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> structure(UaStructuredType v) {
        return (Map<String, Object>) json(v).get("structure");
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> fields(UaStructuredType v) {
        return (Map<String, Object>) structure(v).get("fields");
    }

    @Test
    void typeBodyAndFields() {
        Map<String, Object> out = json(EU);
        assertEquals("i=889", out.get("typeId"));
        assertEquals("binary", out.get("encoding"));
        ByteString body = ByteString.of(Base64.getDecoder().decode((String) out.get("body")));
        assertEquals(EU, ExtensionObject.of(body, NodeId.parse("i=889")).decode(CTX));
        assertEquals(Map.of("dataType", "i=887", "fields", Map.of(
            "NamespaceUri", "urn:u", "UnitId", -1,
            "DisplayName", Map.of("locale", "en", "text", "pc/min"),
            "Description", Map.of("locale", "en", "text", "pieces per minute"))), structure(EU));
        assertEquals(List.of("NamespaceUri", "UnitId", "DisplayName", "Description"), List.copyOf(fields(EU).keySet()));
    }

    @Test
    void variantTypeAndArray() {
        Variant v = new Variant(ExtensionObject.encodeArray(CTX, new UaStructuredType[]{EU, EU}));
        assertEquals("ExtensionObject", ResultBuilder.builtInTypeName(v));
        assertEquals(22, ResultBuilder.builtInTypeId("ExtensionObject"));
        assertEquals(2, ((List<?>) ResultBuilder.encodeVariantValue(v)).size());
    }

    @Test
    void nestedStructureEnumerationAndNullDateTime() {
        Map<String, Object> f = fields(new ServerStatusDataType(
            DateTime.NULL_VALUE, DateTime.NULL_VALUE, ServerState.Suspended,
            new BuildInfo(null, "", "p", "", "", DateTime.NULL_VALUE), uint(7), LocalizedText.NULL_VALUE));
        assertTrue(f.containsKey("StartTime"));
        assertNull(f.get("StartTime"));
        assertEquals(Map.of("value", 3, "name", "Suspended"), f.get("State"));
        assertEquals("7", f.get("SecondsTillShutdown").toString());
        Map<?, ?> build = (Map<?, ?>) f.get("BuildInfo");
        assertEquals("i=338", build.get("dataType"));
        assertNull(((Map<?, ?>) build.get("fields")).get("ProductUri"));
        assertEquals("", ((Map<?, ?>) build.get("fields")).get("ManufacturerName"));
    }

    @Test
    void nullAndEmptyArray() {
        assertNull(fields(new Argument("a", NodeId.parse("i=6"), 1, null, LocalizedText.NULL_VALUE)).get("ArrayDimensions"));
        Map<String, Object> f = fields(new Argument("a", NodeId.parse("i=6"), 1, new UInteger[0], LocalizedText.NULL_VALUE));
        assertEquals(List.of(), f.get("ArrayDimensions"));
        assertEquals("i=6", f.get("DataType"));
    }

    /** Every generated structure class has a getter for every field of its definition. */
    @Test
    void namesThatAreNotTheirGetters() {
        // AxisInformation.EURange is getEuRange.
        var axis = org.eclipse.milo.opcua.stack.core.types.structured.AxisInformation.definition(new NamespaceTable());
        assertTrue(java.util.Arrays.stream(axis.getFields()).anyMatch(f -> "EURange".equals(f.getName())));
        Map<String, Object> f = fields(new org.eclipse.milo.opcua.stack.core.types.structured.AxisInformation(
            EU, new org.eclipse.milo.opcua.stack.core.types.structured.Range(1.0, 2.0), LocalizedText.NULL_VALUE,
            org.eclipse.milo.opcua.stack.core.types.enumerated.AxisScaleEnumeration.Linear, new Double[]{0.5}));
        assertEquals(Map.of("dataType", "i=884", "fields", Map.of("Low", 1.0, "High", 2.0)), f.get("EURange"));
    }

    @Test
    void aTypeMiloDoesNotKnow() {
        Object out = Canonical.value(ExtensionObject.of(ByteString.of(new byte[]{1}), NodeId.parse("ns=2;i=5")));
        assertEquals(Map.of("typeId", "ns=2;i=5", "encoding", "binary", "body", "AQ=="), out);
    }
}

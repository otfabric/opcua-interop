package io.otfabric.opcuainterop;

import org.eclipse.milo.opcua.sdk.client.OpcUaClient;
import org.eclipse.milo.opcua.sdk.core.types.DynamicOptionSetType;
import org.eclipse.milo.opcua.sdk.core.types.DynamicStructType;
import org.eclipse.milo.opcua.sdk.core.types.DynamicType;
import org.eclipse.milo.opcua.sdk.core.types.DynamicUnionType;
import org.eclipse.milo.opcua.stack.core.NamespaceTable;
import org.eclipse.milo.opcua.stack.core.encoding.DefaultEncodingContext;
import org.eclipse.milo.opcua.stack.core.encoding.EncodingContext;
import org.eclipse.milo.opcua.stack.core.types.UaEnumeratedType;
import org.eclipse.milo.opcua.stack.core.types.UaStructuredType;
import org.eclipse.milo.opcua.stack.core.types.builtin.DateTime;
import org.eclipse.milo.opcua.stack.core.types.builtin.ExtensionObject;
import org.eclipse.milo.opcua.stack.core.types.builtin.Matrix;
import org.eclipse.milo.opcua.stack.core.types.builtin.NodeId;
import org.eclipse.milo.opcua.stack.core.types.builtin.OptionSetUInteger;
import org.eclipse.milo.opcua.stack.core.types.enumerated.StructureType;
import org.eclipse.milo.opcua.stack.core.types.structured.StructureDefinition;
import org.eclipse.milo.opcua.stack.core.types.structured.StructureField;

import java.lang.reflect.Array;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * The "structure" member of an ExtensionObject (docs/CONTAINER_CONTRACT.md
 * §7.1): the object Milo decoded, walked by the StructureDefinition Milo has
 * of its type — generated classes of namespace 0, and the types Milo read from
 * the server otherwise.
 */
final class Structures {

    /** The session whose types and namespaces decode; null without a session. */
    private static volatile OpcUaClient client;

    private Structures() {}

    static void useSession(OpcUaClient c) { client = c; }

    /** The structure of an ExtensionObject, or null when Milo does not decode it. */
    static Map<String, Object> of(ExtensionObject eo) {
        if (eo.isNull()) return null;
        OpcUaClient c = client;
        EncodingContext ctx = c != null ? c.getStaticEncodingContext() : DefaultEncodingContext.INSTANCE;
        try {
            return structure(eo.decode(ctx), ctx);
        } catch (Exception notStatic) {
            // Not a type of namespace 0: the types of the server.
            if (c == null) return null;
            try {
                EncodingContext dynamic = c.getDynamicEncodingContext();
                return structure(eo.decode(dynamic), dynamic);
            } catch (Exception e) {
                System.err.println("[milo] warn: no structure of " + eo.getEncodingOrTypeId() + ": " + e);
                return null;
            }
        }
    }

    static Map<String, Object> structure(UaStructuredType v, EncodingContext ctx) throws ReflectiveOperationException {
        Map<String, Object> out = new LinkedHashMap<>();
        Map<String, Object> fields = new LinkedHashMap<>();
        if (v instanceof DynamicType d) {
            out.put("dataType", ResultBuilder.nodeIdToString(d.getDataType().getNodeId()));
        } else {
            NodeId id = v.getTypeId().toNodeId(ctx.getNamespaceTable())
                .orElseThrow(() -> new IllegalStateException("no namespace index of " + v.getTypeId()));
            out.put("dataType", ResultBuilder.nodeIdToString(id));
        }
        if (v instanceof DynamicUnionType u) {
            StructureField[] defs = fieldsOf(u.getDataTypeDefinition());
            int sw = 0;
            if (u.getValue().isPresent()) {
                var uv = u.getValue().get();
                for (int i = 0; i < defs.length; i++) {
                    if (Objects.equals(defs[i].getName(), uv.fieldName())) sw = i + 1;
                }
                if (sw == 0) throw new IllegalStateException("no union member " + uv.fieldName());
                fields.put(uv.fieldName(), field(uv.fieldValue(), allowsSubtypes(u.getDataTypeDefinition(), defs[sw - 1]), ctx));
            }
            out.put("switchValue", sw);
        } else if (v instanceof DynamicStructType s) {
            StructureDefinition def = s.getDataTypeDefinition();
            for (StructureField f : fieldsOf(def)) {
                if (!s.getMembers().containsKey(f.getName())) continue; // an optional field that is absent
                fields.put(f.getName(), field(s.getMembers().get(f.getName()), allowsSubtypes(def, f), ctx));
            }
        } else if (v instanceof DynamicOptionSetType o) {
            fields.put("Value", field(o.getValue(), false, ctx));
            fields.put("ValidBits", field(o.getValidBits(), false, ctx));
        } else {
            StructureDefinition def = (StructureDefinition) v.getClass()
                .getMethod("definition", NamespaceTable.class).invoke(null, ctx.getNamespaceTable());
            if (def.getStructureType() == StructureType.Union
                || def.getStructureType() == StructureType.UnionWithSubtypedValues) {
                throw new IllegalStateException("a generated union class: " + v.getClass()); // Milo 1.1.8 has none
            }
            for (StructureField f : fieldsOf(def)) {
                Object value = getter(v.getClass(), f.getName()).invoke(v);
                if (value == null && def.getStructureType() == StructureType.StructureWithOptionalFields && f.getIsOptional()) {
                    continue; // absent: the generated class has null for it
                }
                fields.put(f.getName(), field(value, allowsSubtypes(def, f), ctx));
            }
        }
        out.put("fields", fields);
        return out;
    }

    private static StructureField[] fieldsOf(StructureDefinition def) {
        return Objects.requireNonNullElse(def.getFields(), new StructureField[0]);
    }

    /** IsOptional says "subtypes allowed" in these two kinds (Part 3 §8.49). */
    private static boolean allowsSubtypes(StructureDefinition def, StructureField f) {
        return f.getIsOptional() && (def.getStructureType() == StructureType.StructureWithSubtypedValues
            || def.getStructureType() == StructureType.UnionWithSubtypedValues);
    }

    /** getEuRange for EURange, getZeroRtt for ZeroRTT, getPriorityValuePcp for PriorityValue_PCP. */
    private static Method getter(Class<?> c, String field) throws NoSuchMethodException {
        String want = "get" + field.replace("_", "");
        for (Method m : c.getMethods()) {
            if (m.getParameterCount() == 0 && m.getName().equalsIgnoreCase(want)) return m;
        }
        throw new NoSuchMethodException(c.getName() + "." + want);
    }

    private static Object field(Object v, boolean subtypes, EncodingContext ctx) throws ReflectiveOperationException {
        if (v == null) return null;
        if (v instanceof Matrix m) {
            Object nested = m.nestedArrayValue();
            return nested == null ? null : field(nested, subtypes, ctx);
        }
        if (v.getClass().isArray()) {
            int n = Array.getLength(v);
            List<Object> out = new ArrayList<>(n);
            for (int i = 0; i < n; i++) out.add(field(Array.get(v, i), subtypes, ctx));
            return out;
        }
        if (v instanceof UaEnumeratedType e) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("value", e.getValue());
            if (e.getName() != null && !e.getName().isEmpty()) out.put("name", e.getName());
            return out;
        }
        if (v instanceof UaStructuredType s) {
            return subtypes ? Canonical.value(ExtensionObject.encode(ctx, s)) : structure(s, ctx);
        }
        if (v instanceof OptionSetUInteger<?> o) return Canonical.value(o.getValue());
        if (v instanceof DateTime t && t.getUtcTime() == 0) return null;
        return Canonical.value(v);
    }
}

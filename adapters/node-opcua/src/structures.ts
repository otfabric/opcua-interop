// SPDX-License-Identifier: MIT
//
// ExtensionObjects (docs/CONTAINER_CONTRACT.md §7) and their "structure" member
// (§7.1): the object node-opcua decoded, walked by the schema node-opcua has of
// its type — the generated classes of namespace 0, and the types it read from
// the server otherwise (resolveStructures).

import {
    BinaryStream,
    ClientSession,
    DataType,
    ExtensionObject,
    getExtraDataTypeManager,
    NodeId,
    resolveDynamicExtensionObject,
    Variant,
} from "node-opcua";
import { OpaqueStructure } from "node-opcua-extension-object";
import { FieldCategory, findBuiltInType, getStandardDataTypeFactory } from "node-opcua-factory";
import type { EnumerationDefinition, FieldType, IStructuredTypeSchema } from "node-opcua-factory";

import { dateToString, log, nodeIdToString, scalarJson } from "./util.js";

/** node-opcua's object does not tell what the contract asks for. */
class Unrepresentable extends Error {}

/** What node-opcua decoded of a structure of a server's own type. */
const resolved = new WeakMap<object, ExtensionObject>();

/** The value Invalid of node-opcua's generated enumerations: the value on the wire was one it does not know. */
const INVALID_ENUMERATION = 0xffffffff;

/**
 * Decodes the structures of the server's own types (OpaqueStructure up to here)
 * with node-opcua's data type manager, which reads the DataTypeDefinitions from
 * the server. One that cannot be decoded stays opaque.
 */
export async function resolveStructures(session: ClientSession, variants: (Variant | null | undefined)[]): Promise<void> {
    const opaque = variants.flatMap((v) => (Array.isArray(v?.value) ? v.value : [v?.value])).filter((x) => x instanceof OpaqueStructure);
    if (opaque.length === 0) return;
    try {
        const manager = await getExtraDataTypeManager(session);
        for (const o of opaque) {
            const holder = new Variant({ dataType: DataType.ExtensionObject, value: o });
            await resolveDynamicExtensionObject(session, holder, manager);
            if (holder.value && holder.value !== o && !(holder.value instanceof OpaqueStructure)) resolved.set(o, holder.value);
        }
    } catch (e) {
        log("warn", `cannot read the data types of the server: ${(e as Error).message}`);
    }
}

/**
 * §7 ExtensionObject. The "body" of a structure node-opcua decoded is its own
 * encoding of it. Members that cannot be established are left out.
 */
export function extensionObjectJson(v: unknown): unknown {
    if (v === null || v === undefined) return null;
    const out: Record<string, unknown> = {};
    if (v instanceof OpaqueStructure) {
        out.typeId = nodeIdToString(v.nodeId);
        out.encoding = "binary";
        out.body = v.buffer.toString("base64");
        const o = resolved.get(v);
        if (o) addStructure(out, o);
        return out;
    }
    if (!(v instanceof ExtensionObject)) return out;
    const typeId = v.schema.encodingDefaultBinary;
    if (typeId && typeId.value !== 0) out.typeId = nodeIdToString(typeId);
    try {
        const stream = new BinaryStream(v.binaryStoreSize());
        v.encode(stream);
        out.encoding = "binary";
        out.body = stream.buffer.subarray(0, stream.length).toString("base64");
    } catch (e) {
        log("warn", `cannot encode ${v.schema.name}: ${(e as Error).message}`);
    }
    addStructure(out, v);
    return out;
}

function addStructure(out: Record<string, unknown>, o: ExtensionObject): void {
    out.dataTypeName = o.schema.name;
    try {
        out.structure = structureJson(o);
    } catch (e) {
        log("warn", `no structure of ${o.schema.name}: ${(e as Error).message}`);
    }
}

/** §7.1: the DataType and the fields of a structure node-opcua decoded. */
export function structureJson(o: unknown): Record<string, unknown> {
    const schema = (o as { schema?: IStructuredTypeSchema } | null)?.schema;
    if (!schema) throw new Unrepresentable(`a ${typeof o} where the field is a structure`);
    const dataType = dataTypeOf(o as object, schema);
    if (!dataType) throw new Unrepresentable(`node-opcua has no DataType NodeId of ${schema.name}`);
    const object = o as Record<string, unknown>;
    const out: Record<string, unknown> = { dataType: nodeIdToString(dataType) };
    const fields: Record<string, unknown> = {};
    const all = allFields(schema);
    if (schema.baseType === "Union") {
        const selector = all.find((f) => f.switchValue === undefined);
        if (!selector) throw new Unrepresentable(`the union ${schema.name} has no switch field`);
        const sw = Number(object[selector.name] ?? 0);
        const member = all.find((f) => f.switchValue === sw);
        if (sw !== 0 && !member) throw new Unrepresentable(`the union ${schema.name} has no member ${sw}`);
        out.switchValue = sw;
        if (member) fields[member.originalName] = fieldJson(member, object[member.name]);
    } else {
        for (const f of all) {
            const value = object[f.name];
            if (value === undefined && f.switchBit !== undefined) continue; // an optional field that is absent
            fields[f.originalName] = fieldJson(f, value);
        }
    }
    out.fields = fields;
    return out;
}

function dataTypeOf(o: object, schema: IStructuredTypeSchema): NodeId | undefined {
    const own = (o.constructor as { dataTypeNodeId?: NodeId }).dataTypeNodeId;
    return [schema.dataTypeNodeId, own].find((n) => n && !NodeId.sameNodeId(n, NodeId.nullNodeId));
}

/** The fields of the base types first, as they are encoded. */
function allFields(schema: IStructuredTypeSchema): FieldType[] {
    const base = schema.getBaseSchema();
    const inherited = base ? allFields(base) : [];
    // The bit fields of an encoding mask are not fields: node-opcua keeps them in bitFields.
    return [...inherited, ...schema.fields.filter((f) => !inherited.some((i) => i.name === f.name))];
}

function fieldJson(f: FieldType, value: unknown): unknown {
    if (f.isArray) {
        if (value === null || value === undefined) return null;
        return Array.from(value as ArrayLike<unknown>, (x) => elementJson(f, x));
    }
    return elementJson(f, value);
}

function elementJson(f: FieldType, v: unknown): unknown {
    if (v === undefined || v === null) return null;
    if (v instanceof Variant) return scalarJson(DataType.Variant, v);
    switch (f.category) {
        case FieldCategory.enumeration:
            return enumerationJson(f, Number(v));
        case FieldCategory.complex:
            return f.allowSubTypes ? extensionObjectJson(v) : structureJson(v);
    }
    const dt = builtInType(f);
    if (dt === DataType.DateTime) {
        const t = (v as Date).getTime();
        return Number.isNaN(t) || t <= Date.UTC(1601, 0, 1) ? null : dateToString(v as Date);
    }
    return scalarJson(dt, v);
}

function builtInType(f: FieldType): DataType {
    // field.schema is the simple type, or the built-in type it derives from.
    const names = [f.schema.name, f.schema.subType];
    for (const n of names) {
        if (!n) continue;
        const direct = DataType[n as keyof typeof DataType];
        if (direct !== undefined) return direct;
        const t = DataType[findBuiltInType(n).name as keyof typeof DataType];
        if (t !== undefined) return t;
    }
    throw new Unrepresentable(`the built-in type of the field ${f.originalName} (${f.fieldType})`);
}

function enumerationJson(f: FieldType, value: number): unknown {
    if (value === INVALID_ENUMERATION) throw new Unrepresentable(`a value of ${f.fieldType} that node-opcua does not know`);
    const typed = (f.schema as EnumerationDefinition).typedEnum;
    // The flags enumerations node-opcua generated for namespace 0 are the
    // OptionSets, except NodeClass; of a server's own types an OptionSet is a
    // basic type.
    const std = getStandardDataTypeFactory();
    if (typed.isFlaggable && f.schema.name !== "NodeClass" && std.hasEnumeration(f.schema.name) && std.getEnumeration(f.schema.name) === f.schema) {
        return value;
    }
    const item = (typed as unknown as Record<number, { key: string } | undefined>)[value];
    return item && !item.key.includes(" | ") ? { value, name: item.key } : { value };
}

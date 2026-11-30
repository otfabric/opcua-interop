// SPDX-License-Identifier: MIT
using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Text.Json.Nodes;
using Opc.Ua;

namespace OpcUaInterop
{
    /// <summary>The stack's object does not tell what the contract asks for.</summary>
    internal sealed class UnrepresentableException : Exception
    {
        public UnrepresentableException(string message) : base(message)
        {
        }
    }

    /// <summary>
    /// The "structure" member of an ExtensionObject (docs/CONTAINER_CONTRACT.md §7.1): the
    /// object the stack decoded, by the properties its data contract (DataMember) maps to
    /// the fields of the DataType.
    /// </summary>
    internal static class Structures
    {
        private const BindingFlags Declared = BindingFlags.Public | BindingFlags.Instance | BindingFlags.DeclaredOnly;

        /// <summary>The NamespaceArray of the connected server, for types that are not in namespace 0.</summary>
        public static NamespaceTable SessionNamespaces { get; set; }

        private sealed record Field(string Name, PropertyInfo Property);

        /// <summary>The structure, or null (with a warning) when it cannot be represented.</summary>
        public static JsonObject TryJson(IEncodeable value)
        {
            try
            {
                return Json(value);
            }
            catch (Exception e)
            {
                Exception cause = e is TargetInvocationException && e.InnerException != null ? e.InnerException : e;
                Console.Error.WriteLine("[dotnet] warn: no structure of " + value.GetType().Name + ": " + cause.Message);
                return null;
            }
        }

        public static JsonObject Json(IEncodeable value)
        {
            Type type = value.GetType();
            var o = new JsonObject { ["dataType"] = DataType(value.TypeId, type) };
            var fields = new JsonObject();
            List<Field> all = Fields(type);
            PropertyInfo sw = type.GetProperty("SwitchField");
            PropertyInfo mask = type.GetProperty("EncodingMask");
            if (sw != null && sw.PropertyType.IsEnum)
            {
                object selected = sw.GetValue(value);
                uint n = Convert.ToUInt32(selected, Inv.C);
                o["switchValue"] = n;
                if (n != 0)
                {
                    Field f = Named(all, Enum.GetName(sw.PropertyType, selected), type);
                    fields[f.Name] = Value(f.Property.GetValue(value), f.Property.PropertyType);
                }
            }
            else
            {
                Dictionary<PropertyInfo, uint> bits = mask == null ? new Dictionary<PropertyInfo, uint>() : OptionalBits(all, type);
                uint present = mask == null ? 0 : Convert.ToUInt32(mask.GetValue(value), Inv.C);
                foreach (Field f in all)
                {
                    if (bits.TryGetValue(f.Property, out uint bit) && (present & bit) == 0)
                    {
                        continue; // an optional field that is absent
                    }
                    fields[f.Name] = Value(f.Property.GetValue(value), f.Property.PropertyType);
                }
            }
            o["fields"] = fields;
            return o;
        }

        private static string DataType(ExpandedNodeId id, Type type)
        {
            if (id.IsNull)
            {
                throw new UnrepresentableException("the stack has no DataType NodeId of " + type.Name);
            }
            if (string.IsNullOrEmpty(id.NamespaceUri) || id.NamespaceUri == Opc.Ua.Namespaces.OpcUa)
            {
                return Canonical.NodeId(Canonical.Local(id));
            }
            NodeId local = SessionNamespaces == null ? NodeId.Null : ExpandedNodeId.ToNodeId(id, SessionNamespaces);
            if (local.IsNull)
            {
                throw new UnrepresentableException("the server has no namespace " + id.NamespaceUri);
            }
            return Canonical.NodeId(local);
        }

        /// <summary>The fields of the base types first, as they are encoded.</summary>
        private static List<Field> Fields(Type type)
        {
            var chain = new List<Type>();
            for (Type t = type; t != null && t != typeof(object); t = t.BaseType)
            {
                chain.Insert(0, t);
            }
            var fields = new List<Field>();
            foreach (Type t in chain)
            {
                foreach (PropertyInfo p in t.GetProperties(Declared).OrderBy(Order))
                {
                    string name = FieldName(p);
                    if (name != null && name != "EncodingMask" && name != "SwitchField" && !fields.Any(f => f.Name == name))
                    {
                        fields.Add(new Field(name, p));
                    }
                }
            }
            return fields;
        }

        private static CustomAttributeData Member(PropertyInfo p) =>
            p.GetCustomAttributesData().FirstOrDefault(a => a.AttributeType.Name is "DataMemberAttribute" or "DataTypeFieldAttribute");

        private static int Order(PropertyInfo p)
        {
            CustomAttributeData a = Member(p);
            if (a != null)
            {
                foreach (CustomAttributeNamedArgument arg in a.NamedArguments)
                {
                    if (arg.MemberName == "Order" && arg.TypedValue.Value is int order)
                    {
                        return order;
                    }
                }
            }
            return int.MaxValue;
        }

        /// <summary>The field name in the data contract; null for a property that is no field.</summary>
        private static string FieldName(PropertyInfo p)
        {
            CustomAttributeData a = Member(p);
            if (a == null || p.GetIndexParameters().Length > 0)
            {
                return null;
            }
            foreach (CustomAttributeNamedArgument arg in a.NamedArguments)
            {
                if (arg.MemberName == "Name" && arg.TypedValue.Value is string s && s.Length > 0)
                {
                    return s;
                }
            }
            return p.Name;
        }

        private static Field Named(List<Field> all, string name, Type type) =>
            all.FirstOrDefault(f => f.Name == name || f.Property.Name == name) ??
            throw new UnrepresentableException("no property of " + type.Name + " for its field " + name);

        /// <summary>The bits of the EncodingMask: the stack's enumeration &lt;class&gt;Fields.</summary>
        private static Dictionary<PropertyInfo, uint> OptionalBits(List<Field> all, Type type)
        {
            Type names = type.Assembly.GetType(type.FullName + "Fields") ?? type.GetNestedType(type.Name + "Fields");
            if (names == null || !names.IsEnum)
            {
                throw new UnrepresentableException("no enumeration of the optional fields of " + type.Name);
            }
            var bits = new Dictionary<PropertyInfo, uint>();
            foreach (object v in Enum.GetValues(names))
            {
                uint bit = Convert.ToUInt32(v, Inv.C);
                if (bit != 0)
                {
                    bits[Named(all, Enum.GetName(names, v), type).Property] = bit;
                }
            }
            return bits;
        }

        private static JsonNode Value(object v, Type declared)
        {
            Type t = v?.GetType();
            if (t is { IsGenericType: true } && t.GetGenericTypeDefinition().Name == "ArrayOf`1")
            {
                // null for a null array, which is not an empty one
                if (t.GetMethod("ToArray", Type.EmptyTypes).Invoke(v, null) is not Array elements)
                {
                    return null;
                }
                var a = new JsonArray();
                foreach (object e in elements)
                {
                    a.Add(Value(e, t.GetGenericArguments()[0]));
                }
                return a;
            }
            switch (v)
            {
                case null:
                    return null;
                case DateTimeUtc time:
                    return Canonical.HasTime(time) ? JsonValue.Create(Canonical.Time(time)) : null;
                case Enum en:
                    return Enumeration(en);
                case EnumValue ev:
                    return ev.ToObject() is Enum known ? Enumeration(known) : new JsonObject { ["value"] = Convert.ToInt32(ev.ToObject(), Inv.C) };
                case IEncodeable enc:
                    // An instance of another class than the field's: the field allows subtypes.
                    return enc.GetType() == declared ? Json(enc) : Canonical.EncodeableJson(enc);
                case ExtensionObject or Variant or DataValue or DiagnosticInfo or string or bool or sbyte or byte or short or ushort
                    or int or uint or long or ulong or float or double or Uuid or Guid or ByteString or XmlElement or NodeId or ExpandedNodeId
                    or StatusCode or QualifiedName or LocalizedText:
                    return Canonical.Boxed(v);
                default:
                    throw new UnrepresentableException("a field of type " + t.Name);
            }
        }

        /// <summary>An enumeration has the base type Int32; an OptionSet has the one of its integer type.</summary>
        private static JsonNode Enumeration(Enum v)
        {
            Type t = v.GetType();
            Type integer = Enum.GetUnderlyingType(t);
            if (integer != typeof(int))
            {
                return Canonical.Scalar(Convert.ChangeType(v, integer, Inv.C));
            }
            var o = new JsonObject { ["value"] = Convert.ToInt32(v, Inv.C) };
            string name = Enum.GetName(t, v);
            if (name != null)
            {
                o["name"] = name;
            }
            return o;
        }
    }
}

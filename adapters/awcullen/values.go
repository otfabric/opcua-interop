// SPDX-License-Identifier: MIT

package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/awcullen/opcua/ua"
	"github.com/google/uuid"
)

// builtInNames are the OPC UA built-in types; the index is both the Variant type
// (Part 6 Table 1) and the NodeId of the DataType in namespace 0.
var builtInNames = []string{
	"Null", "Boolean", "SByte", "Byte", "Int16", "UInt16", "Int32", "UInt32", "Int64", "UInt64", "Float", "Double",
	"String", "DateTime", "Guid", "ByteString", "XmlElement", "NodeId", "ExpandedNodeId", "StatusCode",
	"QualifiedName", "LocalizedText", "ExtensionObject", "DataValue", "Variant", "DiagnosticInfo",
}

// goTypes are the types awcullen/opcua gives the values of a Variant, by built-in type.
var goTypes = []reflect.Type{
	nil, reflect.TypeFor[bool](), reflect.TypeFor[int8](), reflect.TypeFor[uint8](), reflect.TypeFor[int16](),
	reflect.TypeFor[uint16](), reflect.TypeFor[int32](), reflect.TypeFor[uint32](), reflect.TypeFor[int64](),
	reflect.TypeFor[uint64](), reflect.TypeFor[float32](), reflect.TypeFor[float64](), reflect.TypeFor[string](),
	reflect.TypeFor[time.Time](), reflect.TypeFor[uuid.UUID](), reflect.TypeFor[ua.ByteString](),
	reflect.TypeFor[ua.XMLElement](), reflect.TypeFor[ua.NodeID](), reflect.TypeFor[ua.ExpandedNodeID](),
	reflect.TypeFor[ua.StatusCode](), reflect.TypeFor[ua.QualifiedName](), reflect.TypeFor[ua.LocalizedText](),
	reflect.TypeFor[ua.ExtensionObject](), reflect.TypeFor[ua.DataValue](), reflect.TypeFor[ua.Variant](),
	reflect.TypeFor[ua.DiagnosticInfo](),
}

// builtInID is the number of a built-in type name, 0 for any other name.
func builtInID(name string) uint32 {
	for i, n := range builtInNames {
		if i > 0 && n == name {
			return uint32(i)
		}
	}
	return 0
}

// builtInOf is the built-in type of a value the stack decoded: of its elements for an
// array or a matrix, 0 for no value.
func builtInOf(v any) int {
	if v == nil {
		return 0
	}
	if _, ok := v.(ua.NodeID); ok {
		return 17
	}
	t := reflect.TypeOf(v)
	for {
		for i, known := range goTypes {
			if t == known {
				return i
			}
		}
		if t.Kind() != reflect.Slice {
			break
		}
		t = t.Elem()
	}
	return 22
}

// statusJSON is a StatusCode in a result (§3).
type statusJSON struct {
	Name     string `json:"name"`
	Code     uint32 `json:"code"`
	Severity string `json:"severity"`
}

func statusOf(s ua.StatusCode) statusJSON {
	name, ok := statusNames[uint32(s)&0xFFFF0000]
	if !ok {
		name = fmt.Sprintf("0x%08X", uint32(s))
	}
	severity := "Good"
	switch uint32(s) >> 30 {
	case 1:
		severity = "Uncertain"
	case 2, 3:
		severity = "Bad"
	}
	return statusJSON{Name: name, Code: uint32(s), Severity: severity}
}

func isGood(s ua.StatusCode) bool { return uint32(s)>>30 == 0 }

func isBad(s ua.StatusCode) bool { return uint32(s)>>30 >= 2 }

// nodeIDString is the canonical form (§6); the stack has nil for the null NodeId.
func nodeIDString(n ua.NodeID) string {
	if n == nil {
		return "i=0"
	}
	return fmt.Sprint(n)
}

// nullTime is the DateTime 0 of the wire, which the stack decodes to this time.
var nullTime = time.Date(1601, 1, 1, 0, 0, 0, 0, time.UTC)

func isNullTime(t time.Time) bool { return t.IsZero() || !t.After(nullTime) }

func timeString(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000Z")
}

func localizedText(t ua.LocalizedText) map[string]string {
	return map[string]string{"locale": t.Locale, "text": t.Text}
}

// typed adds dataType, builtInType and value to a result.
func typed(r map[string]any, v any) map[string]any {
	id := builtInOf(v)
	r["dataType"], r["builtInType"], r["value"] = builtInNames[id], id, encodeValue(v)
	return r
}

// encodeValue is the value of a Variant in a result (§7).
func encodeValue(x any) any {
	switch v := x.(type) {
	case nil:
		return nil
	case int64:
		return strconv.FormatInt(v, 10)
	case uint64:
		return strconv.FormatUint(v, 10)
	case float32:
		return finite(float64(v), v)
	case float64:
		return finite(v, v)
	case bool, int8, uint8, int16, uint16, int32, uint32, string:
		return v
	case time.Time:
		return timeString(v)
	case uuid.UUID:
		return v.String()
	case ua.ByteString:
		return base64.StdEncoding.EncodeToString([]byte(v))
	case ua.XMLElement:
		return string(v)
	case ua.NodeID:
		return nodeIDString(v)
	case ua.ExpandedNodeID:
		return v.String()
	case ua.StatusCode:
		return statusOf(v)
	case ua.QualifiedName:
		return map[string]any{"ns": v.NamespaceIndex, "name": v.Name}
	case ua.LocalizedText:
		return localizedText(v)
	case ua.DataValue:
		return dataValueJSON(v)
	}
	rv := reflect.ValueOf(x)
	if rv.Kind() != reflect.Slice {
		return extensionObject(x)
	}
	if rv.IsNil() {
		return nil
	}
	out := make([]any, rv.Len())
	variants := rv.Type().Elem() == reflect.TypeFor[ua.Variant]()
	nodeIDs := rv.Type().Elem() == reflect.TypeFor[ua.NodeID]()
	for i := range out {
		item := rv.Index(i).Interface()
		switch {
		case variants:
			out[i] = typed(map[string]any{}, item)
		case item == nil && nodeIDs:
			out[i] = nodeIDString(nil)
		default:
			out[i] = encodeValue(item)
		}
	}
	return out
}

func finite(f float64, v any) any {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return nil
	}
	return v
}

// dataValueJSON has only the members that are present.
func dataValueJSON(v ua.DataValue) map[string]any {
	r := typed(map[string]any{"statusCode": statusOf(v.StatusCode)}, v.Value)
	timestamps(r, v)
	return r
}

// timestamps adds the timestamps a DataValue has.
func timestamps(r map[string]any, v ua.DataValue) {
	if !isNullTime(v.SourceTimestamp) {
		r["sourceTimestamp"] = timeString(v.SourceTimestamp)
	}
	if !isNullTime(v.ServerTimestamp) {
		r["serverTimestamp"] = timeString(v.ServerTimestamp)
	}
}

// parseLiteral turns a value literal (§12) into the Go value of the stack for it.
func parseLiteral(typ, lit string) (any, error) {
	if base, ok := strings.CutSuffix(typ, "[]"); ok {
		var items []string
		switch {
		case strings.HasPrefix(lit, "["):
			if err := json.Unmarshal([]byte(lit), &items); err != nil {
				return nil, err
			}
		case lit != "":
			items = strings.Split(lit, ",")
		}
		return parseArray(base, items)
	}
	if v, ok, err := parseNumber(typ, lit); ok {
		return v, err
	}
	switch typ {
	case "Boolean":
		switch lit {
		case "true", "1":
			return true, nil
		case "false", "0":
			return false, nil
		}
		return nil, fmt.Errorf("not a Boolean: %q", lit)
	case "String":
		return lit, nil
	case "DateTime":
		return time.Parse(time.RFC3339Nano, lit)
	case "Guid":
		return uuid.Parse(lit)
	case "ByteString":
		b, err := base64.StdEncoding.DecodeString(lit)
		return ua.ByteString(b), err
	case "XmlElement":
		return ua.XMLElement(lit), nil
	case "NodeId":
		ref, err := parseNodeRef(lit)
		if err == nil && ref.uri != "" {
			err = fmt.Errorf("no nsu= in a NodeId literal: %q", lit)
		}
		return ref.id, err
	case "ExpandedNodeId":
		return parseExpandedNodeID(lit)
	case "QualifiedName":
		ns, name, ok := strings.Cut(lit, ":")
		if !ok {
			return nil, fmt.Errorf("not a QualifiedName: %q", lit)
		}
		n, err := strconv.ParseUint(ns, 10, 16)
		return ua.QualifiedName{NamespaceIndex: uint16(n), Name: name}, err
	case "LocalizedText":
		locale, text, ok := strings.Cut(lit, ":")
		if !ok {
			return nil, fmt.Errorf("not a LocalizedText: %q", lit)
		}
		return ua.LocalizedText{Text: text, Locale: locale}, nil
	case "ExtensionObject":
		return parseExtensionObject(lit)
	case "Variant", "DataValue":
		inner, value, ok := strings.Cut(lit, ":")
		if !ok {
			return nil, fmt.Errorf("not <Type>:<literal>: %q", lit)
		}
		v, err := parseLiteral(inner, value)
		if typ == "DataValue" {
			return ua.DataValue{Value: v}, err
		}
		return v, err
	}
	return nil, fmt.Errorf("unknown type %q", typ)
}

// parseNumber reads the numeric types and StatusCode; ok is false for any other type.
func parseNumber(typ, lit string) (v any, ok bool, err error) {
	id := int(builtInID(typ))
	switch typ {
	case "SByte", "Int16", "Int32", "Int64":
		n, err := strconv.ParseInt(lit, 10, goTypes[id].Bits())
		return reflect.ValueOf(n).Convert(goTypes[id]).Interface(), true, err
	case "Byte", "UInt16", "UInt32", "UInt64":
		n, err := strconv.ParseUint(lit, 10, goTypes[id].Bits())
		return reflect.ValueOf(n).Convert(goTypes[id]).Interface(), true, err
	case "Float", "Double":
		f, err := strconv.ParseFloat(lit, goTypes[id].Bits())
		return reflect.ValueOf(f).Convert(goTypes[id]).Interface(), true, err
	case "StatusCode":
		n, err := strconv.ParseUint(lit, 0, 32)
		return ua.StatusCode(n), true, err
	}
	return nil, false, nil
}

// parseArray makes a typed slice, so that the Variant has the right type also when it
// is empty.
func parseArray(base string, items []string) (any, error) {
	id := builtInID(base)
	if id == 0 || base == "DiagnosticInfo" {
		return nil, fmt.Errorf("unknown type %q", base)
	}
	out := reflect.MakeSlice(reflect.SliceOf(goTypes[id]), len(items), len(items))
	for i, item := range items {
		v, err := parseLiteral(base, item)
		if err != nil {
			return nil, err
		}
		out.Index(i).Set(reflect.ValueOf(v))
	}
	return out.Interface(), nil
}

func parseExpandedNodeID(lit string) (ua.ExpandedNodeID, error) {
	id := ua.ParseExpandedNodeID(lit)
	if id.NodeID == nil {
		return id, fmt.Errorf("not an ExpandedNodeId: %q", lit)
	}
	return id, nil
}

// literalValue keeps the leniency of `write` and `call` (§12): an unknown type or a
// malformed literal goes out as a String, and the server answers.
func literalValue(typ, lit string) any {
	if v, err := parseLiteral(typ, lit); err == nil {
		return v
	}
	return lit
}

var nodeIDForm = regexp.MustCompile(`^(ns=[0-9]+;)?[isgb]=.`)

// nodeRef is a --node argument (§8). A namespace URI is resolved once connected.
type nodeRef struct {
	uri string
	id  ua.NodeID
}

func parseNodeRef(s string) (nodeRef, error) {
	ident, uri := s, ""
	if rest, ok := strings.CutPrefix(s, "nsu="); ok {
		if uri, ident, ok = strings.Cut(rest, ";"); !ok || uri == "" || strings.HasPrefix(ident, "ns=") {
			return nodeRef{}, fmt.Errorf("malformed NodeId: %q", s)
		}
	}
	if !nodeIDForm.MatchString(ident) {
		return nodeRef{}, fmt.Errorf("malformed NodeId: %q", s)
	}
	id := ua.ParseNodeID(ident)
	if ident == "i=0" || ident == "ns=0;i=0" { // nil to the stack, like a malformed one
		id = ua.NewNodeIDNumeric(0, 0)
	}
	if id == nil {
		return nodeRef{}, fmt.Errorf("malformed NodeId: %q", s)
	}
	return nodeRef{uri: uri, id: id}, nil
}

// inNamespace is the NodeId with another namespace index.
func inNamespace(id ua.NodeID, ns uint16) ua.NodeID {
	switch n := id.(type) {
	case ua.NodeIDNumeric:
		n.NamespaceIndex = ns
		return n
	case ua.NodeIDString:
		n.NamespaceIndex = ns
		return n
	case ua.NodeIDGUID:
		n.NamespaceIndex = ns
		return n
	case ua.NodeIDOpaque:
		n.NamespaceIndex = ns
		return n
	}
	return id
}

// repeated is a flag that may be given several times.
type repeated []string

func (r *repeated) String() string     { return strings.Join(*r, ",") }
func (r *repeated) Set(s string) error { *r = append(*r, s); return nil }

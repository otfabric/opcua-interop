// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"os"
	"reflect"
	"strings"
	"time"

	"github.com/awcullen/opcua/ua"
	"github.com/google/uuid"
)

// extensionObject is a structure in a result (§7, §7.1): what the stack decoded, never
// decoded here. The stack drops a structure of a type it does not know, which leaves
// nothing to report.
func extensionObject(v any) any {
	t := reflect.TypeOf(v)
	if t.Kind() != reflect.Struct {
		return fmt.Sprint(v)
	}
	r := map[string]any{"dataTypeName": specName(t.Name())}
	if id, ok := ua.FindBinaryEncodingIDForType(t); ok {
		r["typeId"] = id.String()
		if body, err := encodeBody(v); err == nil {
			r["encoding"], r["body"] = "binary", base64.StdEncoding.EncodeToString(body)
		}
	}
	if s := structure(reflect.ValueOf(v)); s != nil {
		r["structure"] = s
	}
	return r
}

// encodeBody is the stack's encoding of a structure it decoded.
func encodeBody(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := ua.NewBinaryEncoder(&buf, ua.NewEncodingContext()).Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// structure lists the fields of a structure of namespace 0, or nil for a type whose
// DataType is not known. The stack has no difference between a null and an empty
// String or ByteString: such a field is left out, since §7.1 tells them apart.
func structure(v reflect.Value) map[string]any {
	dataType, ok := dataTypeIDs[v.Type().Name()]
	if !ok {
		return nil
	}
	fields := map[string]any{}
	for i := range v.NumField() {
		name := specName(v.Type().Field(i).Name)
		if value, ok := fieldValue(v.Field(i)); ok {
			fields[name] = value
		} else {
			fmt.Fprintf(os.Stderr, "structure %s: %s left out: null or empty, the stack does not say\n", v.Type().Name(), name)
		}
	}
	return map[string]any{"dataType": fmt.Sprintf("i=%d", dataType), "fields": fields}
}

// fieldValue is the value of a structure field, false when the stack does not tell it.
func fieldValue(v reflect.Value) (any, bool) {
	switch v.Type() {
	case reflect.TypeFor[ua.NodeID]():
		if v.IsNil() {
			return "i=0", true
		}
		return encodeValue(v.Interface()), true
	case reflect.TypeFor[ua.Variant]():
		if v.IsNil() {
			return nil, true
		}
		return typed(map[string]any{}, v.Interface()), true
	case reflect.TypeFor[ua.ExtensionObject]():
		if v.IsNil() {
			return nil, false // null, or a type the stack does not know
		}
		return encodeValue(v.Interface()), true
	case reflect.TypeFor[time.Time]():
		if isNullTime(v.Interface().(time.Time)) {
			return nil, true
		}
		return encodeValue(v.Interface()), true
	case reflect.TypeFor[ua.DiagnosticInfo]():
		return nil, false
	case reflect.TypeFor[uuid.UUID](), reflect.TypeFor[ua.ExpandedNodeID](), reflect.TypeFor[ua.QualifiedName](),
		reflect.TypeFor[ua.LocalizedText](), reflect.TypeFor[ua.DataValue](), reflect.TypeFor[ua.StatusCode]():
		return encodeValue(v.Interface()), true
	}
	switch v.Kind() {
	case reflect.String:
		return encodeValue(v.Interface()), v.Len() > 0
	case reflect.Struct:
		s := structure(v)
		return s, s != nil
	case reflect.Slice:
		return fieldArray(v)
	case reflect.Int32:
		if v.Type() != reflect.TypeFor[int32]() {
			return enumValue(v), true
		}
	}
	return encodeValue(v.Interface()), true
}

func fieldArray(v reflect.Value) (any, bool) {
	if v.IsNil() {
		return nil, true
	}
	out := make([]any, v.Len())
	for i := range out {
		item, ok := fieldValue(v.Index(i))
		if !ok {
			return nil, false
		}
		out[i] = item
	}
	return out, true
}

func enumValue(v reflect.Value) map[string]any {
	r := map[string]any{"value": v.Int()}
	if s, ok := v.Interface().(fmt.Stringer); ok && s.String() != "" {
		r["name"] = specName(s.String())
	}
	return r
}

// specNames undoes the spelling of initialisms the stack's generator applies to the
// names of the specification (cmd/gen_opcua, goCaseReplacer). None of the names in its
// Opc.Ua.Types.bsd has such an initialism in upper case itself.
var specNames = strings.NewReplacer("GUID", "Guid", "ID", "Id", "JSON", "Json", "TCP", "Tcp", "UADP", "Uadp",
	"URI", "Uri", "URL", "Url", "XML", "Xml", "HTTPS", "Https", "DNS", "Dns", "QoS", "QualityOfService")

func specName(name string) string { return specNames.Replace(name) }

// parseExtensionObject reads <encoding NodeId>|<Base64 binary body> of `call` (§12) with
// the stack's decoder.
func parseExtensionObject(lit string) (any, error) {
	id, encoded, ok := strings.Cut(lit, "|")
	if !ok {
		return nil, fmt.Errorf("not <NodeId>|<Base64>: %q", lit)
	}
	node := ua.ParseNodeID(id)
	if node == nil {
		return nil, fmt.Errorf("malformed NodeId: %q", id)
	}
	body, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	var wire bytes.Buffer
	if err := ua.NewBinaryEncoder(&wire, ua.NewEncodingContext()).WriteNodeID(node); err != nil {
		return nil, err
	}
	wire.WriteByte(1)
	_ = binary.Write(&wire, binary.LittleEndian, uint32(len(body)))
	wire.Write(body)
	var object ua.ExtensionObject
	if err := ua.NewBinaryDecoder(&wire, ua.NewEncodingContext()).ReadExtensionObject(&object); err != nil {
		return nil, err
	}
	if object == nil {
		return nil, fmt.Errorf("%s: a type this stack does not know", id)
	}
	return object, nil
}

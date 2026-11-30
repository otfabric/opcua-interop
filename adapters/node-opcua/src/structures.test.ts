// SPDX-License-Identifier: MIT
//
// ExtensionObjects (§7) and their "structure" (§7.1): types of namespace 0, and
// a server's own types read over the wire.

import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { test } from "node:test";

import { Argument, DataType, LocalizedText, NodeId, nodesets, OPCUACertificateManager, OPCUAServer, RelativePath, resolveNodeId, Variant } from "node-opcua";
import { OpaqueStructure } from "node-opcua-extension-object";
import { AxisInformation, AxisScaleEnumeration, ContentFilterElement, FilterOperator, LiteralOperand, RolePermissionType, ServerState, ServerStatusDataType } from "node-opcua-types";

import { clientCommand } from "./client.js";
import { extensionObjectJson, structureJson } from "./structures.js";
import { EXIT_OK } from "./util.js";

/* eslint-disable @typescript-eslint/no-explicit-any */

test("structure of a type of namespace 0: fields by specification name, null and empty apart", () => {
    const arg = new Argument({ name: "A", dataType: resolveNodeId("i=7"), valueRank: 1, arrayDimensions: [0], description: new LocalizedText({ locale: "en", text: "first" }) });
    const j = extensionObjectJson(arg) as any;
    assert.equal(j.typeId, "i=298");
    assert.equal(j.encoding, "binary");
    assert.equal(j.dataTypeName, "Argument");
    assert.ok(j.body.length > 0);
    assert.deepEqual(j.structure, {
        dataType: "i=296",
        fields: { Name: "A", DataType: "i=7", ValueRank: 1, ArrayDimensions: [0], Description: { locale: "en", text: "first" } },
    });
    arg.name = null as any;
    arg.arrayDimensions = null as any;
    assert.deepEqual([(structureJson(arg) as any).fields.Name, (structureJson(arg) as any).fields.ArrayDimensions], [null, null]);
    arg.name = "";
    arg.arrayDimensions = [];
    assert.deepEqual([(structureJson(arg) as any).fields.Name, (structureJson(arg) as any).fields.ArrayDimensions], ["", []]);
    assert.equal(extensionObjectJson(null), null);
});

test("structure: nested structures, enumerations, OptionSets, DateTimes, ExtensionObject fields", () => {
    const status = structureJson(new ServerStatusDataType({ state: ServerState.Suspended, startTime: new Date(0), buildInfo: { productName: "P" } })) as any;
    assert.equal(status.dataType, "i=862");
    assert.deepEqual(status.fields.State, { value: 3, name: "Suspended" });
    assert.equal(status.fields.StartTime, "1970-01-01T00:00:00.000Z");
    assert.equal(status.fields.BuildInfo.dataType, "i=338");
    assert.equal(status.fields.BuildInfo.fields.ProductName, "P");

    const axis = structureJson(new AxisInformation({ axisScaleType: AxisScaleEnumeration.Ln, axisSteps: [1, 2.5] })) as any;
    assert.deepEqual(axis.fields.AxisScaleType, { value: 2, name: "Ln" });
    assert.deepEqual(axis.fields.AxisSteps, [1, 2.5]);
    assert.equal(axis.fields.EURange.dataType, "i=884");

    const role = structureJson(new RolePermissionType({ roleId: resolveNodeId("i=15644"), permissions: 3 as any })) as any;
    assert.deepEqual(role.fields, { RoleId: "i=15644", Permissions: 3 });

    const el = structureJson(new ContentFilterElement({
        filterOperator: FilterOperator.Equals,
        filterOperands: [new LiteralOperand({ value: new Variant({ dataType: DataType.Int32, value: 7 }) })],
    })) as any;
    assert.deepEqual(el.fields.FilterOperator, { value: 0, name: "Equals" });
    assert.equal(el.fields.FilterOperands[0].typeId, "i=597");
    assert.deepEqual(el.fields.FilterOperands[0].structure, { dataType: "i=595", fields: { Value: { dataType: "Int32", builtInType: 6, value: 7 } } });

    const rel = structureJson(new RelativePath({ elements: [{ referenceTypeId: resolveNodeId("i=47"), isInverse: false, includeSubtypes: true, targetName: "X" }] })) as any;
    assert.deepEqual(rel.fields.Elements[0].fields.TargetName, { ns: 0, name: "X" });
});

test("an ExtensionObject node-opcua does not decode: its own typeId and body, no structure", () => {
    const j = extensionObjectJson(new OpaqueStructure(new NodeId(NodeId.NodeIdType.NUMERIC, 5001, 3), Buffer.from([1, 2, 3])));
    assert.deepEqual(j, { typeId: "ns=3;i=5001", encoding: "binary", body: "AQID" });
});

const TYPES = `<?xml version="1.0" encoding="utf-8"?>
<UANodeSet xmlns="http://opcfoundation.org/UA/2011/03/UANodeSet.xsd">
  <NamespaceUris><Uri>urn:test:types</Uri></NamespaceUris>
  <Models><Model ModelUri="urn:test:types" Version="1.0.0" PublicationDate="2025-01-01T00:00:00Z"><RequiredModel ModelUri="http://opcfoundation.org/UA/" Version="1.04.0" PublicationDate="2019-01-01T00:00:00Z"/></Model></Models>
  <Aliases><Alias Alias="HasSubtype">i=45</Alias><Alias Alias="HasEncoding">i=38</Alias><Alias Alias="HasProperty">i=46</Alias></Aliases>
  <UADataType NodeId="ns=1;i=1" BrowseName="1:Color">
    <References><Reference ReferenceType="HasSubtype" IsForward="false">i=29</Reference><Reference ReferenceType="HasProperty">ns=1;i=11</Reference></References>
    <Definition Name="1:Color"><Field Name="Red" Value="1"/><Field Name="Green" Value="2"/></Definition>
  </UADataType>
  <UAVariable NodeId="ns=1;i=11" BrowseName="EnumStrings" DataType="i=21" ValueRank="1" ArrayDimensions="3">
    <References><Reference ReferenceType="i=40">i=68</Reference><Reference ReferenceType="HasProperty" IsForward="false">ns=1;i=1</Reference></References>
    <Value><ListOfLocalizedText xmlns="http://opcfoundation.org/UA/2008/02/Types.xsd"><LocalizedText><Text></Text></LocalizedText><LocalizedText><Text>Red</Text></LocalizedText><LocalizedText><Text>Green</Text></LocalizedText></ListOfLocalizedText></Value>
  </UAVariable>
  <UADataType NodeId="ns=1;i=2" BrowseName="1:Inner">
    <References><Reference ReferenceType="HasSubtype" IsForward="false">i=22</Reference><Reference ReferenceType="HasEncoding">ns=1;i=12</Reference></References>
    <Definition Name="1:Inner"><Field Name="Count" DataType="i=8"/><Field Name="color_value" DataType="ns=1;i=1"/></Definition>
  </UADataType>
  <UAObject NodeId="ns=1;i=12" BrowseName="Default Binary" SymbolicName="DefaultBinary"><References><Reference ReferenceType="HasEncoding" IsForward="false">ns=1;i=2</Reference><Reference ReferenceType="i=40">i=76</Reference></References></UAObject>
  <UADataType NodeId="ns=1;i=3" BrowseName="1:Choice">
    <References><Reference ReferenceType="HasSubtype" IsForward="false">i=12756</Reference><Reference ReferenceType="HasEncoding">ns=1;i=13</Reference></References>
    <Definition Name="1:Choice" IsUnion="true"><Field Name="Number" DataType="i=6"/><Field Name="Text" DataType="i=12"/></Definition>
  </UADataType>
  <UAObject NodeId="ns=1;i=13" BrowseName="Default Binary" SymbolicName="DefaultBinary"><References><Reference ReferenceType="HasEncoding" IsForward="false">ns=1;i=3</Reference><Reference ReferenceType="i=40">i=76</Reference></References></UAObject>
  <UADataType NodeId="ns=1;i=4" BrowseName="1:Outer">
    <References><Reference ReferenceType="HasSubtype" IsForward="false">i=22</Reference><Reference ReferenceType="HasEncoding">ns=1;i=14</Reference></References>
    <Definition Name="1:Outer">
      <Field Name="Inner" DataType="ns=1;i=2"/>
      <Field Name="List" DataType="ns=1;i=2" ValueRank="1"/>
      <Field Name="Choice" DataType="ns=1;i=3"/>
      <Field Name="Note" DataType="i=12" IsOptional="true"/>
      <Field Name="Extra" DataType="i=6" IsOptional="true"/>
    </Definition>
  </UADataType>
  <UAObject NodeId="ns=1;i=14" BrowseName="Default Binary" SymbolicName="DefaultBinary"><References><Reference ReferenceType="HasEncoding" IsForward="false">ns=1;i=4</Reference><Reference ReferenceType="i=40">i=76</Reference></References></UAObject>
</UANodeSet>
`;

test("client read: a structure of the server's own type", async () => {
    const work = fs.mkdtempSync(path.join(os.tmpdir(), "node-opcua-structures-"));
    const xml = path.join(work, "types.xml");
    fs.writeFileSync(xml, TYPES);
    const server = new OPCUAServer({
        port: 0,
        nodeset_filename: [nodesets.standard, xml],
        serverCertificateManager: new OPCUACertificateManager({ rootFolder: path.join(work, "pki"), disableFileWatchers: true }),
        userCertificateManager: new OPCUACertificateManager({ rootFolder: path.join(work, "user-pki"), disableFileWatchers: true }),
    });
    try {
        await server.initialize();
        const space = server.engine.addressSpace!;
        const ns = space.getNamespaceIndex("urn:test:types");
        const outer = space.findNode(`ns=${ns};i=4`) as any;
        const value = space.constructExtensionObject(outer, {
            inner: { count: "7", color_value: 2 },
            list: [{ count: [0, 1], color_value: 1 }],
            choice: { text: "t" },
            extra: 5,
        } as any);
        const v = space.getOwnNamespace().addVariable({
            organizedBy: space.rootFolder.objects, browseName: "V", nodeId: "s=V", dataType: outer,
            value: { dataType: DataType.ExtensionObject, value },
        } as any);
        await server.start();
        const url = server.getEndpointUrl().replace(/\/\/[^:/]+:/, "//127.0.0.1:");
        const write = process.stdout.write.bind(process.stdout);
        let buf = "";
        (process.stdout as any).write = (chunk: string | Uint8Array) => { buf += chunk.toString(); return true; };
        let code: number;
        try {
            code = await clientCommand(["read", "--endpoint", url, "--node", v.nodeId.toString()]);
        } finally {
            process.stdout.write = write;
        }
        assert.equal(code, EXIT_OK, buf);
        const got = JSON.parse(buf.trim().split("\n").pop()!).results[0].value;
        assert.equal(got.typeId, `ns=${ns};i=14`);
        assert.equal(got.dataTypeName, "Outer");
        assert.deepEqual(got.structure, {
            dataType: `ns=${ns};i=4`,
            fields: {
                Inner: { dataType: `ns=${ns};i=2`, fields: { Count: "7", color_value: { value: 2, name: "Green" } } },
                List: [{ dataType: `ns=${ns};i=2`, fields: { Count: "1", color_value: { value: 1, name: "Red" } } }],
                Choice: { dataType: `ns=${ns};i=3`, switchValue: 2, fields: { Text: "t" } },
                Extra: 5,
            },
        });
    } finally {
        await server.shutdown(0).catch(() => undefined);
        fs.rmSync(work, { recursive: true, force: true });
    }
});

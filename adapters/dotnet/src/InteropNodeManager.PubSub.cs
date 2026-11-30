// SPDX-License-Identifier: MIT
using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Opc.Ua;
using Opc.Ua.PubSub.Application;
using Opc.Ua.PubSub.Connections;
using Opc.Ua.PubSub.Groups;
using Opc.Ua.PubSub.StateMachine;
using Opc.Ua.Server;

namespace OpcUaInterop
{
    /// <summary>
    /// The status of the running PubSub components (docs/CONTAINER_CONTRACT.md §14.13, pubsub
    /// capability "componentStatus"): below PublishSubscribe (i=14443) one Object per connection,
    /// WriterGroup, DataSetWriter, ReaderGroup and DataSetReader with the child Status / State
    /// (Part 14 §9.1.10). State is the state machine of the Opc.Ua.PubSub component: the node only
    /// shows it. The nodes have no Methods (Enable / Disable) and no configuration Properties, so
    /// this is not the PubSub information model ("informationModel" stays false).
    /// </summary>
    internal sealed partial class InteropNodeManager
    {
        // Opc.Ua.NodeIds.csv (Part 14 types)
        internal static readonly NodeId PubSubConnectionType = new(14209u);
        internal static readonly NodeId WriterGroupType = new(17725u);
        internal static readonly NodeId ReaderGroupType = new(17999u);
        internal static readonly NodeId DataSetWriterType = new(15298u);
        internal static readonly NodeId DataSetReaderType = new(15306u);
        internal static readonly NodeId PubSubStatusType = new(14643u);
        internal static readonly NodeId PubSubStateDataType = new(14647u);
        internal static readonly NodeId HasPubSubConnection = new(14476u);
        internal static readonly NodeId HasWriterGroup = new(18804u);
        internal static readonly NodeId HasReaderGroup = new(18805u);
        internal static readonly NodeId HasDataSetWriter = new(15296u);
        internal static readonly NodeId HasDataSetReader = new(15297u);

        private int m_pubSubNodes;

        /// <summary>
        /// Adds the status nodes of every component of the application. Once, after its start:
        /// the adapter never changes the configuration of a running application.
        /// </summary>
        public async Task AddPubSubStatusAsync(IPubSubApplication app, CancellationToken ct = default)
        {
            foreach (IPubSubConnection connection in app.Connections)
            {
                BaseObjectState node = PubSubComponent(null, connection.Name, PubSubConnectionType, HasPubSubConnection, connection.State);
                foreach (IWriterGroup group in connection.WriterGroups)
                {
                    BaseObjectState groupNode = PubSubComponent(node, group.Name, WriterGroupType, HasWriterGroup, group.State);
                    foreach (IDataSetWriter writer in group.DataSetWriters)
                    {
                        PubSubComponent(groupNode, writer.Name, DataSetWriterType, HasDataSetWriter, writer.State);
                    }
                }
                foreach (IReaderGroup group in connection.ReaderGroups)
                {
                    BaseObjectState groupNode = PubSubComponent(node, group.Name, ReaderGroupType, HasReaderGroup, group.State);
                    foreach (IDataSetReader reader in group.DataSetReaders)
                    {
                        PubSubComponent(groupNode, reader.Name, DataSetReaderType, HasDataSetReader, reader.State);
                    }
                }
                node.AddReference(HasPubSubConnection, true, ObjectIds.PublishSubscribe);
                await AddPredefinedNodeAsync(SystemContext, node, ct).ConfigureAwait(false);
                // PublishSubscribe belongs to the stack's own node manager
                var references = new List<IReference> { new NodeStateReference(HasPubSubConnection, false, node.NodeId) };
                await Server.NodeManager.AddReferencesAsync(ObjectIds.PublishSubscribe, references, ct).ConfigureAwait(false);
            }
        }

        /// <summary>One component with its Status / State, below parent.</summary>
        private BaseObjectState PubSubComponent(
            BaseObjectState parent, string name, NodeId type, NodeId referenceType, PubSubStateMachine machine)
        {
            BaseObjectState node = PubSubObject(parent, new QualifiedName(name, NamespaceIndex), type, referenceType);
            BaseObjectState status = PubSubObject(node, new QualifiedName("Status", 0), PubSubStatusType, ReferenceTypeIds.HasComponent);
            var state = new BaseDataVariableState(status)
            {
                NodeId = PubSubNodeId(),
                BrowseName = new QualifiedName("State", 0),
                DisplayName = new LocalizedText("en", "State"),
                TypeDefinitionId = VariableTypeIds.BaseDataVariableType,
                ReferenceTypeId = ReferenceTypeIds.HasComponent,
                DataType = PubSubStateDataType,
                ValueRank = ValueRanks.Scalar,
                AccessLevel = AccessLevels.CurrentRead,
                UserAccessLevel = AccessLevels.CurrentRead,
                StatusCode = StatusCodes.Good
            };
            status.AddChild(state);

            // The current state, not the one of the event: transitions may be reported by
            // different threads, and the last update has to show the last state.
            void Show()
            {
                lock (state)
                {
                    Update(state, new Variant((int)machine.State));
                }
            }
            machine.StateChanged += (_, _) => Show();
            Show();
            return node;
        }

        private BaseObjectState PubSubObject(BaseObjectState parent, QualifiedName browseName, NodeId type, NodeId referenceType)
        {
            var node = new BaseObjectState(parent)
            {
                NodeId = PubSubNodeId(),
                BrowseName = browseName,
                DisplayName = new LocalizedText("en", browseName.Name),
                TypeDefinitionId = type,
                ReferenceTypeId = referenceType,
                EventNotifier = EventNotifiers.None
            };
            parent?.AddChild(node);
            return node;
        }

        // Names are not unique across components: the NodeIds are only numbered.
        private NodeId PubSubNodeId() => new("PubSubStatus." + (++m_pubSubNodes).ToString(Inv.C), NamespaceIndex);
    }
}

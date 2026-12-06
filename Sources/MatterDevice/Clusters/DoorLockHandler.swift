// DoorLockHandler.swift
// Copyright 2026 Monagle Pty Ltd

import Foundation
import MatterTypes
import MatterModel

/// Cluster handler for the Door Lock cluster (0x0101).
///
/// Handles LockDoor and UnlockDoor commands. Lock state values: 0 = Not
/// Fully Locked, 1 = Locked, 2 = Unlocked; null = unknown.
///
/// By default a command sets `lockState` at once, as if the lock had moved.
/// That suits a lock this process drives itself. A bridge standing in for a
/// lock elsewhere passes `stateFollowsCommands: false`: a command then only
/// reaches `onChange`, `lockState` starts unknown (null) and changes only
/// when the bridge sets what the lock reports, so a controller never shows
/// a lock as locked because it was asked to lock.
public struct DoorLockHandler: ClusterHandler {

    public let clusterID = ClusterID.doorLock

    /// Called for each LockDoor (1) or UnlockDoor (2) command, with the state asked for.
    public var onChange: (@Sendable (UInt8) -> Void)?

    /// Whether a command sets `lockState` (and emits its LockOperation event)
    /// at once. `false` leaves both to whoever reports the lock's real state.
    public let stateFollowsCommands: Bool

    public init(onChange: (@Sendable (UInt8) -> Void)? = nil, stateFollowsCommands: Bool = true) {
        self.onChange = onChange
        self.stateFollowsCommands = stateFollowsCommands
    }

    // MARK: - ClusterHandler

    public func initialAttributes() -> [(AttributeID, TLVElement)] {
        [
            (DoorLockCluster.Attribute.lockState, stateFollowsCommands ? .unsignedInt(1) : .null),  // Locked, or unknown
            (DoorLockCluster.Attribute.lockType, .unsignedInt(0)),        // Deadbolt
            (DoorLockCluster.Attribute.actuatorEnabled, .bool(true)),
        ]
    }

    public func acceptedCommands() -> [CommandID] {
        [DoorLockCluster.Command.lockDoor, DoorLockCluster.Command.unlockDoor]
    }

    // MARK: - Timed Interaction

    /// LockDoor and UnlockDoor are security-sensitive and require a timed interaction.
    public func requiresTimedInteraction(commandID: CommandID) -> Bool {
        commandID == DoorLockCluster.Command.lockDoor || commandID == DoorLockCluster.Command.unlockDoor
    }

    public func handleCommand(
        commandID: CommandID,
        fields: TLVElement?,
        store: AttributeStore,
        endpointID: EndpointID
    ) throws -> TLVElement? {
        switch commandID {
        case DoorLockCluster.Command.lockDoor:
            if stateFollowsCommands {
                store.set(endpoint: endpointID, cluster: clusterID, attribute: DoorLockCluster.Attribute.lockState, value: .unsignedInt(1))
            }
            onChange?(1)

        case DoorLockCluster.Command.unlockDoor:
            if stateFollowsCommands {
                store.set(endpoint: endpointID, cluster: clusterID, attribute: DoorLockCluster.Attribute.lockState, value: .unsignedInt(2))
            }
            onChange?(2)

        default:
            break
        }
        return nil
    }

    // MARK: - Event Generation

    /// Generate a LockOperation event for lockDoor/unlockDoor commands.
    ///
    /// These events are critical priority and urgent (trigger immediate subscription reports).
    public func generatedEvents(commandID: CommandID, endpointID: EndpointID, store: AttributeStore) -> [ClusterEvent] {
        // The event says the lock operated; without the state change it would
        // claim an operation nobody has seen.
        guard stateFollowsCommands else { return [] }
        switch commandID {
        case DoorLockCluster.Command.lockDoor, DoorLockCluster.Command.unlockDoor:
            let lockState = store.get(endpoint: endpointID, cluster: clusterID, attribute: DoorLockCluster.Attribute.lockState)?.uintValue.map { UInt8($0) } ?? 0
            let data = TLVElement.structure([
                TLVElement.TLVField(tag: .contextSpecific(0), value: .unsignedInt(UInt64(lockState)))
            ])
            return [ClusterEvent(
                eventID: DoorLockCluster.Event.lockOperation,
                priority: .critical,
                data: data,
                isUrgent: true
            )]
        default:
            return []
        }
    }
}

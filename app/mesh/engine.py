from __future__ import annotations

import random
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.seed import seed_database
from app.models import Device, Packet
from app.services.audit import record_mesh_event
from app.services.ws_hub import ws_hub


@dataclass
class MeshPropagationResult:
    packet_id: str
    request_id: str
    origin_node: str
    initial_ttl: int
    delivered: bool
    reached_bridges: list[str] = field(default_factory=list)
    winning_bridge: str | None = None
    best_path: list[str] = field(default_factory=list)
    hops: list[dict[str, Any]] = field(default_factory=list)
    duplicate_suppressions: int = 0
    ttl_drops: int = 0
    loss_drops: int = 0
    return_path: list[str] = field(default_factory=list)
    status: str = "NO_BRIDGE_REACHED"


class MeshNetworkEngine:
    """Virtual Bluetooth LE / Wi-Fi Direct gossip mesh simulator.

    Clearly models transport as a SOFTWARE SIMULATION while enforcing:
    - Neighbor discovery & bidirectional topology
    - Gossip-based multi-hop forwarding across eligible online peers
    - Per-node duplicate packet suppression via packet_id
    - Hop-by-hop TTL decrement (stops strictly at 0)
    - Network partition isolation & packet loss injection
    - Multiple internet bridge discovery
    - Return-path delivery back to the sender device
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.paused: bool = False
        self.partition_active: bool = False
        self.partition_groups: tuple[set[str], set[str]] = (set(), set())
        self._node_received_packets: dict[str, list[str]] = {}
        self._node_forwarded_packets: dict[str, list[str]] = {}
        self._active_random = random.Random()

    def _can_communicate(self, src: str, dst: str) -> bool:
        if not self.partition_active:
            return True
        g_a, g_b = self.partition_groups
        if (src in g_a and dst in g_b) or (src in g_b and dst in g_a):
            return False
        return True

    def get_topology(self, db: Session) -> dict[str, Any]:
        devices = db.execute(select(Device).order_by(Device.id.asc())).scalars().all()
        nodes = []
        edge_set: set[tuple[str, str]] = set()
        for d in devices:
            with self._lock:
                received_ids = list(self._node_received_packets.get(d.device_code, []))[-20:]
                forwarded_ids = list(self._node_forwarded_packets.get(d.device_code, []))[-20:]
            role = "bridge" if (d.has_internet or d.is_bridge) else ("user" if d.owner_user_id else "relay")
            nodes.append(
                {
                    "id": d.device_code,
                    "device_code": d.device_code,
                    "name": d.name,
                    "role": role,
                    "is_bridge": d.is_bridge,
                    "is_online": d.is_online,
                    "has_internet": d.has_internet,
                    "key_id": d.key_id,
                    "position_x": d.position_x,
                    "position_y": d.position_y,
                    "neighbors": list(d.neighbor_codes or []),
                    "received_count": d.received_count,
                    "forwarded_count": d.forwarded_count,
                    "received_packets": received_ids,
                    "forwarded_packets": forwarded_ids,
                }
            )
            for nb in d.neighbor_codes or []:
                pair = tuple(sorted((d.device_code, nb)))
                edge_set.add(pair)  # type: ignore[arg-type]

        device_map = {d.device_code: d for d in devices}
        edges = []
        for a, b in sorted(edge_set):
            if a in device_map and b in device_map:
                partitioned = not self._can_communicate(a, b)
                active = device_map[a].is_online and device_map[b].is_online and not partitioned
                edges.append(
                    {
                        "id": f"{a}__{b}",
                        "source": a,
                        "target": b,
                        "active": active,
                        "partitioned": partitioned,
                    }
                )

        return {
            "nodes": nodes,
            "edges": edges,
            "paused": self.paused,
            "partition_active": self.partition_active,
            "partition_groups": [sorted(self.partition_groups[0]), sorted(self.partition_groups[1])],
            "online_count": sum(1 for d in devices if d.is_online),
            "bridge_count": sum(1 for d in devices if d.is_online and d.has_internet),
        }

    def discover_neighbors(self, db: Session, device_code: str) -> list[str]:
        device = db.execute(select(Device).where(Device.device_code == device_code)).scalar_one_or_none()
        if not device or not device.is_online:
            return []
        all_online = {
            d.device_code: d
            for d in db.execute(select(Device).where(Device.is_online.is_(True))).scalars().all()
        }
        return [
            nb
            for nb in (device.neighbor_codes or [])
            if nb in all_online and self._can_communicate(device_code, nb)
        ]

    def set_partition(self, enabled: bool, group_a: list[str] | None = None, group_b: list[str] | None = None) -> None:
        with self._lock:
            self.partition_active = enabled
            if enabled:
                self.partition_groups = (
                    set(group_a or ["rahul-device", "aman-device", "priya-device"]),
                    set(group_b or ["bridge-1", "bridge-2", "relay-7", "john-device", "relay-6"]),
                )
            else:
                self.partition_groups = (set(), set())
        ws_hub.broadcast_sync(
            "mesh",
            "PARTITION_CHANGED",
            {
                "partition_active": self.partition_active,
                "partition_groups": [sorted(self.partition_groups[0]), sorted(self.partition_groups[1])],
            },
        )

    def reset_runtime_state(self, db: Session) -> None:
        with self._lock:
            self.paused = False
            self.partition_active = False
            self.partition_groups = (set(), set())
            self._node_received_packets.clear()
            self._node_forwarded_packets.clear()
        seed_database(db, reset_devices=True)
        record_mesh_event(db, "MESH_RESET", "Mesh topology and node counters reset to defaults.", commit=True)

    def propagate_packet(
        self,
        db: Session,
        packet_id: str,
        request_id: str,
        origin_node: str,
        payload_digest: str,
        ttl: int = 5,
        packet_loss_pct: float = 0.0,
        hop_delay_ms: int = 0,
        rng_seed: int | None = None,
    ) -> MeshPropagationResult:
        """Gossip-propagates an encrypted packet through the virtual Bluetooth mesh."""
        if self.paused:
            result = MeshPropagationResult(
                packet_id=packet_id,
                request_id=request_id,
                origin_node=origin_node,
                initial_ttl=ttl,
                delivered=False,
                status="PAUSED",
            )
            record_mesh_event(
                db,
                "MESH_PAUSED",
                f"Mesh is paused; packet {packet_id} was not propagated.",
                packet_id=packet_id,
                request_id=request_id,
                source_node=origin_node,
                ttl=ttl,
                status="PAUSED",
                commit=True,
            )
            return result

        devices = {d.device_code: d for d in db.execute(select(Device)).scalars().all()}
        origin = devices.get(origin_node)
        result = MeshPropagationResult(
            packet_id=packet_id,
            request_id=request_id,
            origin_node=origin_node,
            initial_ttl=ttl,
            delivered=False,
        )

        if not origin or not origin.is_online:
            result.status = "ORIGIN_OFFLINE"
            record_mesh_event(
                db,
                "ORIGIN_OFFLINE",
                f"Origin node '{origin_node}' is offline or missing.",
                packet_id=packet_id,
                request_id=request_id,
                source_node=origin_node,
                ttl=ttl,
                status="FAILED",
                commit=True,
            )
            return result

        rng = random.Random(rng_seed) if rng_seed is not None else self._active_random

        # Create/update Packet DB row.
        packet_row = db.execute(select(Packet).where(Packet.packet_id == packet_id)).scalar_one_or_none()
        if not packet_row:
            packet_row = Packet(
                packet_id=packet_id,
                request_id=request_id,
                origin_node=origin_node,
                current_node=origin_node,
                initial_ttl=ttl,
                ttl=ttl,
                hop_count=0,
                path_json=[origin_node],
                payload_digest=payload_digest,
                status="IN_MESH",
            )
            db.add(packet_row)
        else:
            packet_row.origin_node = origin_node
            packet_row.current_node = origin_node
            packet_row.initial_ttl = ttl
            packet_row.ttl = ttl
            packet_row.hop_count = 0
            packet_row.path_json = [origin_node]
            packet_row.status = "IN_MESH"

        seen_nodes: set[str] = {origin_node}
        with self._lock:
            self._node_received_packets.setdefault(origin_node, []).append(packet_id)
        origin.received_count += 1

        # Special case: origin itself has internet connectivity.
        if origin.has_internet:
            result.delivered = True
            result.reached_bridges = [origin_node]
            result.winning_bridge = origin_node
            result.best_path = [origin_node]
            result.return_path = [origin_node]
            result.status = "RECEIVED_BY_BRIDGE"
            packet_row.delivered_bridge = origin_node
            packet_row.status = "DELIVERED"
            record_mesh_event(
                db,
                "BRIDGE_RECEIVED",
                f"Origin node '{origin.name}' already has internet and acted as bridge.",
                packet_id=packet_id,
                request_id=request_id,
                source_node=origin_node,
                target_node=origin_node,
                hop=0,
                ttl=ttl,
                status="DELIVERED",
                commit=True,
            )
            return result

        # BFS gossip queue: (current_node, remaining_ttl, path_so_far)
        queue: deque[tuple[str, int, list[str]]] = deque([(origin_node, ttl, [origin_node])])
        bridge_paths: dict[str, list[str]] = {}

        while queue:
            current_code, cur_ttl, path = queue.popleft()
            current_dev = devices.get(current_code)
            if not current_dev or not current_dev.is_online:
                continue

            if cur_ttl <= 0:
                result.ttl_drops += 1
                record_mesh_event(
                    db,
                    "TTL_EXPIRED",
                    f"Packet {packet_id} dropped at '{current_code}' (TTL reached 0).",
                    packet_id=packet_id,
                    request_id=request_id,
                    source_node=current_code,
                    hop=len(path) - 1,
                    ttl=0,
                    status="DROPPED",
                )
                continue

            # Deterministic shuffling keeps demos lively yet clean.
            neighbors = list(current_dev.neighbor_codes or [])
            rng.shuffle(neighbors)

            for nb_code in neighbors:
                nb_dev = devices.get(nb_code)
                if not nb_dev or not nb_dev.is_online:
                    continue
                if not self._can_communicate(current_code, nb_code):
                    record_mesh_event(
                        db,
                        "PARTITION_BLOCKED",
                        f"Link {current_code} -> {nb_code} blocked by network partition.",
                        packet_id=packet_id,
                        request_id=request_id,
                        source_node=current_code,
                        target_node=nb_code,
                        hop=len(path),
                        ttl=cur_ttl - 1,
                        status="BLOCKED",
                    )
                    continue

                if nb_code in seen_nodes:
                    result.duplicate_suppressions += 1
                    continue

                if packet_loss_pct > 0 and rng.uniform(0, 100) < packet_loss_pct:
                    result.loss_drops += 1
                    hop_record = {
                        "from": current_code,
                        "to": nb_code,
                        "hop": len(path),
                        "ttl": cur_ttl - 1,
                        "status": "LOST",
                    }
                    result.hops.append(hop_record)
                    record_mesh_event(
                        db,
                        "PACKET_LOST",
                        f"Simulated RF loss on hop {current_code} -> {nb_code} ({packet_loss_pct:.0f}% loss).",
                        packet_id=packet_id,
                        request_id=request_id,
                        source_node=current_code,
                        target_node=nb_code,
                        hop=len(path),
                        ttl=cur_ttl - 1,
                        status="LOST",
                    )
                    continue

                next_ttl = cur_ttl - 1
                next_path = path + [nb_code]
                seen_nodes.add(nb_code)

                current_dev.forwarded_count += 1
                nb_dev.received_count += 1
                with self._lock:
                    self._node_forwarded_packets.setdefault(current_code, []).append(packet_id)
                    self._node_received_packets.setdefault(nb_code, []).append(packet_id)

                is_bridge = bool(nb_dev.has_internet)
                hop_status = "BRIDGE_RECEIVED" if is_bridge else "FORWARDED"
                hop_record = {
                    "from": current_code,
                    "to": nb_code,
                    "hop": len(next_path) - 1,
                    "ttl": next_ttl,
                    "status": hop_status,
                }
                result.hops.append(hop_record)

                record_mesh_event(
                    db,
                    "BRIDGE_RECEIVED" if is_bridge else "PACKET_FORWARDED",
                    (
                        f"Internet bridge '{nb_dev.name}' received encrypted packet {packet_id} in {len(next_path) - 1} hop(s)."
                        if is_bridge
                        else f"Relayed {packet_id}: {current_code} -> {nb_code} (TTL {next_ttl})."
                    ),
                    packet_id=packet_id,
                    request_id=request_id,
                    source_node=current_code,
                    target_node=nb_code,
                    hop=len(next_path) - 1,
                    ttl=next_ttl,
                    status=hop_status,
                )

                if is_bridge:
                    bridge_paths[nb_code] = next_path
                    result.reached_bridges.append(nb_code)
                    # Do not stop immediately so multi-bridge duplicate arrival is demonstrated!
                else:
                    queue.append((nb_code, next_ttl, next_path))

                if hop_delay_ms > 0:
                    time.sleep(min(hop_delay_ms, 250) / 1000.0)

        if result.reached_bridges:
            # Choose shortest path bridge as primary winning bridge.
            winning = min(bridge_paths.items(), key=lambda item: len(item[1]))
            result.delivered = True
            result.winning_bridge = winning[0]
            result.best_path = winning[1]
            result.return_path = list(reversed(winning[1]))
            result.status = "RECEIVED_BY_BRIDGE"
            packet_row.delivered_bridge = result.winning_bridge
            packet_row.current_node = result.winning_bridge
            packet_row.hop_count = len(result.best_path) - 1
            packet_row.ttl = max(0, ttl - packet_row.hop_count)
            packet_row.path_json = result.best_path
            packet_row.status = "DELIVERED"

            if len(result.reached_bridges) > 1:
                record_mesh_event(
                    db,
                    "MULTI_BRIDGE_DELIVERY",
                    f"Packet {packet_id} reached {len(result.reached_bridges)} bridges ({', '.join(result.reached_bridges)}). Idempotency key protects ledger.",
                    packet_id=packet_id,
                    request_id=request_id,
                    source_node=origin_node,
                    target_node=result.winning_bridge,
                    hop=packet_row.hop_count,
                    ttl=packet_row.ttl,
                    status="MULTI_BRIDGE",
                )
        else:
            packet_row.status = "DROPPED_NO_BRIDGE"
            result.status = "NO_BRIDGE_REACHED"
            record_mesh_event(
                db,
                "NO_BRIDGE_REACHED",
                f"Packet {packet_id} could not reach any online internet bridge (TTL={ttl}, partition={self.partition_active}).",
                packet_id=packet_id,
                request_id=request_id,
                source_node=origin_node,
                ttl=0,
                status="FAILED",
            )

        db.commit()
        return result


_mesh_engine = MeshNetworkEngine()


def get_mesh_engine() -> MeshNetworkEngine:
    return _mesh_engine

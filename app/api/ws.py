from __future__ import annotations

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from app.services.ws_hub import ws_hub

ws_router = APIRouter()


async def _handle_channel(websocket: WebSocket, channel: str) -> None:
    await ws_hub.connect(websocket, channel)
    try:
        while True:
            # Keep socket alive; echo simple pings.
            msg = await websocket.receive_text()
            if msg == "ping":
                await websocket.send_text('{"type":"pong"}')
    except WebSocketDisconnect:
        ws_hub.disconnect(websocket, channel)
    except Exception:
        ws_hub.disconnect(websocket, channel)


@ws_router.websocket("/ws/live")
async def ws_global(websocket: WebSocket) -> None:
    await _handle_channel(websocket, "global")


@ws_router.websocket("/ws/mesh")
async def ws_mesh(websocket: WebSocket) -> None:
    await _handle_channel(websocket, "mesh")


@ws_router.websocket("/ws/experiments")
async def ws_experiments(websocket: WebSocket) -> None:
    await _handle_channel(websocket, "experiments")

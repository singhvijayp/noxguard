"""WebSocket that tells the dashboard when something changed.

The token is sent as the first message, so it never appears in a URL or log.
Only change markers are pushed; data is fetched through the normal API.
"""
import asyncio

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.auth import read_token
from app.models import Alert, Event, Incident, User

router = APIRouter()
MAX_SOCKETS = 20
INTERVAL_SECONDS = 2


def snapshot(app, token: str) -> dict | None:
    """None when the token is invalid, expired, or the user was disabled."""
    secret = app.state.settings.jwt_secret
    user_id = read_token(token, secret.get_secret_value()) if secret else None
    if not user_id:
        return None
    with Session(app.state.engine) as session:
        user = session.get(User, user_id)
        if user is None or not user.is_active:
            return None
        return {
            "events": session.scalar(select(func.max(Event.id))) or 0,
            "alerts": str(session.scalar(select(func.max(Alert.updated_at)))),
            "incidents": str(session.scalar(select(func.max(Incident.updated_at)))),
        }


@router.websocket("/api/v1/ws")
async def live(socket: WebSocket):
    app = socket.app
    await socket.accept()
    if getattr(app.state, "sockets", 0) >= MAX_SOCKETS:
        await socket.close(code=1013)
        return
    app.state.sockets = getattr(app.state, "sockets", 0) + 1
    try:
        token = await asyncio.wait_for(socket.receive_text(), 10)
        previous = None
        while True:
            current = await asyncio.to_thread(snapshot, app, token)
            if current is None:
                await socket.close(code=4401)
                return
            if current != previous:
                await socket.send_json(current)
                previous = current
            try:  # waiting on receive also notices a closed browser tab
                await asyncio.wait_for(socket.receive_text(), INTERVAL_SECONDS)
            except TimeoutError:
                pass
    except (WebSocketDisconnect, TimeoutError):
        pass
    finally:
        app.state.sockets -= 1

import asyncio
import hashlib
import json
import logging
import socket
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse

from crypto_utils import (
    get_or_create_keypair,
    hybrid_decrypt,
    hybrid_encrypt,
    b64_to_public_key,
    public_key_to_b64,
)
from models import PublicKeyResponse

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------
CONFIG_PATH = Path(__file__).parent / "config.json"

MAX_WAIT_TIMEOUT = 3600  # absolute cap: 1 hour

def load_config() -> dict:
    if CONFIG_PATH.exists():
        return json.loads(CONFIG_PATH.read_text())
    return {"name": "Handshake Server", "http_port": 8080, "udp_port": 8081}

config = load_config()
SERVER_NAME = config.get("name", "Handshake Server")
HTTP_PORT = config.get("http_port", 8080)
UDP_PORT = config.get("udp_port", 8081)

# Server X25519 keypair — loaded at startup
server_private_key = None
server_public_key_b64 = ""

# Waiting room: sha256(secret) -> {ws, public_key, name, udp_token, event}
waiting_room: dict[str, dict] = {}
waiting_room_lock = asyncio.Lock()

# UDP token -> (ip, port, timestamp) mapping
udp_addresses: dict[str, tuple[str, int, float]] = {}
udp_lock = threading.Lock()

UDP_TOKEN_TTL = 300  # seconds — tokens older than this are garbage-collected


# ---------------------------------------------------------------------------
# UDP listener — runs in a background thread, records client external addresses
# ---------------------------------------------------------------------------

def udp_listener():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", UDP_PORT))
    logger.info(f"UDP listener started on port {UDP_PORT}")

    while True:
        try:
            data, addr = sock.recvfrom(1024)
            payload = json.loads(data.decode("utf-8"))
            token = payload.get("udp_token")
            if token:
                now = time.monotonic()
                with udp_lock:
                    udp_addresses[token] = (addr[0], addr[1], now)
                    # Periodic cleanup: remove stale tokens
                    stale = [k for k, v in udp_addresses.items() if now - v[2] > UDP_TOKEN_TTL]
                    for k in stale:
                        del udp_addresses[k]
                logger.info(f"UDP registered token={token[:8]}... -> {addr}")
        except Exception as e:
            logger.error(f"UDP listener error: {e}")


# ---------------------------------------------------------------------------
# App lifespan — init keys, start UDP thread
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    global server_private_key, server_public_key_b64
    server_private_key = get_or_create_keypair()
    server_public_key_b64 = public_key_to_b64(server_private_key.public_key())
    logger.info(f"Server X25519 keypair loaded — name={SERVER_NAME!r}")

    udp_thread = threading.Thread(target=udp_listener, daemon=True)
    udp_thread.start()

    yield

    logger.info("Shutting down")


app = FastAPI(title="P2P Handshake Server", lifespan=lifespan)


@app.get("/health")
async def health():
    return JSONResponse({"status": "ok", "name": SERVER_NAME, "waiting": len(waiting_room), "udp_tokens": len(udp_addresses)})


# ---------------------------------------------------------------------------
# GET /public-key — returns server's X25519 public key + server name
# ---------------------------------------------------------------------------

@app.get("/public-key", response_model=PublicKeyResponse)
async def get_public_key():
    return PublicKeyResponse(public_key=server_public_key_b64, name=SERVER_NAME)


# ---------------------------------------------------------------------------
# WS /ws/pair — pairing flow
# ---------------------------------------------------------------------------

@app.websocket("/ws/pair")
async def ws_pair(websocket: WebSocket):
    await websocket.accept()
    secret_hash = None

    try:
        # 1. Receive ECIES-encrypted pairing request from client (single b64 blob)
        raw = await websocket.receive_text()
        blob = json.loads(raw)["data"]  # single base64 ECIES blob

        # 2. Decrypt with server's private key
        payload = hybrid_decrypt(server_private_key, blob)
        secret = payload["secret"]
        client_public_key_b64 = payload["public_key"]
        client_name = payload.get("name", "Anonymous")
        udp_token = payload["udp_token"]
        requested_timeout = min(int(payload.get("timeout", 120)), MAX_WAIT_TIMEOUT)

        secret_hash = hashlib.sha256(secret.encode()).hexdigest()
        logger.info(f"Pair request: name={client_name}, secret_hash={secret_hash[:12]}..., timeout={requested_timeout}s")

        # 3. Wait briefly for UDP address to be registered
        peer_addr = None
        for _ in range(50):  # up to 5 seconds
            with udp_lock:
                entry = udp_addresses.get(udp_token)
                if entry:
                    peer_addr = (entry[0], entry[1])  # strip timestamp
            if peer_addr:
                break
            await asyncio.sleep(0.1)

        if not peer_addr:
            await websocket.send_text(json.dumps({"error": "UDP address not received. Send UDP token packet to server."}))
            await websocket.close()
            return

        client_info = {
            "ws": websocket,
            "public_key": client_public_key_b64,
            "name": client_name,
            "udp_addr": peer_addr,
            "timeout": requested_timeout,
        }

        # 4. Check if a peer with the same secret is already waiting
        async with waiting_room_lock:
            if secret_hash in waiting_room:
                peer_info = waiting_room[secret_hash]

                # Same public key (duplicate/retry) — replace old entry, keep new socket
                if client_public_key_b64 == peer_info["public_key"]:
                    logger.info(f"Duplicate pairing from same key, replacing old socket: name={client_name}, secret_hash={secret_hash[:12]}...")
                    try:
                        await peer_info["ws"].close()
                    except Exception:
                        pass
                    waiting_room[secret_hash] = client_info
                    # Fall through to waiting loop below
                else:
                    # Different public keys — pair them up!
                    waiting_room.pop(secret_hash)
                    logger.info(f"Pairing: {client_name} <-> {peer_info['name']} (secret_hash={secret_hash[:12]}...)")

                    # Send peer info to the first client (the one waiting)
                    peer1_pubkey = b64_to_public_key(peer_info["public_key"])
                    msg_to_peer1 = hybrid_encrypt(peer1_pubkey, {
                        "peer_public_key": client_public_key_b64,
                        "peer_name": client_name,
                        "peer_ip": peer_addr[0],
                        "peer_port": peer_addr[1],
                    })
                    await peer_info["ws"].send_text(json.dumps({"data": msg_to_peer1}))

                    # Send peer info to the second client (just connected)
                    client_pubkey = b64_to_public_key(client_public_key_b64)
                    msg_to_client = hybrid_encrypt(client_pubkey, {
                        "peer_public_key": peer_info["public_key"],
                        "peer_name": peer_info["name"],
                        "peer_ip": peer_info["udp_addr"][0],
                        "peer_port": peer_info["udp_addr"][1],
                    })
                    await websocket.send_text(json.dumps({"data": msg_to_client}))

                    # Clean up UDP tokens
                    with udp_lock:
                        udp_addresses.pop(udp_token, None)

                    # Close both connections
                    try:
                        await peer_info["ws"].close()
                    except Exception:
                        pass
                    await websocket.close()
                    return
            else:
                # First client — add to waiting room
                waiting_room[secret_hash] = client_info
                logger.info(f"Waiting room: {client_name} added (secret_hash={secret_hash[:12]}...)")

        # 5. Wait for a peer to arrive (up to the requested timeout)
        try:
            # The peer will send us our match via the waiting room flow above.
            # We just keep the connection open. When the second peer arrives,
            # the pairing block above sends us data and closes the connection.
            # We detect close via receive timeout / disconnect.
            while True:
                try:
                    # Keep alive — also detects if client disconnects
                    await asyncio.wait_for(websocket.receive_text(), timeout=float(requested_timeout))
                except asyncio.TimeoutError:
                    logger.info(f"Timeout waiting for peer ({requested_timeout}s): {client_name}")
                    async with waiting_room_lock:
                        waiting_room.pop(secret_hash, None)
                    await websocket.send_text(json.dumps({"error": "Timeout waiting for peer"}))
                    await websocket.close()
                    return
        except WebSocketDisconnect:
            pass

    except WebSocketDisconnect:
        logger.info("Client disconnected during pairing")
    except Exception as e:
        logger.error(f"Pairing error: {e}")
        try:
            await websocket.send_text(json.dumps({"error": str(e)}))
            await websocket.close()
        except Exception:
            pass
    finally:
        # Clean up if this client was in the waiting room
        if secret_hash:
            async with waiting_room_lock:
                waiting_room.pop(secret_hash, None)


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=HTTP_PORT)

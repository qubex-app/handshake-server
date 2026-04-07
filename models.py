from pydantic import BaseModel


class PublicKeyResponse(BaseModel):
    public_key: str   # base64-encoded 32-byte X25519 public key
    name: str         # human-readable server name from config


class EncryptedPayload(BaseModel):
    data: str  # single base64 ECIES blob

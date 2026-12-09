import base64
import hashlib
import hmac
import io
import json
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

import qrcode
from PIL import Image, ImageDraw, ImageFont

from .config import APP_BASE_URL, SECRET_KEY, SEALS_DIR


def _canonical(payload: Dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_payload(payload: Dict[str, Any]) -> str:
    mac = hmac.new(SECRET_KEY.encode("utf-8"), _canonical(payload), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(mac).decode("utf-8").rstrip("=")


def verify_signature(payload: Dict[str, Any], signature: str) -> bool:
    expected = sign_payload(payload)
    return hmac.compare_digest(expected, signature)


def make_payload(*, seal_id: str, review_id: str, repo_full_name: str, head_sha: str, score: int) -> Dict[str, Any]:
    return {
        "v": 1,
        "type": "ai-code-review-seal",
        "seal_id": seal_id,
        "review_id": review_id,
        "repo": repo_full_name,
        "commit": head_sha,
        "score": score,
        "verdict": "PASS",
        "issued_at": datetime.now(timezone.utc).isoformat(),
        "issuer": "AI Code Review",
    }


def make_seal_token(seal_id: str, payload: Dict[str, Any], signature: str) -> str:
    blob = json.dumps({"seal_id": seal_id, "p": payload, "s": signature}, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return base64.urlsafe_b64encode(blob).decode("utf-8").rstrip("=")


def decode_seal_token(token: str) -> Dict[str, Any]:
    pad = "=" * (-len(token) % 4)
    raw = base64.urlsafe_b64decode(token + pad)
    return json.loads(raw.decode("utf-8"))


def verify_url(seal_id: str) -> str:
    return f"{APP_BASE_URL}/verify/{seal_id}"


def render_seal_image(*, seal_id: str, repo_full_name: str, head_sha: str, score: int, issued_at: str, subtitle: str = "Official AI Code Review — LLM Security Review") -> Path:
    """Render a seal badge PNG. Verification happens via the signed token/URL."""
    size = (920, 540)
    bg = "#0f1f17"
    accent = "#7ee081"
    muted = "#cfe6d5"
    img = Image.new("RGB", size, bg)
    d = ImageDraw.Draw(img)

    d.rounded_rectangle([20, 20, size[0]-20, size[1]-20], radius=28, outline=accent, width=6)
    d.rounded_rectangle([40, 40, size[0]-40, size[1]-40], radius=20, outline="#2a5a42", width=2)

    def font(sz):
        try:
            return ImageFont.truetype("/usr/share/fonts/TTF/DejaVuSans.ttf", sz)
        except Exception:
            return ImageFont.load_default()

    d.text((70, 68), "OFFICIAL VERIFIED SEAL", fill=accent, font=font(42))
    d.text((70, 126), subtitle, fill=muted, font=font(22))

    d.ellipse([700, 70, 850, 220], outline=accent, width=6)
    d.line([740, 145, 765, 175, 815, 110], fill=accent, width=8, joint="curve")

    lines = [
        ("Repository", repo_full_name),
        ("Commit", (head_sha or "")[:12]),
        ("Score", f"{score}/100 (PASS)"),
        ("Issued (UTC)", issued_at.replace("T", " ").replace("+00:00", "Z")),
        ("Seal ID", seal_id),
    ]
    y = 215
    for k, v in lines:
        d.text((70, y), f"{k}:", fill=accent, font=font(24))
        d.text((280, y), str(v), fill="#f2fbf6", font=font(24))
        y += 48

    d.text((70, 470), "Verify:", fill=muted, font=font(20))
    d.text((150, 470), verify_url(seal_id), fill="#f2fbf6", font=font(20))

    qr = qrcode.QRCode(box_size=4, border=1)
    qr.add_data(verify_url(seal_id))
    qr.make(fit=True)
    qr_img = qr.make_image(fill_color="black", back_color="white").convert("RGB").resize((150, 150))
    img.paste(qr_img, (720, 310))

    out = SEALS_DIR / f"{seal_id}.png"
    img.save(out, format="PNG")
    return out


def new_seal_id() -> str:
    return "seal_" + secrets.token_hex(8)

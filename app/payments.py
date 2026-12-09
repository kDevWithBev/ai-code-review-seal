import json
import secrets
import time
from typing import Any, Dict, Optional, Tuple

import httpx

from .config import (
    ETH_RPC_URL,
    ETH_CHAIN_ID,
    ETH_CHAIN_NAME,
    PAYMENT_RECEIVER_ADDRESS,
    SERVICE_FEE_USD,
    PAYMENT_FLAT_FEE_USD,
    PAYMENT_FEE_PERCENT,
    QUOTE_TTL_SECONDS,
)


class PaymentError(Exception):
    pass


def _is_hex_address(addr: str) -> bool:
    if not isinstance(addr, str):
        return False
    a = addr.lower()
    return a.startswith("0x") and len(a) == 42 and all(c in "0123456789abcdef" for c in a[2:])


def normalize_address(addr: str) -> str:
    if not _is_hex_address(addr):
        raise PaymentError("Invalid EVM address.")
    return addr.lower()


async def fetch_eth_usd_price() -> float:
    # Public CoinGecko simple price endpoint (no API key). Used only for USD->ETH quote.
    url = "https://api.coingecko.com/api/v3/simple/price"
    async with httpx.AsyncClient(timeout=20) as client:
        r = await client.get(url, params={"ids": "ethereum", "vs_currencies": "usd"})
        if r.status_code >= 400:
            raise PaymentError("Could not fetch ETH price for quote. Try again.")
        data = r.json()
    price = ((data or {}).get("ethereum") or {}).get("usd")
    if not price or float(price) <= 0:
        raise PaymentError("Invalid ETH price data.")
    return float(price)


def usd_to_eth(usd: float, eth_usd: float) -> float:
    if eth_usd <= 0:
        raise PaymentError("Invalid ETH price.")
    return usd / eth_usd


def eth_to_wei(eth_amount: float) -> int:
    # round up to avoid underpayment; add nonce later for uniqueness
    return int(eth_amount * 10**18)


def apply_fees(usd_subtotal: float) -> Dict[str, float]:
    """usd_subtotal is the estimated LLM/API cost for the bundle."""
    percent_fee = usd_subtotal * (PAYMENT_FEE_PERCENT / 100.0)
    fee = percent_fee + PAYMENT_FLAT_FEE_USD
    total = usd_subtotal + SERVICE_FEE_USD + fee
    return {
        "llm_cost_usd": round(usd_subtotal, 6),
        "service_fee_usd": round(SERVICE_FEE_USD, 6),
        "percent_fee_usd": round(percent_fee, 6),
        "network_fee_usd": round(PAYMENT_FLAT_FEE_USD, 6),
        "subtotal_usd": round(usd_subtotal, 6),
        "fee_usd": round(fee, 6),
        "total_usd": round(total, 6),
        "fee_percent": PAYMENT_FEE_PERCENT,
        "flat_fee_usd": PAYMENT_FLAT_FEE_USD,
    }


async def build_quote(usd_subtotal: float) -> Dict[str, Any]:
    if not _is_hex_address(PAYMENT_RECEIVER_ADDRESS):
        raise PaymentError("Payment receiver address is not configured on the server.")
    eth_usd = await fetch_eth_usd_price()
    priced = apply_fees(usd_subtotal)
    eth_amount = usd_to_eth(priced["total_usd"], eth_usd)
    wei = eth_to_wei(eth_amount)
    # add small random nonce (1-5000 wei) so quotes are uniquely identifiable by exact amount
    nonce = secrets.randbelow(5000) + 1
    wei_unique = wei + nonce
    return {
        "receiver": normalize_address(PAYMENT_RECEIVER_ADDRESS),
        "chain_id": ETH_CHAIN_ID,
        "chain_name": ETH_CHAIN_NAME,
        "eth_usd": eth_usd,
        "eth_amount": eth_amount,
        "amount_wei": str(wei_unique),
        "amount_eth_str": format(wei_unique / 10**18, ".18f"),
        "nonce_wei": nonce,
        "expires_at": int(time.time()) + QUOTE_TTL_SECONDS,
        **priced,
    }


async def rpc_call(method: str, params: list) -> Any:
    async with httpx.AsyncClient(timeout=25) as client:
        r = await client.post(ETH_RPC_URL, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
        if r.status_code >= 400:
            raise PaymentError(f"RPC error: HTTP {r.status_code}")
        data = r.json()
    if "error" in data and data["error"]:
        raise PaymentError(f"RPC error: {data['error']}")
    return data.get("result")


def _hex_to_int(v: str) -> int:
    if not isinstance(v, str) or not v.startswith("0x"):
        raise PaymentError("Invalid hex value from RPC.")
    return int(v, 16)


async def verify_eth_payment(*, tx_hash: str, expected_to: str, expected_wei: str, expected_from: Optional[str] = None) -> Dict[str, Any]:
    if not isinstance(tx_hash, str) or not tx_hash.startswith("0x") or len(tx_hash) != 66:
        raise PaymentError("Invalid transaction hash.")
    expected_to_n = normalize_address(expected_to)
    expected_wei_int = int(expected_wei)

    tx = await rpc_call("eth_getTransactionByHash", [tx_hash])
    if not tx:
        raise PaymentError("Transaction not found on chain. Wait for it to propagate and try again.")

    to_addr = (tx.get("to") or "").lower()
    from_addr = (tx.get("from") or "").lower()
    value_wei = _hex_to_int(tx.get("value", "0x0"))

    if to_addr != expected_to_n:
        raise PaymentError("Transaction recipient does not match the payment receiver.")
    if value_wei != expected_wei_int:
        raise PaymentError(f"Transaction amount does not match the quoted amount. Expected {expected_wei_int} wei.")
    if expected_from:
        if from_addr != normalize_address(expected_from):
            raise PaymentError("Transaction sender does not match the connected wallet.")

    receipt = await rpc_call("eth_getTransactionReceipt", [tx_hash])
    if not receipt:
        # Accept pending? No - require mined receipt for safety.
        raise PaymentError("Transaction is pending (no receipt yet). Wait for confirmation and try again.")
    status = receipt.get("status")
    if status != "0x1":
        raise PaymentError("Transaction failed on chain.")

    block_number = _hex_to_int(receipt.get("blockNumber", "0x0"))
    return {
        "tx_hash": tx_hash.lower(),
        "from": from_addr,
        "to": to_addr,
        "value_wei": str(value_wei),
        "block_number": block_number,
        "status": "confirmed",
    }

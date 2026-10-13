"""Early-buyer (sniper / insider) check for every EVM network.

GMGN-style question, answered from the chain itself with a public node and no keys: who bought in the first
moments after the pool opened, how much of the supply did they take, and are they still holding it?

How (read-only: eth_blockNumber, eth_getBlockByNumber, eth_getLogs, eth_call; nothing signed or sent):
  1. DexScreener gives the main pool and when it was created. We find that block by timestamp search.
  2. We read the token's Transfer events for the first ~2 minutes after the pool's first liquidity.
     The address sending the most tokens out in that window is the pool (works for v2, v3 and v4 PoolManager).
  3. Wallets that received tokens from the pool = early buyers. Ones in the SAME block as the first liquidity
     are bundled with the launch: only the launcher or a sniper bot watching the mempool can do that.
  4. balanceOf on those wallets now, against totalSupply: how much the early crowd still holds.
"""
from __future__ import annotations
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, wait
from urllib.parse import urlparse
from .native import NativeError, HOSTS
from . import sim

TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
SKIP = {"0x" + "0" * 40, "0x000000000000000000000000000000000000dead"}
WINDOW_S = 120          # "early" = first two minutes after first liquidity
MAX_SPAN = 4000         # never ask a public node for more blocks than this in one getLogs
MAX_BUYERS = 40         # balance lookups cap
MAX_AGE_DAYS = 30       # launch-window buys matter for young tokens; older ones have years of trading on top

# Nodes that answer eth_getLogs with history (probed 11 Oct 2026, fastest first). Other public nodes on the same
# networks refuse log queries or keep only recent blocks, so this list is separate from the sell-test nodes.
LOG_RPCS = {
    'seiv2': ['https://evm-rpc.sei-apis.com'],
    'robinhood': ['https://rpc.mainnet.chain.robinhood.com'],
    'bsc': ['https://bsc-mainnet.nodereal.io/v1/64a9df0874fb4a93b9d0a3849de012d3'],
    'ethereum': ['https://eth-mainnet.nodereal.io/v1/1659dfb40aa24bbb8153a677b98064d7', 'https://eth.drpc.org', 'https://one.valve.city/rpc/vk_demo/evm/1'],
    'base': ['https://base.drpc.org'],
    'polygon': ['https://polygon.drpc.org', 'https://rpc-mainnet.matic.quiknode.pro'],
    'pulsechain': ['https://rpc.degenprotocol.io', 'https://rpc-pulsechain.g4mm4.io', 'https://rpc.pulsechain.com'],
    'arc': ['https://rpc.mainnet.arc.io'],
    'cronos': ['https://cronos.drpc.org', 'https://evm.cronos.org'],
    'avalanche': ['https://api.avax.network/ext/bc/C/rpc', 'https://avalanche.drpc.org'],
    'hyperevm': ['https://hyperliquid-rpc.publicnode.com', 'https://hyperliquid.drpc.org', 'https://rpc.hypurrscan.io'],
    'monad': ['https://monad-mainnet-rpc.spidernode.net', 'https://infra.originstake.com/monad/evm'],
    'arbitrum': ['https://arb1.arbitrum.io/rpc', 'https://arbitrum-one-public.nodies.app', 'https://rpc.hostdefi.com/api/rpc/arbitrum'],
    'ink': ['https://rpc-qnd.inkonchain.com', 'https://ink.drpc.org', 'https://rpc-gel.inkonchain.com'],
    'sonic': ['https://sonic.drpc.org', 'https://sonic-json-rpc.stakely.io', 'https://rpc.soniclabs.com'],
    'worldchain': ['https://worldchain-mainnet.gateway.tenderly.co', 'https://worldchain.drpc.org', 'https://worldchain-mainnet.g.alchemy.com/public'],
    'abstract': ['https://abstract.drpc.org', 'https://api.mainnet.abs.xyz'],
    'optimism': ['https://optimism.drpc.org', 'https://mainnet.optimism.io'],
    'stable': ['https://stable-mainnet.rpc.sentio.xyz', 'https://rpc.stable.xyz'],
    'plasma': ['https://rpc.plasma.to', 'https://rpc.swiftnodes.io/rpc/plasma'],
    'megaeth': ['https://megaeth.rpc.sentio.xyz', 'https://megaeth.drpc.org', 'https://rpc-megaeth-mainnet.globalstake.io'],
    'linea': ['https://rpc.linea.build', 'https://linea.drpc.org', 'https://linea.api.pocket.network'],
    'mantle': ['https://mantle.drpc.org', 'https://rpc.mantle.xyz', 'https://mantle.api.pocket.network'],
    'blast': ['https://rpc.blast.io', 'https://blast.drpc.org'],
    'berachain': ['https://rpc.berachain-apis.com', 'https://berachain.drpc.org', 'https://rpc.berachain.com'],
    'opbnb': ['https://opbnb-mainnet-rpc.bnbchain.org', 'https://opbnb.drpc.org'],
    'zksync': ['https://mainnet.era.zksync.io'],
    'apechain': ['https://rpc.apechain.com'],
    'fantom': ['https://fantom.drpc.org', 'https://rpc.fantom.network', 'https://rpc2.fantom.network'],
    'metis': ['https://andromeda.metis.io/?owner=1088', 'https://metis.drpc.org'],
    'unichain': ['https://mainnet.unichain.org', 'https://unichain.drpc.org'],
    'celo': ['https://rpc.ankr.com/celo', 'https://forno.celo.org', 'https://celo.drpc.org'],
    'beam': ['https://subnets.avax.network/beam/mainnet/rpc', 'https://build.onbeam.com/rpc'],
    'soneium': ['https://soneium-mainnet.rpc.sentio.xyz', 'https://rpc.soneium.org', 'https://rpc.swiftnodes.io/rpc/soneium'],
    'conflux': ['https://evm.confluxrpc.com'],
    'flowevm': ['https://mainnet.evm.nodes.onflow.org'],
    'merlinchain': ['https://rpc.merlinchain.io', 'https://merlin.drpc.org'],
    'scroll': ['https://rpc.scroll.io', 'https://scroll.drpc.org'],
    'kava': ['https://evm.kava-rpc.com', 'https://evm.kava.io', 'https://kava.drpc.org'],
    'katana': ['https://katana.rpc.sentio.xyz', 'https://katana.drpc.org'],
    'flare': ['https://flare.drpc.org', 'https://rpc.ankr.com/flare', 'https://flare-api.flare.network/ext/C/rpc'],
    'fuse': ['https://fuse.drpc.org', 'https://rpc.fuse.io', 'https://fuse.api.pocket.network'],
    'story': ['https://mainnet.storyrpc.io', 'https://evm-rpc.story.mainnet.dteam.tech', 'https://mainnet.datarpc.io'],
    'manta': ['https://manta-pacific-gascap.calderachain.xyz/http', 'https://manta-pacific.drpc.org', 'https://r1.pacific.manta.systems/http'],
    'telos': ['https://rpc.telos.net', 'https://telos.drpc.org'],
}


for _v in LOG_RPCS.values():
    HOSTS.update(urlparse(u).hostname for u in _v)


def rpcs(chain: str) -> list[str]:
    return list(LOG_RPCS.get(chain) or [])


def supported(chain: str) -> bool:
    return bool(rpcs(chain))


def _block(urls, n):
    b = sim._rpc(urls, "eth_getBlockByNumber", [hex(n) if isinstance(n, int) else n, False])
    if not b:
        raise NativeError("no block")
    return int(b["number"], 16), int(b["timestamp"], 16)


def _find_block(urls, ts: int, head: tuple[int, int], deadline: float, bt: float) -> int:
    """First block with timestamp >= ts: interpolation search, falling back to halving. Usually 3-6 node calls."""
    hi_n, hi_t = head
    if ts >= hi_t:
        return hi_n
    lo_n, lo_t = None, None
    guess = max(1, int(hi_n - (hi_t - ts) / bt))
    for i in range(24):
        if time.time() > deadline:
            raise NativeError("block search ran out of time")
        if lo_n is not None:
            if hi_n - lo_n <= 1:
                return hi_n
            if i % 3 == 2:   # every third step halve, so a bad estimate can't stall the search
                guess = (lo_n + hi_n) // 2
            guess = min(max(guess, lo_n + 1), hi_n - 1)
        else:
            guess = min(max(1, guess), hi_n - 1)
        g_n, g_t = _block(urls, guess)
        if g_t >= ts:
            hi_n, hi_t = g_n, g_t
            if lo_n is None:   # still above the target: jump further back
                guess = max(1, int(g_n - max(1, (g_t - ts) / bt) * 1.5) - 2)
                continue
        else:
            lo_n, lo_t = g_n, g_t
            if ts - g_t <= 1 and hi_t - ts > 30:
                return g_n + 1
        if lo_n is not None:
            rate = max((hi_t - lo_t) / max(1, hi_n - lo_n), 1e-4)
            guess = int(lo_n + (ts - lo_t) / rate)
    return hi_n


def _logs(urls, token, frm, to):
    out = []
    step = to - frm + 1
    a = frm
    while a <= to:
        b = min(to, a + step - 1)
        try:
            out += sim._rpc(urls, "eth_getLogs", [{"address": token, "topics": [TRANSFER], "fromBlock": hex(a), "toBlock": hex(b)}]) or []
            a = b + 1
        except NativeError as e:
            if step <= 50:
                raise
            step //= 4  # node said the range or result set is too big: smaller slices
            if "revert" in str(e).lower():
                raise
    return out


def _call_uint(urls, to, data):
    r = sim._rpc(urls, "eth_call", [{"to": to, "data": data}, "latest"])
    return int(r, 16) if r and r != "0x" else 0


def early_buyers(chain: str, token: str, pairs: list, budget_s: float = 9.0) -> dict | None:
    urls = rpcs(chain)
    if not urls or not token.startswith("0x"):
        return None
    t0 = time.time()
    deadline = t0 + budget_s
    mine = [p for p in pairs or [] if (p.get("chainId") == chain) and p.get("pairCreatedAt")]
    if not mine:
        return None
    first = min(mine, key=lambda p: p["pairCreatedAt"])  # the launch pool, not a later migration
    created = int(first["pairCreatedAt"] / 1000)
    if time.time() - created > MAX_AGE_DAYS * 86400:
        return None
    head = _block(urls, "latest")
    p_n, p_t = _block(urls, max(1, head[0] - 1000))
    bt = max((head[1] - p_t) / max(1, head[0] - p_n), 0.001)
    start = _find_block(urls, created - 5, head, deadline, bt)
    span = min(MAX_SPAN, max(10, int((WINDOW_S + 20) / bt)))
    logs = _logs(urls, token, max(1, start - 2), min(head[0], start + span))
    if not logs:
        return {"buyers": 0, "window_s": WINDOW_S, "note": "no transfers in the launch window"}
    ev = []
    for lg in logs:
        tp = lg.get("topics") or []
        if len(tp) < 3:
            continue
        ev.append((int(lg["blockNumber"], 16), int(lg.get("logIndex", "0x0"), 16), "0x" + tp[1][-40:].lower(),
                   "0x" + tp[2][-40:].lower(), int(lg.get("data") or "0x0", 16) if (lg.get("data") or "0x") != "0x" else 0))
    ev.sort()
    tok = token.lower()
    pair_addr = (first.get("pairAddress") or "").lower()
    senders = Counter(f for _, _, f, t, _ in ev if f not in SKIP and f != tok)
    pools = {pair_addr} if len(pair_addr) == 42 else set()
    if senders:
        top, cnt = senders.most_common(1)[0]
        if cnt >= 2 or not pools:
            pools.add(top)
    # first liquidity = first transfer INTO a pool
    lp = [b for b, _, f, t, _ in ev if t in pools]
    lp_block = lp[0] if lp else ev[0][0]
    end_block = lp_block + max(1, int(WINDOW_S / bt))
    bought = {}
    first_block = set()
    for b, _, f, t, v in ev:
        if b < lp_block or b > end_block or f not in pools or t in pools or t in SKIP or t == tok:
            continue
        bought[t] = bought.get(t, 0) + v
        if b == lp_block:
            first_block.add(t)
    supply = _call_uint(urls, token, "0x18160ddd")
    if not bought or not supply:
        return {"buyers": len(bought), "first_block_buyers": len(first_block), "window_s": WINDOW_S}
    wallets = sorted(bought, key=lambda w: -bought[w])[:MAX_BUYERS]
    left = max(1.0, deadline - time.time())

    def bal(w):
        try:
            return w, _call_uint(urls, token, "0x70a08231" + w[2:].rjust(64, "0"))
        except NativeError:
            return w, None
    ex = ThreadPoolExecutor(max_workers=8)
    futs = [ex.submit(bal, w) for w in wallets]
    done, _ = wait(futs, timeout=left)
    ex.shutdown(wait=False, cancel_futures=True)
    bals = dict(f.result() for f in done)
    known = {w: v for w, v in bals.items() if v is not None}
    held = sum(known.values())
    fb_bought = sum(bought[w] for w in first_block)
    return {"buyers": len(bought), "first_block_buyers": len(first_block), "window_s": WINDOW_S,
            "bought_pct": round(min(1.0, sum(bought.values()) / supply), 4),
            "first_block_pct": round(min(1.0, fb_bought / supply), 4),
            "held_pct": round(min(1.0, held / supply), 4) if known else None,
            "still_holding": sum(1 for v in known.values() if v > 0), "checked": len(known),
            "launch_block": lp_block, "ms": int((time.time() - t0) * 1000)}

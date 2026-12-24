from __future__ import annotations
from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field, field_validator, model_validator

from .chains import NAMES, GOPLUS, FAMILY, EVM_ADDR, SOL_ADDR, ANY_ADDR, canon

# every supported network (64, all of DexScreener's) -> GoPlus chain id or None (market-data-only networks)
CHAINS = {k: GOPLUS.get(k) for k in NAMES}


class CheckRequest(BaseModel):
    chain: str
    address: str
    lang: str = "en"
    amount_ngn: int = Field(default=100, ge=1, le=1_000_000_000_000)  # the amount in `currency` (named before other currencies existed)
    currency: str = "USD"

    @field_validator("currency")
    @classmethod
    def known_currency(cls, v: str) -> str:
        from .tools import CURRENCIES
        v = (v or "USD").upper().strip()
        return v if v in CURRENCIES else "USD"

    @field_validator("chain")
    @classmethod
    def known_chain(cls, v: str) -> str:
        v = canon(v) or ""
        if v not in CHAINS:
            raise ValueError(f"chain must be one of {sorted(CHAINS)}")
        return v

    @field_validator("lang")
    @classmethod
    def known_lang(cls, v: str) -> str:
        v = (v or "en").lower()
        from .i18n import LANGS
        return v if v in LANGS else "en"

    @model_validator(mode="after")
    def address_matches_chain(self):
        a = self.address.strip()
        if self.chain == "solana":
            if not SOL_ADDR.match(a):
                raise ValueError("that doesn't look like a Solana token address")
            self.address = a  # base58 is case-sensitive
        elif FAMILY.get(self.chain) == "evm":
            if not EVM_ADDR.match(a):
                raise ValueError("address must be a 0x-prefixed 40-hex-character contract address")
            self.address = a.lower()
        else:  # TON, Sui, Tron, NEAR, XRPL, Hedera...: each has its own format; keep case, allow only safe characters
            if not ANY_ADDR.match(a) or ".." in a:
                raise ValueError("that doesn't look like a token address")
            self.address = a.lower() if EVM_ADDR.match(a) else a
        return self


class Severity(str, Enum):
    info = "info"
    medium = "medium"
    high = "high"
    critical = "critical"


class Finding(BaseModel):
    code: str
    severity: Severity
    points: int = Field(ge=0, le=100)
    plain: str  # one sentence a newcomer understands, in the requested language


class Verdict(str, Enum):
    low = "LOW_RISK"
    caution = "CAUTION"
    high = "HIGH_RISK"
    unknown = "UNKNOWN"


class TokenFacts(BaseModel):
    """Validated subset of what the tools returned. Untrusted strings (name/symbol) never reach a model prompt."""
    chain: str = "bsc"
    name: Optional[str] = None
    symbol: Optional[str] = None
    holder_count: Optional[int] = None
    liquidity_usd: Optional[float] = None
    pair_age_hours: Optional[float] = None
    buy_tax: Optional[float] = None
    sell_tax: Optional[float] = None
    security: dict = Field(default_factory=dict)
    has_security_data: bool = False
    has_market_data: bool = False
    sim: Optional[dict] = None        # honeypot.is buy/sell simulation (EVM)
    creator: Optional[dict] = None    # GoPlus address-security flags for the deployer wallet
    rugcheck: Optional[dict] = None   # RugCheck summary (Solana)
    early: Optional[dict] = None      # who bought in the launch window and what they still hold (EVM, early.py)
    bundle: Optional[dict] = None     # funding-graph trace of the top holders (bundles.py)
    ngn_per_usd: Optional[float] = None
    cur_per_usd: Optional[float] = None   # the user's chosen currency per USD
    cur_symbol: Optional[str] = None
    previous: Optional[dict] = None   # last time we checked this token (memory)
    pool_tokens: Optional[float] = None  # tokens sitting in the main pool (DexScreener liquidity.base)
    supply: Optional[float] = None       # fdv / price
    txns_h24: Optional[dict] = None       # {'buys': n, 'sells': n} on the main pool
    price_change_h24: Optional[float] = None
    contract_scannable: bool = True     # False on market-data-only networks
    pool_addresses: list[str] = Field(default_factory=list)  # every trading pool / bonding curve: never counted as a whale
    exit: Optional[dict] = None          # live round-trip quote for the user's amount (Solana, Jupiter)
    deployer_history: Optional[dict] = None  # earlier tokens by the same creator, with their verdicts (deployer memory)
    bundler_known: Optional[list[str]] = None  # wallets our funding graph caught bundle-buying earlier tokens (self-grown blocklist)
    web_alerts: Optional[dict] = None    # live scam talk about the token or deployer (Exa, optional)


class Money(BaseModel):
    amount_ngn: int            # amount in `currency` (field names kept for older clients)
    get_back_ngn: int
    note: str
    currency: str = "USD"
    symbol: str = "$"
    amount: Optional[int] = None    # same as amount_ngn, clearer name for new clients
    get_back: Optional[int] = None  # same as get_back_ngn

    @model_validator(mode="after")
    def _mirror(self):
        self.amount, self.get_back = self.amount_ngn, self.get_back_ngn
        return self


class Report(BaseModel):
    chain: str
    chain_name: Optional[str] = None
    coverage_tier: Optional[str] = None  # full | contract | market (see chains.py)
    address: str
    name: Optional[str] = None
    symbol: Optional[str] = None
    verdict: Verdict
    score: int = Field(ge=0, le=100)
    findings: list[Finding]
    summary: str
    money: Optional[Money] = None
    sources: list[str] = Field(default_factory=list)
    lang: str = "en"
    share_text: str = ""
    share_url: Optional[str] = None                           # saved report page anyone can open (online checks only)
    explained_by: str
    trace_id: str
    cost_usd: float = 0.0
    latency_ms: int = 0
    message_flags: list[dict] = Field(default_factory=list)   # red flags in the pasted pitch itself
    removed: list[str] = Field(default_factory=list)          # private data we stripped before logging
    memory: Optional[dict] = None                              # what changed since this token was last checked
    route: str = "rules"                                       # which explanation path ran
    prompt_version: Optional[str] = None
    timed_out: list[str] = Field(default_factory=list)        # sources that missed the time budget
    coverage: Optional[dict] = None                            # which sources we read and which we couldn't
    checked_at: Optional[str] = None                           # when this snapshot was taken (UTC)
    market: Optional[dict] = None                              # public numbers watch mode compares: liquidity, holders, creator's share
    sell_test: Optional[dict] = None                           # receipt: how the real sell test ran (wallets, pools, measured tax)
    funding_graph: Optional[dict] = None                       # receipt: who funded the top holders (clusters, fresh wallets)

"""
Zero-Dependency Drain Log-Template Miner (He et al., ICWS 2017)

Pure-Python stdlib implementation of the fixed-depth prefix-tree Drain algorithm:
- Clusters semi-structured log lines across any vendor/language/ORM without
  maintaining prefix allowlists (e.g. `cus_`, `ord_`, `txn_`).
- Strictly bounded memory via `OrderedDict` LRU eviction (`max_clusters = 256`).
- JSON-only atomic snapshot persistence (never `pickle` or `jsonpickle`).
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Optional

_TS_RE = re.compile(
    r"\b\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b|"
    r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b",
    re.IGNORECASE,
)
_UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\."
    r"(?!(?:service|socket|timer|target|slice|scope|mount|path|device|swap|automount)\b)[A-Za-z]{2,}\b"
)
_QS_RE = re.compile(r"\?[A-Za-z0-9_.-]+=[^\s\"']*")
_IPV6_RE = re.compile(
    r"(?<![A-Za-z0-9:])(?:"
    r"(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|"
    r"(?:[0-9a-fA-F]{1,4}:){1,7}:|"
    r"(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|"
    r"(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}|"
    r"(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}|"
    r"(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}|"
    r"(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}|"
    r"[0-9a-fA-F]{1,4}:(?::[0-9a-fA-F]{1,4}){1,6}|"
    r":(?::[0-9a-fA-F]{1,4}){1,7}|"
    r"::"
    r")(?![A-Za-z0-9:])"
)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_PORT_SUFFIX_RE = re.compile(r":\d{2,5}\b")
_HEX_RE = re.compile(r"\b0x[0-9a-fA-F]+\b")
_HASH_RE = re.compile(r"\b[0-9a-fA-F]{12,64}\b")
_PREFIXED_ID_RE = re.compile(r"\b(?:req|trace|corr|span|cus|ord|inv|txn|sub|evt|msg|job)_[A-Za-z0-9_-]{8,}\b")
_NUM_RE = re.compile(r"\b\d+\b")
_TOKEN_SPLIT_RE = re.compile(r"[\s=,]+")
_HAS_DIGIT_RE = re.compile(r"\d")

MAX_TOKENS_PER_LINE = 48
_DEFAULT_SNAPSHOT_SAVE_INTERVAL = 300.0


@dataclass(frozen=True)
class DrainResult:
    cluster_id: int
    template: str
    is_new_template: bool
    cluster_size: int


@dataclass
class _DrainCluster:
    cluster_id: int
    namespace: str
    tokens: list[str]
    size: int = 1


class _PrefixNode:
    __slots__ = ("children", "cluster_ids")

    def __init__(self) -> None:
        self.children: dict[str, _PrefixNode] = {}
        self.cluster_ids: list[int] = []


def _mask_and_tokenize(line: str) -> list[str]:
    text = (line or "").strip()
    if not text:
        return []
    text = _TS_RE.sub("<TS>", text)
    text = _UUID_RE.sub("<UUID>", text)
    text = _EMAIL_RE.sub("<EMAIL>", text)
    text = _QS_RE.sub("?<QS>", text)
    text = _IPV4_RE.sub("<IP>", text)
    text = _IPV6_RE.sub("<IP6>", text)
    text = _PORT_SUFFIX_RE.sub(":<PORT>", text)
    text = _HEX_RE.sub("<HEX>", text)
    text = _HASH_RE.sub("<HASH>", text)
    text = _PREFIXED_ID_RE.sub("<ID>", text)
    text = _NUM_RE.sub("<NUM>", text)

    raw_parts = _TOKEN_SPLIT_RE.split(text)
    tokens: list[str] = []
    for part in raw_parts:
        cleaned = part.strip("\"'()[]{}")
        # Split trailing `key:` JSON/syslog keys while keeping `<IP>:<PORT>` / URLs readable
        if cleaned.endswith(":") and len(cleaned) > 1:
            cleaned = cleaned[:-1]
        if cleaned:
            tokens.append(cleaned[:96])
            if len(tokens) >= MAX_TOKENS_PER_LINE:
                break
    return tokens


def _token_distance(seq1: list[str], seq2: list[str]) -> tuple[float, int]:
    """Return `(similarity_ratio, wildcard_count)` assuming identical length."""
    if not seq1:
        return 1.0, 0
    sim_tokens = 0
    num_wild = 0
    for t1, t2 in zip(seq1, seq2):
        if t1 == "<*>":
            num_wild += 1
            continue
        if t1 == t2:
            sim_tokens += 1
    return float(sim_tokens) / float(len(seq1)), num_wild


class DrainTemplateMiner:
    """Fixed-depth prefix-tree log template miner with bounded LRU cluster memory."""

    def __init__(
        self,
        *,
        depth: int = 4,
        sim_th: float = 0.4,
        max_children: int = 50,
        max_clusters: int = 256,
    ) -> None:
        self.depth = max(3, int(depth))
        self.sim_th = float(sim_th)
        self.max_children = max(10, int(max_children))
        self.max_clusters = max(16, int(max_clusters))

        self._lock = threading.Lock()
        self._roots: dict[str, _PrefixNode] = {}
        self._clusters: OrderedDict[int, _DrainCluster] = OrderedDict()
        self._next_cluster_id = 1
        self._last_snapshot_mono: float = 0.0

    def _get_leaf_node(self, namespace: str, tokens: list[str], *, create: bool) -> Optional[_PrefixNode]:
        ns_key = (namespace or "default").strip() or "default"
        root = self._roots.get(ns_key)
        if root is None:
            if not create:
                return None
            root = _PrefixNode()
            self._roots[ns_key] = root

        len_key = str(len(tokens))
        cur = root.children.get(len_key)
        if cur is None:
            if not create:
                return None
            cur = _PrefixNode()
            root.children[len_key] = cur

        # Traverse `depth - 2` leading tokens (depth covers ns, length, and prefix tokens)
        prefix_depth = min(max(1, self.depth - 2), len(tokens))
        for i in range(prefix_depth):
            tok = tokens[i]
            nxt = cur.children.get(tok)
            if nxt is None:
                if "<*>" in cur.children:
                    nxt = cur.children["<*>"]
                elif not create:
                    return None
                elif _HAS_DIGIT_RE.search(tok) or len(cur.children) >= self.max_children:
                    nxt = cur.children.setdefault("<*>", _PrefixNode())
                else:
                    nxt = _PrefixNode()
                    cur.children[tok] = nxt
            cur = nxt
        return cur

    def _evict_oldest_if_needed(self) -> None:
        while len(self._clusters) > self.max_clusters:
            evicted_id, evicted = self._clusters.popitem(last=False)
            leaf = self._get_leaf_node(evicted.namespace, evicted.tokens, create=False)
            if leaf is not None and evicted_id in leaf.cluster_ids:
                leaf.cluster_ids = [cid for cid in leaf.cluster_ids if cid != evicted_id]
        if len(self._roots) > 128:
            live_namespaces = {c.namespace for c in self._clusters.values()}
            for ns in [k for k in list(self._roots.keys()) if k not in live_namespaces]:
                self._roots.pop(ns, None)

    def add_log_message(self, line: str, namespace: str = "default") -> DrainResult:
        """Parse and cluster a log line in O(1) depth, returning its normalized template."""
        ns = (namespace or "default").strip()[:80] or "default"
        tokens = _mask_and_tokenize(line)
        if not tokens:
            return DrainResult(cluster_id=0, template="", is_new_template=False, cluster_size=0)

        with self._lock:
            leaf = self._get_leaf_node(ns, tokens, create=True)
            if leaf is None:
                raise RuntimeError("Drain leaf node missing for created path")

            # Drop any stale evicted IDs from this leaf
            live_ids = [cid for cid in leaf.cluster_ids if cid in self._clusters]
            if len(live_ids) != len(leaf.cluster_ids):
                leaf.cluster_ids = live_ids

            best_cluster: Optional[_DrainCluster] = None
            best_sim = -1.0
            best_wild = 1_000_000
            for cid in live_ids:
                cand = self._clusters[cid]
                if len(cand.tokens) != len(tokens):
                    continue
                sim, n_wild = _token_distance(cand.tokens, tokens)
                if sim > best_sim or (sim == best_sim and n_wild < best_wild):
                    best_sim = sim
                    best_wild = n_wild
                    best_cluster = cand

            if best_cluster is not None and best_sim >= self.sim_th:
                for idx, (ct, lt) in enumerate(zip(best_cluster.tokens, tokens)):
                    if ct != lt:
                        best_cluster.tokens[idx] = "<*>"
                best_cluster.size += 1
                self._clusters.move_to_end(best_cluster.cluster_id)
                return DrainResult(
                    cluster_id=best_cluster.cluster_id,
                    template=" ".join(best_cluster.tokens),
                    is_new_template=False,
                    cluster_size=best_cluster.size,
                )

            cid = self._next_cluster_id
            self._next_cluster_id += 1
            cluster = _DrainCluster(cluster_id=cid, namespace=ns, tokens=list(tokens), size=1)
            self._clusters[cid] = cluster
            leaf.cluster_ids.append(cid)
            self._evict_oldest_if_needed()
            return DrainResult(
                cluster_id=cid,
                template=" ".join(cluster.tokens),
                is_new_template=True,
                cluster_size=1,
            )

    def cluster_count(self) -> int:
        with self._lock:
            return len(self._clusters)

    def save_snapshot(self, path: str, *, force: bool = False) -> bool:
        """Atomically persist active clusters as JSON (throttled every 300s unless `force=True`)."""
        now = time.monotonic()
        with self._lock:
            if not force and (now - self._last_snapshot_mono) < _DEFAULT_SNAPSHOT_SAVE_INTERVAL:
                return False
            payload = {
                "version": 1,
                "next_id": self._next_cluster_id,
                "clusters": [
                    [c.cluster_id, c.namespace, c.tokens, c.size]
                    for c in self._clusters.values()
                ],
            }
            self._last_snapshot_mono = now

        parent = os.path.dirname(os.path.abspath(path)) or "."
        os.makedirs(parent, exist_ok=True)
        tmp_fd, tmp_path = tempfile.mkstemp(prefix=".drain_", suffix=".json", dir=parent)
        try:
            with os.fdopen(tmp_fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, separators=(",", ":"))
            os.replace(tmp_path, path)
            return True
        except Exception:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            return False

    def load_snapshot(self, path: str) -> bool:
        """Load JSON clusters safely; ignore corrupt/missing files without raising."""
        if not path or not os.path.isfile(path):
            return False
        try:
            with open(path, "r", encoding="utf-8") as fh:
                raw = json.load(fh)
            if not isinstance(raw, dict) or raw.get("version") != 1:
                return False
            rows = raw.get("clusters")
            if not isinstance(rows, list):
                return False
        except Exception:
            return False

        with self._lock:
            self._roots.clear()
            self._clusters.clear()
            max_seen = 0
            for row in rows[-self.max_clusters :]:
                if not isinstance(row, list) or len(row) != 4:
                    continue
                cid_raw, ns_raw, tok_raw, size_raw = row
                if not isinstance(cid_raw, int) or cid_raw <= 0 or not isinstance(tok_raw, list) or not tok_raw:
                    continue
                ns = str(ns_raw or "default")[:80]
                toks = [str(t)[:96] for t in tok_raw[:MAX_TOKENS_PER_LINE]]
                size = max(1, int(size_raw or 1))
                cluster = _DrainCluster(cluster_id=cid_raw, namespace=ns, tokens=toks, size=size)
                self._clusters[cid_raw] = cluster
                leaf = self._get_leaf_node(ns, toks, create=True)
                if leaf is not None:
                    leaf.cluster_ids.append(cid_raw)
                max_seen = max(max_seen, cid_raw)
            next_raw = int(raw.get("next_id") or 1)
            self._next_cluster_id = max(next_raw, max_seen + 1)
        return True

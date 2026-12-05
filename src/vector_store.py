import hashlib
import json
from pathlib import Path

import faiss
import numpy as np
from google import genai

from .config import GEMINI_API_KEY, PROJECT_ROOT
from .continual_learner import load_learned_cases
from .extractor import extract_candidates
from .llm_mapper import GeminiBehaviorMapper


STORE_DIR = PROJECT_ROOT / "knowledge" / "faiss_store"
EMBEDDING_MODEL = "gemini-embedding-001"
FALLBACK_DIM = 256


class PyGuardVectorStore:
    """
    Dual-index FAISS Vector Store (Section 5.1 & 5.2 of PYGUARD):
    - seq_index: Behavioral sequence similarity sim_s(e(s_new), e(s_i))
    - code_index: Code context similarity sim_c(c_new, c_i)
    Supports Continual Learning ingestion from knowledge/learned_cases.json.
    """

    def __init__(self, store_dir: Path = STORE_DIR):
        self.store_dir = Path(store_dir)
        self.client = None
        self.seq_index = None
        self.code_index = None
        self.cases = []
        self.dim = None
        self.backend = "gemini_embedding"

    def _get_client(self):
        if not GEMINI_API_KEY:
            return None
        if self.client is None:
            self.client = genai.Client(api_key=GEMINI_API_KEY)
        return self.client

    @staticmethod
    def _local_hash_embedding(text: str, dim: int = FALLBACK_DIM) -> np.ndarray:
        """Deterministic n-gram hashed embedding fallback when API is offline."""
        vec = np.zeros(dim, dtype=np.float32)
        tokens = text.lower().replace("\n", " ").split()
        for tok in tokens:
            h = int(hashlib.md5(tok.encode("utf-8")).hexdigest(), 16)
            vec[h % dim] += 1.0
        norm = np.linalg.norm(vec)
        if norm > 0:
            vec /= norm
        return vec

    def embed_text(self, text: str) -> np.ndarray:
        client = self._get_client()
        if client is not None and self.backend == "gemini_embedding":
            try:
                resp = client.models.embed_content(
                    model=EMBEDDING_MODEL,
                    contents=text,
                )
                values = resp.embeddings[0].values
                vec = np.array(values, dtype=np.float32)
                norm = np.linalg.norm(vec)
                if norm > 0:
                    vec /= norm
                return vec
            except Exception as exc:
                print(f"    [WARN] Embedding API unavailable ({exc}). Switching to local vector fallback.")
                self.backend = "local_hash_fallback"

        dim = self.dim or FALLBACK_DIM
        return self._local_hash_embedding(text, dim=dim)

    def build_from_samples(
        self,
        samples_dir: str | Path = "samples",
        include_learned: bool = True,
    ) -> int:
        """Index all benign & malicious samples (+ learned cases) into dual FAISS indices."""
        mapper = GeminiBehaviorMapper(force_llm=False)
        self.cases = []
        seq_vecs = []
        code_vecs = []

        # 1. Index base samples/
        for py_file in sorted(Path(samples_dir).glob("*.py")):
            code = py_file.read_text(encoding="utf-8")
            cands = extract_candidates(code)
            seq = [mapper.map_candidate(c, full_source=code)["action"] for c in cands]
            if not seq:
                continue

            label = "MALICIOUS" if "malicious" in py_file.name.lower() else "BENIGN"
            seq_str = " -> ".join(seq)

            s_vec = self.embed_text(seq_str)
            self.dim = len(s_vec)
            c_vec = self.embed_text(code)

            seq_vecs.append(s_vec)
            code_vecs.append(c_vec)
            self.cases.append({
                "file": py_file.name,
                "label": label,
                "sequence": seq,
                "code": code.strip(),
                "source": "base_samples",
            })

        # 2. Index Continual Learning verified cases (Extension #5B)
        if include_learned:
            for case in load_learned_cases():
                seq = case.get("sequence") or []
                if not seq:
                    continue
                seq_str = " -> ".join(seq)
                code_summary = case.get("code_summary", seq_str)

                s_vec = self.embed_text(seq_str)
                self.dim = len(s_vec)
                c_vec = self.embed_text(code_summary)

                seq_vecs.append(s_vec)
                code_vecs.append(c_vec)
                self.cases.append({
                    "file": case["file"],
                    "label": str(case["label"]).upper(),
                    "sequence": seq,
                    "code": code_summary.strip(),
                    "source": "continual_learning",
                })

        if not self.cases:
            raise RuntimeError("No valid samples found to index in FAISS.")

        seq_mat = np.vstack(seq_vecs).astype(np.float32)
        code_mat = np.vstack(code_vecs).astype(np.float32)
        faiss.normalize_L2(seq_mat)
        faiss.normalize_L2(code_mat)

        self.seq_index = faiss.IndexFlatIP(self.dim)
        self.code_index = faiss.IndexFlatIP(self.dim)
        self.seq_index.add(seq_mat)
        self.code_index.add(code_mat)
        self.save()
        return len(self.cases)

    def save(self):
        self.store_dir.mkdir(parents=True, exist_ok=True)
        faiss.write_index(self.seq_index, str(self.store_dir / "seq.index"))
        faiss.write_index(self.code_index, str(self.store_dir / "code.index"))
        meta = {
            "dim": self.dim,
            "backend": self.backend,
            "cases": self.cases,
        }
        (self.store_dir / "metadata.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")

    def load(self) -> bool:
        seq_path = self.store_dir / "seq.index"
        code_path = self.store_dir / "code.index"
        meta_path = self.store_dir / "metadata.json"
        if not (seq_path.exists() and code_path.exists() and meta_path.exists()):
            return False

        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        self.dim = meta["dim"]
        self.backend = meta.get("backend", "gemini_embedding")
        self.cases = meta["cases"]
        self.seq_index = faiss.read_index(str(seq_path))
        self.code_index = faiss.read_index(str(code_path))
        return True

    def retrieve_similar_cases(
        self, action_sequence: list[str], source_code: str, top_k: int = 2
    ) -> dict[str, list[dict]]:
        """Retrieve top-k similar BENIGN and MALICIOUS cases using combined sim_s + sim_c."""
        if self.seq_index is None and not self.load():
            return {"BENIGN": [], "MALICIOUS": []}

        q_seq = self.embed_text(" -> ".join(action_sequence)).reshape(1, -1).astype(np.float32)
        q_code = self.embed_text(source_code).reshape(1, -1).astype(np.float32)
        faiss.normalize_L2(q_seq)
        faiss.normalize_L2(q_code)

        total = len(self.cases)
        seq_scores, seq_ids = self.seq_index.search(q_seq, total)
        code_scores, code_ids = self.code_index.search(q_code, total)

        sim_s_map = {int(i): float(s) for i, s in zip(seq_ids[0], seq_scores[0]) if i >= 0}
        sim_c_map = {int(i): float(s) for i, s in zip(code_ids[0], code_scores[0]) if i >= 0}

        scored = {"BENIGN": [], "MALICIOUS": []}
        for idx, case in enumerate(self.cases):
            sim_s = sim_s_map.get(idx, 0.0)
            sim_c = sim_c_map.get(idx, 0.0)
            combined = 0.5 * sim_s + 0.5 * sim_c
            scored[case["label"]].append({
                "file": case["file"],
                "sequence": " -> ".join(case["sequence"]),
                "code": case["code"][:300],
                "sim_seq": round(sim_s, 3),
                "sim_code": round(sim_c, 3),
                "score": round(combined, 3),
            })

        for label in ("BENIGN", "MALICIOUS"):
            scored[label].sort(key=lambda x: x["score"], reverse=True)
            scored[label] = scored[label][:top_k]

        return scored
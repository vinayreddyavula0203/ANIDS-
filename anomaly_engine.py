"""
Autonomous Network Intrusion Detection System (ANIDS) - ML Anomaly Detection Engine
Team: QUADCORE | AAROHAN 2.0 - Innovative Challenge

Pure-NumPy / Python dual ML engine (zero blocked C-extension/DLL dependencies):
  1. Unsupervised Isolation Forest (Liu et al., 2008) for zero-day outlier detection.
  2. Standardized Multi-Class Softmax Classifier for threat classification & confidence.
Model parameters persist to JSON (safe, portable, inspectable).
"""

import json
import math
import os
import random
import time
from typing import Dict, List, Optional, Tuple
import numpy as np
from core.models import FlowRecord, AlertEvent

MODEL_FILE_PATH = os.path.join(os.path.dirname(__file__), "anids_ml_model.json")


def _c_factor(n: int) -> float:
    """Average path length of unsuccessful search in a BST (Isolation Forest normalization)."""
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    euler_gamma = 0.5772156649
    return 2.0 * (math.log(n - 1) + euler_gamma) - (2.0 * (n - 1) / n)


class _IsolationTree:
    """Lightweight recursive random-partition tree for unsupervised anomaly scoring."""

    def __init__(self, max_depth: int):
        self.max_depth = max_depth
        self.root = None

    def fit(self, X: np.ndarray, rng: random.Random):
        self.root = self._build(X, 0, rng)

    def _build(self, X: np.ndarray, depth: int, rng: random.Random) -> dict:
        n_samples, n_features = X.shape
        if depth >= self.max_depth or n_samples <= 1:
            return {"leaf": True, "size": int(n_samples)}

        # Pick a random feature that has variance
        features = list(range(n_features))
        rng.shuffle(features)
        split_feat = None
        min_v = max_v = 0.0
        for f in features:
            col = X[:, f]
            c_min = float(col.min())
            c_max = float(col.max())
            if c_max > c_min:
                split_feat = f
                min_v, max_v = c_min, c_max
                break

        if split_feat is None:
            return {"leaf": True, "size": int(n_samples)}

        split_val = rng.uniform(min_v, max_v)
        left_mask = X[:, split_feat] < split_val
        left_X = X[left_mask]
        right_X = X[~left_mask]

        if len(left_X) == 0 or len(right_X) == 0:
            return {"leaf": True, "size": int(n_samples)}

        return {
            "leaf": False,
            "f": int(split_feat),
            "v": float(split_val),
            "l": self._build(left_X, depth + 1, rng),
            "r": self._build(right_X, depth + 1, rng),
        }

    def path_length(self, x: np.ndarray) -> float:
        node = self.root
        depth = 0
        while not node["leaf"]:
            if x[node["f"]] < node["v"]:
                node = node["l"]
            else:
                node = node["r"]
            depth += 1
        return depth + _c_factor(node["size"])

    def to_dict(self) -> dict:
        return {"max_depth": self.max_depth, "root": self.root}

    @classmethod
    def from_dict(cls, data: dict) -> "_IsolationTree":
        tree = cls(data["max_depth"])
        tree.root = data["root"]
        return tree


class _IsolationForest:
    """Pure-Python/NumPy Isolation Forest trained on baseline normal traffic."""

    def __init__(self, n_estimators: int = 32, sample_size: int = 128, seed: int = 42):
        self.n_estimators = n_estimators
        self.sample_size = sample_size
        self.seed = seed
        self.trees: List[_IsolationTree] = []
        self.threshold: float = 0.60

    def fit(self, X: np.ndarray, contamination: float = 0.08):
        rng = random.Random(self.seed)
        n = len(X)
        sub_n = min(self.sample_size, n)
        max_depth = max(1, int(math.ceil(math.log2(max(2, sub_n)))))
        self.trees = []

        for _ in range(self.n_estimators):
            idxs = rng.sample(range(n), sub_n)
            tree = _IsolationTree(max_depth=max_depth)
            tree.fit(X[idxs], rng)
            self.trees.append(tree)

        # Calibrate anomaly score threshold on training baseline
        scores = np.array([self.anomaly_score(row) for row in X[:min(400, n)]])
        self.threshold = float(np.quantile(scores, 1.0 - contamination))

    def anomaly_score(self, x: np.ndarray) -> float:
        """Returns normalized anomaly score in [0, 1]; closer to 1.0 = stronger outlier."""
        if not self.trees:
            return 0.0
        avg_path = sum(t.path_length(x) for t in self.trees) / len(self.trees)
        c_n = _c_factor(self.sample_size)
        if c_n <= 0:
            return 0.5
        return float(2.0 ** (-avg_path / c_n))

    def to_dict(self) -> dict:
        return {
            "n_estimators": self.n_estimators,
            "sample_size": self.sample_size,
            "threshold": self.threshold,
            "trees": [t.to_dict() for t in self.trees],
        }

    @classmethod
    def from_dict(cls, data: dict) -> "_IsolationForest":
        forest = cls(n_estimators=data["n_estimators"], sample_size=data["sample_size"])
        forest.threshold = float(data["threshold"])
        forest.trees = [_IsolationTree.from_dict(t) for t in data["trees"]]
        return forest


class _SoftmaxClassifier:
    """Standardized L2-regularized multi-class Logistic Regression (Softmax) in NumPy."""

    def __init__(self, n_classes: int = 4):
        self.n_classes = n_classes
        self.mean: Optional[np.ndarray] = None
        self.std: Optional[np.ndarray] = None
        self.W: Optional[np.ndarray] = None
        self.b: Optional[np.ndarray] = None

    @staticmethod
    def _softmax(logits: np.ndarray) -> np.ndarray:
        shifted = logits - np.max(logits, axis=1, keepdims=True)
        exps = np.exp(np.clip(shifted, -50.0, 50.0))
        return exps / np.sum(exps, axis=1, keepdims=True)

    def fit(self, X: np.ndarray, y: np.ndarray, lr: float = 0.25, epochs: int = 350, l2: float = 0.005):
        n_samples, n_features = X.shape
        self.mean = X.mean(axis=0)
        self.std = np.where(X.std(axis=0) < 1e-6, 1.0, X.std(axis=0))
        Xs = (X - self.mean) / self.std

        self.W = np.zeros((n_features, self.n_classes), dtype=np.float64)
        self.b = np.zeros((1, self.n_classes), dtype=np.float64)
        Y_onehot = np.eye(self.n_classes, dtype=np.float64)[y]

        for _ in range(epochs):
            probs = self._softmax(Xs @ self.W + self.b)
            diff = (probs - Y_onehot) / n_samples
            grad_W = Xs.T @ diff + l2 * self.W
            grad_b = np.sum(diff, axis=0, keepdims=True)
            self.W -= lr * grad_W
            self.b -= lr * grad_b

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        Xs = (X - self.mean) / self.std
        return self._softmax(Xs @ self.W + self.b)

    def predict(self, X: np.ndarray) -> np.ndarray:
        return np.argmax(self.predict_proba(X), axis=1)

    def to_dict(self) -> dict:
        return {
            "n_classes": self.n_classes,
            "mean": self.mean.tolist(),
            "std": self.std.tolist(),
            "W": self.W.tolist(),
            "b": self.b.tolist(),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "_SoftmaxClassifier":
        clf = cls(n_classes=int(data["n_classes"]))
        clf.mean = np.array(data["mean"], dtype=np.float64)
        clf.std = np.array(data["std"], dtype=np.float64)
        clf.W = np.array(data["W"], dtype=np.float64)
        clf.b = np.array(data["b"], dtype=np.float64)
        return clf


class AnomalyEngine:
    def __init__(self):
        self.classifier: Optional[_SoftmaxClassifier] = None
        self.isolation_forest: Optional[_IsolationForest] = None
        self.model_metrics: Dict[str, object] = {}
        self.feature_names = [
            "packet_rate",
            "byte_rate",
            "mean_packet_len",
            "syn_ratio",
            "ack_ratio",
            "distinct_ports_ratio",
            "payload_entropy",
            "duration",
        ]
        self.class_labels = {
            0: "Normal Baseline Traffic",
            1: "Volumetric DDoS Spike",
            2: "Stealth Reconnaissance Scan",
            3: "Anomalous Data Exfiltration / C2",
        }
        self.load_or_train_models()

    def calculate_entropy(self, data: bytes) -> float:
        """Calculates Shannon entropy of payload bytes (0.0 to 8.0)."""
        if not data:
            return 0.0
        length = len(data)
        byte_counts: Dict[int, int] = {}
        for b in data:
            byte_counts[b] = byte_counts.get(b, 0) + 1
        entropy = 0.0
        for count in byte_counts.values():
            p_x = count / length
            if p_x > 0:
                entropy -= p_x * math.log2(p_x)
        return float(entropy)

    def extract_features(self, flow: FlowRecord) -> np.ndarray:
        """Extracts normalized statistical feature vector from a network flow."""
        duration = flow.duration()
        packet_count = max(1, flow.packet_count)
        byte_count = flow.byte_count

        packet_rate = flow.packet_rate()
        byte_rate = flow.byte_rate()
        mean_packet_len = byte_count / packet_count
        syn_ratio = flow.syn_count / packet_count
        ack_ratio = flow.ack_count / packet_count
        distinct_ports_ratio = len(flow.dst_ports) / packet_count
        entropy = self.calculate_entropy(bytes(flow.payload_bytes[:2048]))

        return np.array(
            [
                packet_rate,
                byte_rate,
                mean_packet_len,
                syn_ratio,
                ack_ratio,
                distinct_ports_ratio,
                entropy,
                duration,
            ],
            dtype=np.float64,
        )

    def generate_synthetic_dataset(self, n_samples: int = 4000) -> Tuple[np.ndarray, np.ndarray]:
        """Generates enterprise baseline + attack flow distributions (CICIDS/NSL-KDD inspired)."""
        rng = np.random.default_rng(42)
        X: List[List[float]] = []
        y: List[int] = []

        # 1. Normal enterprise traffic (web, email, api, dns) - 55%
        for _ in range(int(n_samples * 0.55)):
            pkt_rate = rng.uniform(1.0, 45.0)
            mean_len = rng.uniform(200.0, 950.0)
            duration = rng.uniform(0.5, 30.0)
            byte_rate = pkt_rate * mean_len
            syn_r = rng.uniform(0.02, 0.18)
            ack_r = rng.uniform(0.40, 0.85)
            ports_r = rng.uniform(0.01, 0.18)
            entropy = rng.uniform(1.5, 4.6)
            X.append([pkt_rate, byte_rate, mean_len, syn_r, ack_r, ports_r, entropy, duration])
            y.append(0)

        # 2. Volumetric DDoS / SYN Floods - 15%
        for _ in range(int(n_samples * 0.15)):
            pkt_rate = rng.uniform(140.0, 800.0)
            mean_len = rng.uniform(40.0, 95.0)
            duration = rng.uniform(0.1, 5.0)
            byte_rate = pkt_rate * mean_len
            syn_r = rng.uniform(0.80, 1.0)
            ack_r = rng.uniform(0.0, 0.08)
            ports_r = rng.uniform(0.01, 0.08)
            entropy = rng.uniform(0.5, 3.8)
            X.append([pkt_rate, byte_rate, mean_len, syn_r, ack_r, ports_r, entropy, duration])
            y.append(1)

        # 3. Port Scans / Horizontal sweeps - 15%
        for _ in range(int(n_samples * 0.15)):
            pkt_rate = rng.uniform(15.0, 120.0)
            mean_len = rng.uniform(40.0, 75.0)
            duration = rng.uniform(0.3, 10.0)
            byte_rate = pkt_rate * mean_len
            syn_r = rng.uniform(0.65, 1.0)
            ack_r = rng.uniform(0.0, 0.12)
            ports_r = rng.uniform(0.70, 1.0)
            entropy = rng.uniform(0.1, 3.8)
            X.append([pkt_rate, byte_rate, mean_len, syn_r, ack_r, ports_r, entropy, duration])
            y.append(2)

        # 4. Anomalous Exfiltration / C2 Tunneling - 15%
        for _ in range(int(n_samples * 0.15)):
            pkt_rate = rng.uniform(8.0, 65.0)
            mean_len = rng.uniform(1100.0, 1460.0)
            duration = rng.uniform(0.5, 25.0)
            byte_rate = pkt_rate * mean_len
            syn_r = rng.uniform(0.0, 0.10)
            ack_r = rng.uniform(0.35, 1.0)
            ports_r = rng.uniform(0.01, 0.25)
            entropy = rng.uniform(6.6, 8.0)
            X.append([pkt_rate, byte_rate, mean_len, syn_r, ack_r, ports_r, entropy, duration])
            y.append(3)

        X_arr = np.array(X, dtype=np.float64)
        y_arr = np.array(y, dtype=np.int64)
        perm = rng.permutation(len(y_arr))
        return X_arr[perm], y_arr[perm]

    def load_or_train_models(self):
        """Loads JSON-persisted models if present, otherwise trains and persists new models."""
        if os.path.exists(MODEL_FILE_PATH):
            try:
                with open(MODEL_FILE_PATH, "r", encoding="utf-8") as f:
                    saved = json.load(f)
                self.classifier = _SoftmaxClassifier.from_dict(saved["classifier"])
                self.isolation_forest = _IsolationForest.from_dict(saved["isolation_forest"])
                self.model_metrics = saved.get("metrics", {})
                return
            except Exception:
                pass

        t0 = time.perf_counter()
        X, y = self.generate_synthetic_dataset(4000)
        split = int(len(X) * 0.8)
        X_train, X_test = X[:split], X[split:]
        y_train, y_test = y[:split], y[split:]

        clf = _SoftmaxClassifier(n_classes=4)
        clf.fit(X_train, y_train, lr=0.35, epochs=400, l2=0.005)
        preds = clf.predict(X_test)
        accuracy = float(np.mean(preds == y_test))

        # Train Isolation Forest on standardized normal baseline traffic (y == 0)
        X_norm_s = (X_train[y_train == 0] - clf.mean) / clf.std
        iso = _IsolationForest(n_estimators=32, sample_size=128, seed=42)
        iso.fit(X_norm_s, contamination=0.05)

        train_ms = round((time.perf_counter() - t0) * 1000, 1)
        self.classifier = clf
        self.isolation_forest = iso
        self.model_metrics = {
            "engine": "Dual Pure-NumPy ML (Isolation Forest + Softmax Classifier)",
            "training_samples": int(len(X_train)),
            "test_samples": int(len(X_test)),
            "test_accuracy_pct": round(accuracy * 100, 2),
            "iso_trees": iso.n_estimators,
            "iso_threshold": round(iso.threshold, 4),
            "features": self.feature_names,
            "train_time_ms": train_ms,
        }

        payload = {
            "classifier": clf.to_dict(),
            "isolation_forest": iso.to_dict(),
            "metrics": self.model_metrics,
        }
        with open(MODEL_FILE_PATH, "w", encoding="utf-8") as f:
            json.dump(payload, f)

    def get_model_metrics(self) -> Dict[str, object]:
        return dict(self.model_metrics)

    def evaluate_flow(self, flow: FlowRecord) -> Optional[AlertEvent]:
        """
        Evaluates a flow through the dual Machine Learning pipeline:
        1. Isolation Forest for zero-day behavioral outlier detection.
        2. Standardized Softmax Classifier for threat classification & confidence scoring.
        """
        if flow.packet_count < 6:
            return None

        features = self.extract_features(flow)
        feat_2d = features.reshape(1, -1)

        # 1. Unsupervised Outlier Detection (Isolation Forest)
        feat_std = (features - self.classifier.mean) / self.classifier.std
        iso_score = self.isolation_forest.anomaly_score(feat_std)
        is_anomaly = iso_score > self.isolation_forest.threshold

        # 2. Supervised Threat Classifier (Softmax Logistic Regression)
        probs = self.classifier.predict_proba(feat_2d)[0]
        class_pred = int(np.argmax(probs))
        confidence = float(probs[class_pred])

        now = time.time()

        # High-confidence attack classification
        if class_pred != 0 and confidence >= 0.72:
            attack_name = self.class_labels.get(class_pred, "Unknown Anomaly")
            severity = "CRITICAL" if class_pred == 1 else "HIGH"
            desc = (
                f"ML Flow Classifier detected {attack_name} from {flow.src_ip} "
                f"(Rate: {flow.packet_rate():.1f} pps, Entropy: {features[6]:.2f} bits/B, "
                f"IsoScore: {iso_score:.3f}, Confidence: {confidence * 100:.1f}%)."
            )
            return AlertEvent(
                id=f"ML-ATK-{int(now * 1000)}",
                timestamp=now,
                src_ip=flow.src_ip,
                dst_ip=flow.dst_ip,
                attack_type=f"ML: {attack_name}",
                severity=severity,
                engine="ANOMALY_ML",
                confidence=confidence,
                description=desc,
                nist_category="DE.AE-3 (Event Correlation)",
                mitigation_action="IP_QUARANTINED",
                payload_snippet=f"Rate: {flow.packet_rate():.1f}pps | Entropy: {features[6]:.2f} | Iso: {iso_score:.3f}",
            )

        # Novel zero-day behavioral outlier (Isolation Forest flags extreme deviation)
        if is_anomaly and iso_score > (self.isolation_forest.threshold + 0.08):
            return AlertEvent(
                id=f"ML-ZD-{int(now * 1000)}",
                timestamp=now,
                src_ip=flow.src_ip,
                dst_ip=flow.dst_ip,
                attack_type="ML: Zero-Day Behavioral Outlier",
                severity="MEDIUM",
                engine="ANOMALY_ML",
                confidence=min(0.95, max(0.65, iso_score)),
                description=(
                    f"Unsupervised Isolation Forest flagged outlier flow from {flow.src_ip} "
                    f"(IsoScore: {iso_score:.3f} > {self.isolation_forest.threshold:.3f})."
                ),
                nist_category="DE.AE-1 (Anomaly & Events)",
                mitigation_action="TRAFFIC_SEGMENTED",
                payload_snippet=f"IsoScore: {iso_score:.3f} | Entropy: {features[6]:.2f}",
            )

        return None

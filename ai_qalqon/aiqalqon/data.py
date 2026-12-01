"""NSL-KDD ma'lumotlarini yuklash, belgilarni tayyorlash va sinflarni balanslash."""
from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

FEATURES = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes", "land",
    "wrong_fragment", "urgent", "hot", "num_failed_logins", "logged_in", "num_compromised",
    "root_shell", "su_attempted", "num_root", "num_file_creations", "num_shells",
    "num_access_files", "num_outbound_cmds", "is_host_login", "is_guest_login", "count",
    "srv_count", "serror_rate", "srv_serror_rate", "rerror_rate", "srv_rerror_rate",
    "same_srv_rate", "diff_srv_rate", "srv_diff_host_rate", "dst_host_count",
    "dst_host_srv_count", "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate", "dst_host_serror_rate",
    "dst_host_srv_serror_rate", "dst_host_rerror_rate", "dst_host_srv_rerror_rate",
]
COLUMNS = FEATURES + ["attack", "difficulty"]
CATEGORICAL = ["protocol_type", "service", "flag"]
CONSTANT_FEATURES = ["num_outbound_cmds"]
# mazmun belgilari: paket foydali yukini yoki xost jurnalini tahlil qilishni talab etadi
CONTENT_FEATURES = [
    "hot", "num_failed_logins", "logged_in", "num_compromised", "root_shell", "su_attempted",
    "num_root", "num_file_creations", "num_shells", "num_access_files", "num_outbound_cmds",
    "is_host_login", "is_guest_login",
]
# juda keng diapazonli hisoblagichlar: log(1 + x) qo'llanadi
LOG_FEATURES = [
    "duration", "src_bytes", "dst_bytes", "hot", "num_compromised", "num_root",
    "num_file_creations", "num_shells", "num_access_files",
]

CLASSES = ["Normal", "DoS", "Probe", "R2L", "U2R"]
ATTACK_CLASS = {
    "normal": "Normal",
    # DoS
    "back": "DoS", "land": "DoS", "neptune": "DoS", "pod": "DoS", "smurf": "DoS",
    "teardrop": "DoS", "apache2": "DoS", "mailbomb": "DoS", "processtable": "DoS",
    "udpstorm": "DoS", "worm": "DoS",
    # Probe
    "ipsweep": "Probe", "nmap": "Probe", "portsweep": "Probe", "satan": "Probe",
    "mscan": "Probe", "saint": "Probe",
    # R2L
    "ftp_write": "R2L", "guess_passwd": "R2L", "imap": "R2L", "multihop": "R2L",
    "phf": "R2L", "spy": "R2L", "warezclient": "R2L", "warezmaster": "R2L",
    "sendmail": "R2L", "named": "R2L", "snmpgetattack": "R2L", "snmpguess": "R2L",
    "xlock": "R2L", "xsnoop": "R2L", "httptunnel": "R2L",
    # U2R
    "buffer_overflow": "U2R", "loadmodule": "U2R", "perl": "U2R", "rootkit": "U2R",
    "ps": "U2R", "sqlattack": "U2R", "xterm": "U2R",
}

SPLIT_SEED = 42          # o'quv/validatsiya bo'linishi barcha tajribalarda bir xil
BALANCE_MIN = 3000       # shundan kam yozuvli sinflar takroriy tanlash bilan to'ldiriladi


def load_nsl(path: str) -> pd.DataFrame:
    """KDDTrain+.txt yoki KDDTest+.txt faylini o'qiydi va sinf ustunini qo'shadi."""
    df = pd.read_csv(path, header=None, names=COLUMNS)
    unknown = set(df["attack"]) - set(ATTACK_CLASS)
    if unknown:
        raise ValueError(f"Noma'lum hujum turlari: {sorted(unknown)}")
    df["label"] = df["attack"].map(ATTACK_CLASS)
    df["y"] = df["label"].map({c: i for i, c in enumerate(CLASSES)}).astype(int)
    return df


def split_train_val(df: pd.DataFrame, val_size: float = 0.2):
    """KDDTrain+ ni sinflar nisbati saqlangan holda 80/20 ga bo'ladi."""
    tr, va = train_test_split(df, test_size=val_size, stratify=df["y"], random_state=SPLIT_SEED)
    return tr.reset_index(drop=True), va.reset_index(drop=True)


def balance(df: pd.DataFrame, minimum: int = BALANCE_MIN, seed: int = 0) -> pd.DataFrame:
    """Kam sonli sinflarni tasodifiy takrorlash bilan `minimum` gacha yetkazadi."""
    rng = np.random.default_rng(seed)
    parts = [df]
    for _, g in df.groupby("y"):
        if len(g) < minimum:
            parts.append(g.iloc[rng.integers(0, len(g), minimum - len(g))])
    return pd.concat(parts).sample(frac=1, random_state=seed).reset_index(drop=True)


def class_weights(y: np.ndarray, n_classes: int = len(CLASSES)) -> dict:
    """Sinf chastotasining kvadrat ildiziga teskari proporsional, o'rtachasi 1 ga teng vaznlar."""
    counts = np.bincount(y, minlength=n_classes).astype(float)
    w = np.sqrt(len(y) / (n_classes * np.maximum(counts, 1)))
    w = w / w.mean()
    return {i: float(v) for i, v in enumerate(w)}


class Preprocessor:
    """Belgilarni [0, 1] oraliqdagi sonli vektorga aylantiradi.

    feature_set="full"   - 40 ta belgi (doimiy num_outbound_cmds chiqarilgan);
    feature_set="header" - faqat paket sarlavhalaridan hisoblanadigan 28 ta belgi.
    Barcha parametrlar (kategoriyalar, min/max) faqat o'quv to'plamida aniqlanadi.
    """

    def __init__(self, feature_set: str = "full"):
        if feature_set not in ("full", "header"):
            raise ValueError("feature_set 'full' yoki 'header' bo'lishi kerak")
        self.feature_set = feature_set

    def _numeric_frame(self, df: pd.DataFrame) -> np.ndarray:
        x = df[self.num_cols].to_numpy(dtype="float64", copy=True)
        for j, col in enumerate(self.num_cols):
            if col in LOG_FEATURES:
                x[:, j] = np.log1p(np.maximum(x[:, j], 0))
        return x

    def fit(self, df: pd.DataFrame) -> "Preprocessor":
        drop = set(CATEGORICAL) | set(CONSTANT_FEATURES)
        if self.feature_set == "header":
            drop |= set(CONTENT_FEATURES)
        self.num_cols = [c for c in FEATURES if c not in drop]
        self.cat_values = {c: sorted(df[c].unique().tolist()) for c in CATEGORICAL}
        x = self._numeric_frame(df)
        self.min_ = x.min(axis=0)
        span = x.max(axis=0) - self.min_
        self.span_ = np.where(span > 0, span, 1.0)
        self.feature_names = list(self.num_cols) + [
            f"{c}={v}" for c in CATEGORICAL for v in self.cat_values[c]
        ]
        return self

    @property
    def n_features(self) -> int:
        return len(self.feature_names)

    def transform(self, df: pd.DataFrame) -> np.ndarray:
        x = (self._numeric_frame(df) - self.min_) / self.span_
        x = np.clip(x, 0.0, 1.0)  # testdagi o'quv diapazonidan tashqari qiymatlar
        blocks = [x]
        for c in CATEGORICAL:
            values = self.cat_values[c]
            index = {v: i for i, v in enumerate(values)}
            onehot = np.zeros((len(df), len(values)), dtype="float64")
            codes = df[c].map(index).to_numpy(dtype="float64")
            known = ~np.isnan(codes)  # o'quvda uchramagan qiymat -> nol vektor
            onehot[np.nonzero(known)[0], codes[known].astype(int)] = 1.0
            blocks.append(onehot)
        return np.hstack(blocks).astype("float32")

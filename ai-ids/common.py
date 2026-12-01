"""Shared helpers so every experiment uses exactly the same train/test split."""
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

NORMAL = "Normal"


def load_split(path="data/clean.parquet", test_size=0.3, seed=42):
    """Same split as 02_train_models.py (same data, same seed -> same rows)."""
    df = pd.read_parquet(path)
    y = df.pop("Label").to_numpy()
    return train_test_split(df, y, test_size=test_size, stratify=y, random_state=seed)


def drop_correlated(X: pd.DataFrame, threshold=0.98):
    sample = X.sample(min(len(X), 200_000), random_state=42)
    corr = sample.corr().abs()
    upper = corr.where(np.triu(np.ones(corr.shape), k=1).astype(bool))
    return [c for c in upper.columns if (upper[c] > threshold).any()]


def soft_class_weights(y):
    classes, counts = np.unique(y, return_counts=True)
    w = np.sqrt(len(y) / (len(classes) * counts))
    lookup = dict(zip(classes, w))
    return np.array([lookup[v] for v in y], dtype=np.float32)


def make_autoencoder(n):
    """Autoencoder: n -> 64 -> 32 -> 12 -> 32 -> 64 -> n neurons."""
    from torch import nn

    class Autoencoder(nn.Module):
        def __init__(self):
            super().__init__()
            self.encoder = nn.Sequential(nn.Linear(n, 64), nn.ReLU(), nn.Linear(64, 32),
                                         nn.ReLU(), nn.Linear(32, 12))
            self.decoder = nn.Sequential(nn.Linear(12, 32), nn.ReLU(), nn.Linear(32, 64),
                                         nn.ReLU(), nn.Linear(64, n))

        def forward(self, x):
            return self.decoder(self.encoder(x))

    return Autoencoder()


def log_transform(X):
    """Network numbers range from 0 to billions; log makes them comparable."""
    X = np.asarray(X, dtype=np.float64)
    return np.sign(X) * np.log1p(np.abs(X))

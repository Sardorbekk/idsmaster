"""Neyron tarmoq arxitekturalari (Keras)."""
import keras
from keras import layers


def build_dnn(n_features: int, n_classes: int = 5) -> keras.Model:
    """To'liq bog'langan chuqur tarmoq: 256-128-64 neyron."""
    inp = keras.Input(shape=(n_features,), name="flow_features")
    x = inp
    for units, rate in ((256, 0.3), (128, 0.3)):
        x = layers.Dense(units, use_bias=False)(x)
        x = layers.BatchNormalization()(x)
        x = layers.Activation("relu")(x)
        x = layers.Dropout(rate)(x)
    x = layers.Dense(64, activation="relu")(x)
    x = layers.Dropout(0.2)(x)
    out = layers.Dense(n_classes, activation="softmax", name="class_proba")(x)
    return keras.Model(inp, out, name="dnn")


def build_cnn(n_features: int, n_classes: int = 5) -> keras.Model:
    """Bir o'lchovli svyortkali tarmoq: belgilar vektori ketma-ketlik sifatida."""
    inp = keras.Input(shape=(n_features,), name="flow_features")
    x = layers.Reshape((n_features, 1))(inp)
    x = layers.Conv1D(32, 3, padding="same", activation="relu")(x)
    x = layers.Conv1D(32, 3, padding="same", activation="relu")(x)
    x = layers.MaxPooling1D(2)(x)
    x = layers.Conv1D(64, 3, padding="same", activation="relu")(x)
    x = layers.MaxPooling1D(2)(x)
    x = layers.GlobalMaxPooling1D()(x)
    x = layers.Dense(64, activation="relu")(x)
    x = layers.Dropout(0.3)(x)
    out = layers.Dense(n_classes, activation="softmax", name="class_proba")(x)
    return keras.Model(inp, out, name="cnn1d")


def build_cnn_lstm(n_features: int, n_classes: int = 5) -> keras.Model:
    """Gibrid CNN-LSTM: svyortka lokal belgilarni ajratadi, LSTM ularni umumlashtiradi."""
    inp = keras.Input(shape=(n_features,), name="flow_features")
    x = layers.Reshape((n_features, 1))(inp)
    x = layers.Conv1D(32, 3, padding="same", activation="relu")(x)
    x = layers.MaxPooling1D(2)(x)
    x = layers.Conv1D(64, 3, padding="same", activation="relu")(x)
    x = layers.MaxPooling1D(2)(x)
    x = layers.LSTM(64)(x)
    x = layers.Dropout(0.3)(x)
    out = layers.Dense(n_classes, activation="softmax", name="class_proba")(x)
    return keras.Model(inp, out, name="cnn_lstm")


def build_autoencoder(n_features: int, bottleneck: int = 16) -> keras.Model:
    """Simmetrik avtoenkoder: d-64-32-16-32-64-d. Faqat normal trafikda o'qitiladi."""
    inp = keras.Input(shape=(n_features,), name="flow_features")
    x = layers.Dense(64, activation="relu")(inp)
    x = layers.Dense(32, activation="relu")(x)
    z = layers.Dense(bottleneck, activation="relu", name="bottleneck")(x)
    x = layers.Dense(32, activation="relu")(z)
    x = layers.Dense(64, activation="relu")(x)
    out = layers.Dense(n_features, activation="sigmoid", name="reconstruction")(x)
    return keras.Model(inp, out, name="autoencoder")


BUILDERS = {"dnn": build_dnn, "cnn": build_cnn, "cnn_lstm": build_cnn_lstm}

# 3.7-jadval: o'qitish parametrlari
TRAIN_CONFIG = {
    "dnn": {"batch": 256, "epochs": 40, "patience": 5},
    "cnn": {"batch": 256, "epochs": 30, "patience": 4},
    "cnn_lstm": {"batch": 512, "epochs": 30, "patience": 4},
    "autoencoder": {"batch": 256, "epochs": 100, "patience": 6, "lr_patience": 3},
}

"""Configurable train-only preprocessors for Phase C Step 4 ablation experiments."""

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.impute import MissingIndicator, SimpleImputer
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import FunctionTransformer, OneHotEncoder, StandardScaler

from experiments.zeek_generalization.historical_windows import (
    HISTORICAL_WINDOW_BOOL_COLS,
    HISTORICAL_WINDOW_BOUNDED_COLS,
    HISTORICAL_WINDOW_SKEWED_COLS,
)
from ml.zeek.preprocessing import (
    BOOL_COLS,
    BOUNDED_NUMERIC_COLS,
    CATEGORICAL_COLS,
    NULLABLE_BOOL_COLS,
    SKEWED_NUMERIC_COLS,
    _bool_to_float,
    _nullable_bool_to_ternary_str,
    _safe_log1p_preserve_nan,
    _to_float_array,
)


def _to_str_cat(X: np.ndarray | pd.DataFrame) -> np.ndarray:
    arr = np.asarray(X, dtype=object)
    out = np.empty(arr.shape, dtype=object)
    it = np.nditer(arr, flags=["multi_index", "refs_ok"])
    for item in it:
        val = item.item()
        out[it.multi_index] = "missing" if (val is None or pd.isna(val)) else str(val)
    return out


def _clip_zscores(X: np.ndarray) -> np.ndarray:
    return np.clip(np.asarray(X, dtype=np.float64), -5.0, 5.0)


def build_ablation_preprocessor(
    *,
    include_host_windows: bool,
    port_mode: str = "all",  # "all" | "no_raw_dst_port" | "no_ports"
    clean_ae_scaling: bool = False,
    scale_numerics: bool = False,
) -> tuple[ColumnTransformer, list[str]]:
    """Build train-only preprocessor for flow/window + port ablations + AE scaling fixes."""
    if port_mode not in {"all", "no_raw_dst_port", "no_ports"}:
        raise ValueError(f"Unknown port_mode: {port_mode!r}")

    cat_cols = list(CATEGORICAL_COLS)
    bounded_cols = list(BOUNDED_NUMERIC_COLS)
    skewed_cols = list(SKEWED_NUMERIC_COLS)
    bool_cols = list(BOOL_COLS)
    null_bool_cols = list(NULLABLE_BOOL_COLS)

    if port_mode in {"no_raw_dst_port", "no_ports"}:
        bounded_cols = [c for c in bounded_cols if c != "dst_port"]
    if port_mode == "no_ports":
        cat_cols = [c for c in cat_cols if c not in {"dst_port_bucket", "orig_port_bucket"}]

    # For clean AE scaling, treat ip_proto as categorical (prevents ICMP=58 numeric explosion)
    str_cat_cols: list[str] = list(cat_cols)
    int_cat_cols: list[str] = []
    if clean_ae_scaling and "ip_proto" in bounded_cols:
        bounded_cols = [c for c in bounded_cols if c != "ip_proto"]
        int_cat_cols = ["ip_proto"]

    if include_host_windows:
        skewed_cols = skewed_cols + list(HISTORICAL_WINDOW_SKEWED_COLS)
        bounded_cols = bounded_cols + list(HISTORICAL_WINDOW_BOUNDED_COLS)
        bool_cols = bool_cols + list(HISTORICAL_WINDOW_BOOL_COLS)

    def _num_branch(is_skewed: bool) -> Pipeline | FeatureUnion:
        pre_step = (
            "log1p" if is_skewed else "to_float",
            FunctionTransformer(
                _safe_log1p_preserve_nan if is_skewed else _to_float_array,
                validate=False,
                feature_names_out="one-to-one",
            ),
        )
        if clean_ae_scaling:
            # Scale ONLY imputed continuous values (clipped [-5, 5]); keep missing indicators unscaled 0/1!
            val_steps: list[tuple[str, object]] = [
                pre_step,
                ("impute", SimpleImputer(strategy="median", add_indicator=False, keep_empty_features=True)),
                ("scale", StandardScaler()),
                ("clip", FunctionTransformer(_clip_zscores, validate=False, feature_names_out="one-to-one")),
            ]
            ind_steps: list[tuple[str, object]] = [
                ("to_float", FunctionTransformer(_to_float_array, validate=False, feature_names_out="one-to-one")),
                ("ind", MissingIndicator(features="missing-only", error_on_new=False)),
            ]
            return FeatureUnion(
                transformer_list=[
                    ("vals", Pipeline(steps=val_steps)),
                    ("miss", Pipeline(steps=ind_steps)),
                ]
            )

        steps: list[tuple[str, object]] = [
            pre_step,
            ("impute", SimpleImputer(strategy="median", add_indicator=True, keep_empty_features=True)),
        ]
        if scale_numerics:
            steps.append(("scale", StandardScaler()))
        return Pipeline(steps=steps)

    transformers: list[tuple[str, object, list[str]]] = [
        (
            "categoricals",
            Pipeline(
                steps=[
                    ("impute", SimpleImputer(strategy="constant", fill_value="unknown")),
                    ("ohe", OneHotEncoder(handle_unknown="ignore", sparse_output=False)),
                ]
            ),
            str_cat_cols,
        ),
        (
            "nullable_booleans",
            Pipeline(
                steps=[
                    (
                        "ternary",
                        FunctionTransformer(
                            _nullable_bool_to_ternary_str,
                            validate=False,
                            feature_names_out="one-to-one",
                        ),
                    ),
                    (
                        "ohe",
                        OneHotEncoder(
                            categories=[["true", "false", "missing"]] * len(null_bool_cols),
                            handle_unknown="ignore",
                            sparse_output=False,
                        ),
                    ),
                ]
            ),
            null_bool_cols,
        ),
        (
            "booleans",
            FunctionTransformer(_bool_to_float, validate=False, feature_names_out="one-to-one"),
            bool_cols,
        ),
        ("skewed_numerics", _num_branch(True), skewed_cols),
        ("bounded_numerics", _num_branch(False), bounded_cols),
    ]

    if int_cat_cols:
        transformers.append(
            (
                "int_categoricals",
                Pipeline(
                    steps=[
                        ("to_str", FunctionTransformer(_to_str_cat, validate=False, feature_names_out="one-to-one")),
                        ("ohe", OneHotEncoder(handle_unknown="ignore", sparse_output=False)),
                    ]
                ),
                int_cat_cols,
            )
        )

    used_cols = str_cat_cols + null_bool_cols + bool_cols + skewed_cols + bounded_cols + int_cat_cols
    ct = ColumnTransformer(transformers=transformers, remainder="drop", sparse_threshold=0.0)
    return ct, used_cols

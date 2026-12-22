"""Shared feature module (contract section 7). Used by ml/, detection/ and eval/."""

from features.lexical import FEATURE_NAMES, FEATURE_SPEC_VERSION, lexical_features, lexical_vector

__all__ = ["FEATURE_NAMES", "FEATURE_SPEC_VERSION", "lexical_features", "lexical_vector"]

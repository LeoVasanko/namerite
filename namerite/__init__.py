"""Namerite recursive DNS resolver."""

import warnings
from importlib.metadata import version

from cryptography.utils import CryptographyDeprecationWarning

warnings.filterwarnings(
    "ignore",
    message="DSA is deprecated and support will be removed in a future release.",
    category=CryptographyDeprecationWarning,
    module="dns.dnssecalgs.dsa",
)

__version__ = version("namerite")

__all__ = ["__version__"]

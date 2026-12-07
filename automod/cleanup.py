"""Compatibility alias for shared message cleanup."""
import sys
from protection.common import cleanup
sys.modules[__name__] = cleanup

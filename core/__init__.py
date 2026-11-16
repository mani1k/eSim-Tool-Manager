"""Core service layer for the eSim Automated Tool Manager.

The package is deliberately framework free: nothing here imports Flask, so the
same services power the HTTP dashboard, the CLI and the test-suite.
"""

__all__ = ["__version__"]

__version__ = "1.0.0"

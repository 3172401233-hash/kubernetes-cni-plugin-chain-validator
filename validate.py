#!/usr/bin/env python3
"""Root entry point for the CNI plugin-chain validator."""

from cni_chain.acceptance import main


if __name__ == "__main__":
    raise SystemExit(main())

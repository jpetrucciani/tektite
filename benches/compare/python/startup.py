#!/usr/bin/env python3
import sys

acc = sum(i * i for i in range(1, 11))
sys.exit(acc % 256)

"""Display a verified Day-0 plan and collect exact operator confirmation."""
import os
import sys


def okay(plan):
    print(plan, flush=True)
    print("Type Okay to continue: ", end="", flush=True)
    # Read only this answer. Buffered input could consume a later, separately
    # authorized step's answer when a caller supplies stdin through a pipe.
    return all(os.read(sys.stdin.fileno(), 1) == bytes([expected]) for expected in b"Okay\n")


if __name__ == "__main__":
    sys.exit(0 if len(sys.argv) == 2 and okay(sys.argv[1]) else 1)

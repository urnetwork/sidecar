#!/usr/bin/env python3
"""Order admission to each heavy pool without owning any build slots."""
import fcntl
import os
from pathlib import Path
import sys
import time


def await_turn(ticket, parent):
    """The calling shell keeps descriptor 9 open only until it reserves a slot."""
    queue = ticket.parent
    with (queue / "registration").open("a") as gate:
        fcntl.flock(gate, fcntl.LOCK_EX)
        # A visible ticket is already locked. The kernel releases it if the
        # caller dies, even when no cleanup handler runs.
        fcntl.flock(9, fcntl.LOCK_EX)
        earlier = list(queue.glob("waiting.*"))
        ticket.rename(queue / ("waiting." + ticket.name))

    # Check all predecessors. Cancellation of an intermediate request must
    # not let its successors pass a live, older request.
    for path in earlier:
        try:
            predecessor = path.open("rb")
        except FileNotFoundError:
            continue
        with predecessor:
            while os.getppid() == parent:
                try:
                    fcntl.flock(predecessor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    time.sleep(1)
            else:
                sys.exit(1)


if __name__ == "__main__":
    await_turn(Path(sys.argv[1]), int(sys.argv[2]))

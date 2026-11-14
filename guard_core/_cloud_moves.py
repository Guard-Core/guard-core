class _CloudMoves:
    """How many times an app moved onto another cloud manager, in this process. A
    check that holds the manager of its app looks again when this changed."""

    count = 0


CLOUD_MOVES = _CloudMoves()

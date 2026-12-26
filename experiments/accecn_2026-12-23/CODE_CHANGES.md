Before any arm was recorded or scored (December 23, 2026, 12:00 PM): scratch files moved to the fast disk, one capture at a time, and training split from scoring so it can run earlier. Rules, draws, settings and thresholds are the same. First version in v1/.

Before any model was trained and before any arm was scored (12:07 PM): the row lookup np.isin on text keys was replaced by the pandas lookup, because it compared 1,000,000 keys one by one (about 67 minutes). Same answer on a test of 20,000 keys. Rules, draws, settings and thresholds are the same. Second version in v2/.

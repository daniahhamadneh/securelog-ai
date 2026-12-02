# ADR 0001: Isolation Forest as the unsupervised detector
Status: Accepted
Context: Attacks are rare and new patterns appear; labeled data is scarce in real life.
Decision: Train Isolation Forest on the first 7 days (mostly normal), tune the threshold once on days 8-10, test once on days 11-14.
Consequences: Catches unseen patterns, but also flags unusual benign behavior (forgotten passwords), so precision is lower than recall.

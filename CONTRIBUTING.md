# Contributing

**Never put a sysdiagnose, a report, a log line or a screenshot of one into an issue or pull request.** They are full of personal data,
and what is posted here cannot be taken back.

To report a false alarm, give only:
- the iOS version and the result (for example REVIEW)
- the name of the process that was flagged, if it belongs to Apple
- the counts from the CPU row, such as "12 of 340 samples"

Changes need tests with invented data: `python3 -m unittest discover tests`.

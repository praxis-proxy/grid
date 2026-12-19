# Changelog

## [Unreleased]

### Changed

- The gateway skips chat prefix processing when all candidates share one
  backend cluster and the replica has no prefix history. New clusters start
  learning from subsequent requests. The affinity decision counter now
  excludes requests with only one eligible candidate.

Feature: Cached decision records are content-addressed and queried as such

  Each decision record is stored under the SHA-256 of its body. The
  `trust audit decisions` verbs read only records whose body still matches
  that address, so a record edited on disk drops out of every query and a
  causal chain through it is refused.

  The fixture records are fully determined, so their addresses are literal:
  plan-a is 876009545a6e65fe898f8a7ef875286747b22450da2184874ada23fde13b50e4, plan-b (caused by plan-a) is d0a2f17a0d358215d17cf1891788054f3b05196e337135ece338a7f64f0db4dc, and plan-c (caused by
  plan-b) is 999ea20686cc59d8b1b640b7e2d275b60f8161fd756e4da4bec30881889fc692.

  Background:
    Given an isolated mvm home
    And a scratch working directory
    And cached decision records where plan-a caused plan-b and plan-b caused plan-c

  Scenario: decisions list shows every cached record
    When I run mvmctl in the scratch directory with "trust audit decisions list --json"
    Then the command exits with code 0
    And the output contains "876009545a6e65fe898f8a7ef875286747b22450da2184874ada23fde13b50e4"
    And the output contains "d0a2f17a0d358215d17cf1891788054f3b05196e337135ece338a7f64f0db4dc"
    And the output contains "999ea20686cc59d8b1b640b7e2d275b60f8161fd756e4da4bec30881889fc692"

  Scenario: decisions list refuses a cache holding an unparseable record
    Given an unparseable decision record is cached
    When I run mvmctl in the scratch directory with "trust audit decisions list"
    Then the command exits with code 1
    And the error output contains "parsing decision record"

  Scenario: decisions show prints one record by its address
    When I run mvmctl in the scratch directory with "trust audit decisions show d0a2f17a0d358215d17cf1891788054f3b05196e337135ece338a7f64f0db4dc --json"
    Then the command exits with code 0
    And the output contains '"plan_id": "plan-b"'
    And the output contains "grant ceiling satisfied"

  Scenario: decisions show refuses a record edited on disk
    Given the cached decision record "d0a2f17a0d358215d17cf1891788054f3b05196e337135ece338a7f64f0db4dc" is rewritten
    When I run mvmctl in the scratch directory with "trust audit decisions show d0a2f17a0d358215d17cf1891788054f3b05196e337135ece338a7f64f0db4dc"
    Then the command exits with code 1
    And the error output contains "corrupted decision record: id mismatch"

  Scenario: decisions export writes every record as TIBET tokens
    When I run mvmctl in the scratch directory with "trust audit decisions export --format tibet -o decisions.tibet.json"
    Then the command exits with code 0
    And the scratch directory contains file "decisions.tibet.json"

  Scenario: decisions export refuses a cache holding an unparseable record
    Given an unparseable decision record is cached
    When I run mvmctl in the scratch directory with "trust audit decisions export"
    Then the command exits with code 1
    And the error output contains "listing decisions for tenant 'local'"

  Scenario: decisions trace walks back to the earliest cause
    When I run mvmctl in the scratch directory with "trust audit decisions trace 999ea20686cc59d8b1b640b7e2d275b60f8161fd756e4da4bec30881889fc692 --verbose"
    Then the command exits with code 0
    And the output contains "3 decision record(s) for chain trace in tenant 'local'"

  Scenario: decisions trace refuses a chain through a record edited on disk
    Given the cached decision record "d0a2f17a0d358215d17cf1891788054f3b05196e337135ece338a7f64f0db4dc" is rewritten
    When I run mvmctl in the scratch directory with "trust audit decisions trace 999ea20686cc59d8b1b640b7e2d275b60f8161fd756e4da4bec30881889fc692"
    Then the command exits with code 1
    And the error output contains "missing decision record d0a2f17a0d358215d17cf1891788054f3b05196e337135ece338a7f64f0db4dc"

  Scenario: decisions impact finds what a decision caused
    When I run mvmctl in the scratch directory with "trust audit decisions impact 876009545a6e65fe898f8a7ef875286747b22450da2184874ada23fde13b50e4 --verbose"
    Then the command exits with code 0
    And the output contains "3 decision record(s) for impact analysis in tenant 'local'"
    And the output contains "plan-c"

  Scenario: decisions impact refuses an unknown decision
    When I run mvmctl in the scratch directory with "trust audit decisions impact sha256:abababababababababababababababababababababababababababababababab"
    Then the command exits with code 1
    And the error output contains "analyzing impact of decision"

  Scenario: decisions similar finds records of the same category
    When I run mvmctl in the scratch directory with "trust audit decisions similar 876009545a6e65fe898f8a7ef875286747b22450da2184874ada23fde13b50e4 --json"
    Then the command exits with code 0

  Scenario: decisions similar refuses an unknown seed decision
    When I run mvmctl in the scratch directory with "trust audit decisions similar sha256:abababababababababababababababababababababababababababababababab"
    Then the command exits with code 1
    And the error output contains "seed decision 'sha256:abababababababababababababababababababababababababababababababab' not found for tenant 'local'"

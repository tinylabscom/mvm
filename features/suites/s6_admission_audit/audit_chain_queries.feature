Feature: Audit chain queries read only a chain that verifies

  `sessions`, `show`, `timeline` and `usage` present the chain-signed log as
  fact, so each refuses a chain whose signed lines no longer verify. `tail`
  prints raw chain lines, `prune` previews before it deletes evidence, and
  `posture` reports the host's mitigations and fails when one is missing.

  Background:
    Given an isolated mvm home
    And a scratch working directory
    And a sealed audit fixture for session "bdd-query"

  Scenario: sessions lists the sealed session
    When I run mvmctl in the scratch directory with "trust audit sessions --json"
    Then the command exits with code 0
    And the output contains '"plan_id": "bdd-query"'
    And the output contains '"intact": true'

  Scenario: sessions refuses a chain whose signed line was altered
    When the audit chain is tampered
    And I run mvmctl in the scratch directory with "trust audit sessions"
    Then the command exits with code 1
    And the error output contains "the audit chain for tenant 'local' does not verify"

  Scenario: show prints a session's entries
    When I run mvmctl in the scratch directory with "trust audit show bdd-query --json"
    Then the command exits with code 0
    And the output contains "plan.admitted"
    And the output contains "session.sealed"

  Scenario: show refuses a session the chain does not hold
    When I run mvmctl in the scratch directory with "trust audit show no-such-session"
    Then the command exits with code 1
    And the error output contains 'no session matches "no-such-session"'

  Scenario: timeline follows a workload through the chain
    When I run mvmctl in the scratch directory with "trust audit timeline vm-test --json"
    Then the command exits with code 0
    And the output contains "bdd-query"

  Scenario: timeline refuses a chain whose signed line was altered
    When the audit chain is tampered
    And I run mvmctl in the scratch directory with "trust audit timeline vm-test"
    Then the command exits with code 1
    And the error output contains "the audit chain for tenant 'local' does not verify"

  Scenario: usage aggregates a chain with no AI egress
    When I run mvmctl in the scratch directory with "trust audit usage --json"
    Then the command exits with code 0

  Scenario: usage refuses a chain whose signed line was altered
    When the audit chain is tampered
    And I run mvmctl in the scratch directory with "trust audit usage"
    Then the command exits with code 1
    And the error output contains "does not verify"

  Scenario: tail prints the newest chain lines
    When I run mvmctl in the scratch directory with "trust audit tail --chain -n 50"
    Then the command exits with code 0
    And the output contains "session.sealed"

  Scenario: tail says so when a tenant has no chain
    When I run mvmctl in the scratch directory with "trust audit tail --chain --tenant nobody --verbose"
    Then the command exits with code 0
    And the output contains "No audit chain found for tenant 'nobody'"

  Scenario: tail refuses a chain file it cannot open
    Given an unreadable audit chain for tenant "sealed-off"
    When I run mvmctl in the scratch directory with "trust audit tail --chain --tenant sealed-off"
    Then the command exits with code 1
    And the error output contains "opening "
    And the error output contains "audit/sealed-off.jsonl"

  Scenario: prune without --ack only reports what it would remove
    When I run mvmctl in the scratch directory with "trust audit prune --through 1 --verbose"
    Then the command exits with code 0
    And the output contains "Nothing to prune for tenant 'local'"

  Scenario: prune refuses a tenant that is not one path component
    When I run mvmctl in the scratch directory with "trust audit prune --through 1 --tenant ../outside"
    Then the command exits with code 1
    And the error output contains "invalid prune tenant component"

  Scenario: posture reports the host signer and a verifying chain
    When I run mvmctl in the scratch directory with "trust audit posture --json"
    Then the command exits with code 0
    And the output contains '"detail": "verified '
    And the output contains '"name": "audit_chain"'

  Scenario: posture fails when a mitigation is missing
    When the audit chain is tampered
    And I run mvmctl in the scratch directory with "trust audit posture --json"
    Then the command exits with code 1
    And the output contains '"status": "fail"'
    And the error output contains "posture check(s) failed"

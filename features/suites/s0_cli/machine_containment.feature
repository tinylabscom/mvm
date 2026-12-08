Feature: Machine containment and checkpoint lineage

  Containment works by machine name from the ledger and the audit chain, and a
  typo mints no ledger entry. A checkpoint's lineage is verified against the
  host-signed audit chain, so a record rewritten after capture is refused even
  when its own digest was recomputed to match.

  Background:
    Given an isolated mvm home
    And a scratch working directory

  Scenario: quarantining a machine this host never launched is refused
    When I run mvmctl in the scratch directory with "machine quarantine ghost --reason suspected-compromise"
    Then the command exits with code 1
    And the error output contains 'no machine named "ghost" has been launched on this host'

  Scenario: a launched machine is quarantined and later replaced
    Given an isolated mvm home at its canonical path
    And a machine "suspect" this host has launched
    When I run mvmctl in the scratch directory with "machine quarantine suspect --reason suspected-compromise"
    Then the command exits with code 0
    And the output contains "quarantined suspect: it will not launch again until replaced"
    When I run mvmctl in the scratch directory with "policy coordinator --json"
    Then the command exits with code 0
    And the output contains '"pid"'
    When I run mvmctl in the scratch directory with "machine replace suspect"
    Then the command exits with code 0
    And the output contains "2"
    When I run mvmctl in the scratch directory with "trust audit verify"
    Then the command exits with code 0
    And the output contains "VERIFIED chain"

  Scenario: a checkpoint anchored in the signed audit chain verifies
    Given a checkpoint "ckpt-bdd" anchored in the host audit chain
    When I run mvmctl in the scratch directory with "machine checkpoint verify ckpt-bdd"
    Then the command exits with code 0
    When I run mvmctl in the scratch directory with "machine checkpoint verify ckpt-bdd --json"
    Then the command exits with code 0
    And the output contains '"verified": true'
    And the output contains '"id": "ckpt-bdd"'

  Scenario: a checkpoint record edited after capture is refused
    Given a checkpoint "ckpt-bdd" anchored in the host audit chain
    And the checkpoint "ckpt-bdd" record names another machine without a new digest
    When I run mvmctl in the scratch directory with "machine checkpoint verify ckpt-bdd"
    Then the command exits with code 1
    And the error output contains "checkpoint ckpt-bdd lineage verification failed"

  Scenario: a checkpoint record forged with a matching digest is caught by the signed chain
    Given a checkpoint "ckpt-bdd" anchored in the host audit chain
    And the checkpoint "ckpt-bdd" record is replaced by a self-consistent forgery
    When I run mvmctl in the scratch directory with "machine checkpoint verify ckpt-bdd --json"
    Then the command exits with code 1
    And the output contains '"verified": false'
    And the output contains "does not match the signed audit chain"

  Scenario: a checkpoint that was never recorded is refused
    When I run mvmctl in the scratch directory with "machine checkpoint verify ckpt-absent"
    Then the command exits with code 1
    And the error output contains "checkpoint ckpt-absent lineage verification failed"

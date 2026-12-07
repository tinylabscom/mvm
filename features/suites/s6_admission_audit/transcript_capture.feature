Feature: Forensic transcript captures are armed, sealed and reconciled under a bound plan

  `transcript arm` opens a bounded capture, `disarm` seals it against the
  admitted plan of the VM it names, `list` shows what is held, and
  `reconcile` settles a sealed capture's retention. A capture with no
  admitted plan, or one that does not exist, is refused.

  Background:
    Given an isolated mvm home
    And a scratch working directory

  Scenario: arm opens a capture that list then shows
    When I run mvmctl in the scratch directory with "trust audit transcript arm bdd-vm --max-duration 60"
    Then the command exits with code 0
    When I run mvmctl in the scratch directory with "trust audit transcript list --tenant local"
    Then the command exits with code 0
    And the output contains "tenant=local vm=bdd-vm session=- chunks=0 bytes=0"

  Scenario: arm refuses a capture with no time bound
    When I run mvmctl in the scratch directory with "trust audit transcript arm bdd-vm --max-duration 0"
    Then the command exits with code 1
    And the error output contains "protected capture duration must be between 1 and 3600 seconds"

  Scenario: disarm seals a capture against its VM's admitted plan
    Given a sealed transcript anchored to the host audit chain
    And the admitted plan for transcript VM "bdd-vm" is persisted
    When I run mvmctl in the scratch directory with "trust audit transcript disarm bdd-transcript"
    Then the command exits with code 0
    # Disarming an already-anchored capture must not add a second seal, or
    # export would refuse it.
    When I run mvmctl in the scratch directory with "trust audit transcript export bdd-transcript"
    Then the command exits with code 0
    And the output contains "authenticated transcript evidence"

  Scenario: disarm refuses a capture whose VM has no admitted plan
    Given a sealed transcript anchored to the host audit chain
    When I run mvmctl in the scratch directory with "trust audit transcript disarm bdd-transcript"
    Then the command exits with code 1
    And the error output contains "reading the admitted plan for transcript VM 'bdd-vm'"

  Scenario: reconcile leaves a capture sealed without a retention policy in place
    Given a sealed transcript anchored to the host audit chain
    When I run mvmctl in the scratch directory with "trust audit transcript reconcile bdd-transcript"
    Then the command exits with code 0
    And the output contains "LegacyIneligible"

  Scenario: reconcile refuses a capture that does not exist
    When I run mvmctl in the scratch directory with "trust audit transcript reconcile no-such-capture"
    Then the command exits with code 1
    And the error output contains "no such capture no-such-capture"

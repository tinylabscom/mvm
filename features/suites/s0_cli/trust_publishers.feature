Feature: Bundle publisher trust store

  A bundle's publisher key is never trusted from the bundle itself. An operator
  enrols the raw Ed25519 public key out of band, and the store names it by a
  key id derived from the key's own bytes.

  Background:
    Given an isolated mvm home
    And a scratch working directory

  Scenario: an enrolled publisher key is listed, then removed
    Given the raw public key of Ed25519 seed 7 in "publisher.pub" in the scratch directory
    When I run mvmctl in the scratch directory with "trust list"
    Then the command exits with code 0
    And the output contains "(no trusted publishers)"
    When I run mvmctl in the scratch directory with "trust add publisher.pub"
    Then the command exits with code 0
    And the output contains "Trusted key_id fe812c12f3ab4ce6ac5db69ac352f906"
    When I run mvmctl in the scratch directory with "trust list --json"
    Then the command exits with code 0
    And the output contains "fe812c12f3ab4ce6ac5db69ac352f906"
    When I run mvmctl in the scratch directory with "trust remove fe812c12f3ab4ce6ac5db69ac352f906"
    Then the command exits with code 0
    And the output contains "Removed key_id fe812c12f3ab4ce6ac5db69ac352f906"
    When I run mvmctl in the scratch directory with "trust list"
    Then the command exits with code 0
    And the output contains "(no trusted publishers)"

  Scenario: enrolling the same publisher twice needs an explicit overwrite
    Given the raw public key of Ed25519 seed 7 in "publisher.pub" in the scratch directory
    When I run mvmctl in the scratch directory with "trust add publisher.pub"
    Then the command exits with code 0
    When I run mvmctl in the scratch directory with "trust add publisher.pub"
    Then the command exits with code 1
    And the error output contains "trust store already has an entry for key_id fe812c12f3ab4ce6ac5db69ac352f906; pass --force to overwrite"
    When I run mvmctl in the scratch directory with "trust add publisher.pub --force"
    Then the command exits with code 0
    And the output contains "Trusted key_id fe812c12f3ab4ce6ac5db69ac352f906"

  Scenario: a key file of the wrong length is not enrolled
    Given a 5 byte file "short.pub" in the scratch directory
    When I run mvmctl in the scratch directory with "trust add short.pub"
    Then the command exits with code 1
    And the error output contains "is 5 bytes; expected exactly 32 (raw Ed25519)"
    When I run mvmctl in the scratch directory with "trust list"
    Then the command exits with code 0
    And the output contains "(no trusted publishers)"

  Scenario: 32 bytes that are not an Ed25519 point are not enrolled
    Given a 32 byte file "forged.pub" that is not an Ed25519 point in the scratch directory
    When I run mvmctl in the scratch directory with "trust add forged.pub"
    Then the command exits with code 1
    And the error output contains "do not decode as a valid Ed25519 verifying key"

  Scenario: removing a publisher that was never enrolled is refused
    When I run mvmctl in the scratch directory with "trust remove 00000000000000000000000000000000"
    Then the command exits with code 1
    And the error output contains "no trusted entry for key_id 00000000000000000000000000000000"

  Scenario: a malformed key id cannot name a file in the store
    When I run mvmctl in the scratch directory with "trust remove ../../etc/passwd"
    Then the command exits with code 1
    And the error output contains "is malformed (expected 32 lowercase hex characters)"

  Scenario: a trust store that cannot be created is reported, not listed as empty
    Given the trust store directory is a dangling link
    When I run mvmctl in the scratch directory with "trust list"
    Then the command exits with code 1
    And the error output contains "File exists"

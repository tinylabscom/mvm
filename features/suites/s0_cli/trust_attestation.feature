Feature: Host attestation reports

  A report binds this host's identity key and a fresh nonce under an Ed25519
  signature. Verification trusts a key the operator named, never the key the
  report carries.

  Background:
    Given an isolated mvm home
    And a scratch working directory

  Scenario: an exported report verifies against the host's own identity
    When I run mvmctl in the scratch directory with "trust attest export --output report.json"
    Then the command exits with code 0
    And the error output contains "wrote attestation report to report.json"
    And the scratch directory contains file "report.json"
    When I run mvmctl in the scratch directory with "trust attest verify report.json"
    Then the command exits with code 0
    And the output contains "OK  signer_id=attest:"
    And the output contains "trusted_by=self"

  Scenario: an exported report prints to stdout when no file is named
    When I run mvmctl in the scratch directory with "trust attest export"
    Then the command exits with code 0
    And the output contains "signer_id"

  Scenario: a report cannot be written into a directory that does not exist
    When I run mvmctl in the scratch directory with "trust attest export --output missing/report.json"
    Then the command exits with code 1
    And the error output contains "writing report to missing/report.json"

  Scenario: a report whose nonce was altered after signing is refused
    When I run mvmctl in the scratch directory with "trust attest export --output report.json"
    Then the command exits with code 0
    Given the attestation report "report.json" in the scratch directory carries a forged nonce
    When I run mvmctl in the scratch directory with "trust attest verify report.json"
    Then the command exits with code 1
    And the error output contains "verify: attestation signature failed"

  Scenario: a report is refused under a public key that did not sign it
    Given the raw public key of Ed25519 seed 3 in "other.pub" in the scratch directory
    When I run mvmctl in the scratch directory with "trust attest export --output report.json"
    Then the command exits with code 0
    When I run mvmctl in the scratch directory with "trust attest verify report.json --trust other.pub"
    Then the command exits with code 1
    And the error output contains "verify: attestation signature failed"
    And the error output does not contain "OK"

  Scenario: a report that is not JSON is refused without echoing its contents
    Given a file "report.json" in the scratch directory containing "private-payload-marker"
    When I run mvmctl in the scratch directory with "trust attest verify report.json --trust-self"
    Then the command exits with code 1
    And the error output contains "invalid JSON attestation report at line 1"
    And the error output does not contain "private-payload-marker"

  Scenario: the host identity is reported
    When I run mvmctl in the scratch directory with "trust attest status"
    Then the command exits with code 0
    And the output contains "identity.pubkey_hex"

  Scenario: an identity secret readable by other users is refused
    When I run mvmctl in the scratch directory with "trust attest status"
    Then the command exits with code 0
    Given the host attestation identity secret is readable by other users
    When I run mvmctl in the scratch directory with "trust attest status"
    Then the command exits with code 1
    And the error output contains "has mode 0644; expected 0600"

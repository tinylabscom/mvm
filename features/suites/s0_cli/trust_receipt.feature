Feature: Signed run receipts

  A run receipt carries an Ed25519 signature over its payload. Verification
  checks the key the operator trusts, then the signature, and an edit to the
  payload after signing does not verify.

  Background:
    Given an isolated mvm home
    And a scratch working directory

  Scenario: a receipt signed by the trusted key verifies
    Given the raw public key of Ed25519 seed 5 in "host.pub" in the scratch directory
    And a run receipt "receipt.json" signed by Ed25519 seed 5 with exit code 0 in the scratch directory
    When I run mvmctl in the scratch directory with "trust receipt verify receipt.json --pubkey host.pub"
    Then the command exits with code 0
    And the output contains "OK receipt=receipt-bdd signer_id=host:bdd exit_code=0"

  Scenario: a receipt whose outcome was edited after signing is refused
    Given the raw public key of Ed25519 seed 5 in "host.pub" in the scratch directory
    And a run receipt "receipt.json" signed by Ed25519 seed 5 with exit code 0 in the scratch directory
    And the run receipt "receipt.json" in the scratch directory is rewritten to exit code 1
    When I run mvmctl in the scratch directory with "trust receipt verify receipt.json --pubkey host.pub"
    Then the command exits with code 1
    And the error output contains "receipt signature verification failed"

  Scenario: a receipt signed by another key is refused before its signature is checked
    Given the raw public key of Ed25519 seed 6 in "other.pub" in the scratch directory
    And a run receipt "receipt.json" signed by Ed25519 seed 5 with exit code 0 in the scratch directory
    When I run mvmctl in the scratch directory with "trust receipt verify receipt.json --pubkey other.pub"
    Then the command exits with code 1
    And the error output contains "receipt was signed by public key"

  Scenario: a trusted key file of the wrong length is refused
    Given a 7 byte file "host.pub" in the scratch directory
    And a run receipt "receipt.json" signed by Ed25519 seed 5 with exit code 0 in the scratch directory
    When I run mvmctl in the scratch directory with "trust receipt verify receipt.json --pubkey host.pub"
    Then the command exits with code 1
    And the error output contains "must contain exactly 32 bytes"

  Scenario: a file that is not a receipt is refused
    Given a file "receipt.json" in the scratch directory containing "{}"
    When I run mvmctl in the scratch directory with "trust receipt verify receipt.json"
    Then the command exits with code 1
    And the error output contains "parsing receipt receipt.json"

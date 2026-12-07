Feature: Merkle roots, inclusion proofs and consistency proofs over the audit chain

  `publish-root` signs a Merkle root over the tenant's chain under the host
  key, `prove` builds an inclusion proof over exactly the entries that root
  signed, and `verify-inclusion` checks the proof against the signed root and
  a trusted key. `prove-consistency` and `verify-consistency` show that a later
  signed root extends an earlier one. Every `mvmctl` call appends its own
  entries to the chain, so each root covers more lines than the last.

  Background:
    Given an isolated mvm home
    And a scratch working directory
    And a workload plan "bdd-merkle" was admitted in the audit chain

  Scenario: a published root, a proof against it and its verification
    When I run mvmctl in the scratch directory with "trust audit publish-root --verbose"
    Then the command exits with code 0
    And the output contains "published Merkle root for tenant 'local'"
    When I run mvmctl in the scratch directory with "trust audit prove bdd-merkle --json"
    Then the command exits with code 0
    And the output contains '"leaf_index": 0'
    When the "proof" field of the JSON output is saved to "proof.json"
    And I run mvmctl in the scratch directory with "trust audit verify-inclusion --proof proof.json --verbose"
    Then the command exits with code 0
    And the output contains "verified: entry at index 0 of 2 is in the host-signed log"

  Scenario: publish-root refuses a chain whose signed line was altered
    When the audit chain is tampered
    And I run mvmctl in the scratch directory with "trust audit publish-root"
    Then the command exits with code 1
    And the error output contains "publishing Merkle root for tenant 'local'"

  Scenario: prove refuses a chain altered after its root was published
    When I run mvmctl in the scratch directory with "trust audit publish-root"
    Then the command exits with code 0
    When the audit chain is tampered
    And I run mvmctl in the scratch directory with "trust audit prove bdd-merkle"
    Then the command exits with code 1
    And the error output contains "reading the verified audit chain for tenant 'local'"

  Scenario: prove refuses a line index past the end of the chain
    When I run mvmctl in the scratch directory with "trust audit prove 999"
    Then the command exits with code 1
    And the error output contains "line index 999 out of range"

  Scenario: prove refuses a selector that names no line
    When I run mvmctl in the scratch directory with "trust audit prove no-such-plan"
    Then the command exits with code 1
    And the error output contains "selector 'no-such-plan' matched no audit line in the chain"

  Scenario: prove refuses an entry the published root does not cover
    When I run mvmctl in the scratch directory with "trust audit publish-root"
    Then the command exits with code 0
    Given a workload plan "bdd-late" was admitted in the audit chain
    When I run mvmctl in the scratch directory with "trust audit prove bdd-late"
    Then the command exits with code 1
    And the error output contains "is newer than the published root"

  Scenario: verify-inclusion refuses a signed root whose signed fields were altered
    When I run mvmctl in the scratch directory with "trust audit publish-root"
    Then the command exits with code 0
    When I run mvmctl in the scratch directory with "trust audit prove bdd-merkle --json"
    Then the command exits with code 0
    When the "proof" field of the JSON output is saved to "proof.json"
    And the isolated home file "audit/local.root.json" is copied to "root.json"
    And the text "local" in "root.json" is replaced with "lokal"
    And I run mvmctl in the scratch directory with "trust audit verify-inclusion --proof proof.json --root root.json --tenant lokal"
    Then the command exits with code 1
    And the error output contains "signed-root verification failed"

  Scenario: verify-inclusion refuses a root checked against another key
    Given an unrelated public key in "other.pub"
    When I run mvmctl in the scratch directory with "trust audit publish-root"
    Then the command exits with code 0
    When I run mvmctl in the scratch directory with "trust audit prove bdd-merkle --json"
    Then the command exits with code 0
    When the "proof" field of the JSON output is saved to "proof.json"
    And I run mvmctl in the scratch directory with "trust audit verify-inclusion --proof proof.json --pubkey other.pub"
    Then the command exits with code 1
    And the error output contains "signed-root verification failed"

  Scenario: verify-inclusion refuses a proof moved to another leaf
    When I run mvmctl in the scratch directory with "trust audit publish-root"
    Then the command exits with code 0
    When I run mvmctl in the scratch directory with "trust audit prove bdd-merkle --json"
    Then the command exits with code 0
    When the "proof" field of the JSON output is saved to "proof.json"
    And the text '"leaf_index":0' in "proof.json" is replaced with '"leaf_index":1'
    And I run mvmctl in the scratch directory with "trust audit verify-inclusion --proof proof.json"
    Then the command exits with code 1
    And the error output contains "inclusion-proof verification failed"

  Scenario: verify-inclusion refuses a proof for an entry the root never signed
    When I run mvmctl in the scratch directory with "trust audit publish-root"
    Then the command exits with code 0
    When an inclusion proof for the newest audit entry is saved to "proof.json"
    And I run mvmctl in the scratch directory with "trust audit verify-inclusion --proof proof.json"
    Then the command exits with code 1
    And the error output contains "root binding failed"

  Scenario: verify-inclusion refuses another tenant's root
    When I run mvmctl in the scratch directory with "trust audit publish-root"
    Then the command exits with code 0
    When I run mvmctl in the scratch directory with "trust audit prove bdd-merkle --json"
    Then the command exits with code 0
    When the "proof" field of the JSON output is saved to "proof.json"
    And the isolated home file "audit/local.root.json" is copied to "root.json"
    And I run mvmctl in the scratch directory with "trust audit verify-inclusion --proof proof.json --root root.json --tenant acme"
    Then the command exits with code 1
    And the error output contains "tenant binding failed"

  Scenario: verify-inclusion refuses a missing proof file
    When I run mvmctl in the scratch directory with "trust audit verify-inclusion --proof absent.json"
    Then the command exits with code 1
    And the error output contains "reading inclusion proof absent.json"

  Scenario: a later root is proved and verified to extend an earlier one
    When I run mvmctl in the scratch directory with "trust audit publish-root"
    Then the command exits with code 0
    When the isolated home file "audit/local.root.json" is copied to "old.json"
    And I run mvmctl in the scratch directory with "trust audit publish-root"
    Then the command exits with code 0
    When the isolated home file "audit/local.root.json" is copied to "new.json"
    And I run mvmctl in the scratch directory with "trust audit prove-consistency --old-root old.json --new-root new.json"
    Then the command exits with code 0
    And the output contains '"old_size": 2,'
    And the output contains '"new_size": 4,'
    When the output is saved to "consistency.json"
    # Exit status is the only witness: the verb skips the startup that applies
    # --verbose, so its success line is never printed.
    And I run mvmctl in the scratch directory with "trust audit verify-consistency --proof consistency.json --old-root old.json --new-root new.json"
    Then the command exits with code 0

  Scenario: prove-consistency refuses a candidate root whose signed fields were altered
    When I run mvmctl in the scratch directory with "trust audit publish-root"
    Then the command exits with code 0
    When the isolated home file "audit/local.root.json" is copied to "old.json"
    And I run mvmctl in the scratch directory with "trust audit publish-root"
    Then the command exits with code 0
    When the isolated home file "audit/local.root.json" is copied to "new.json"
    And the text "local" in "new.json" is replaced with "lokal"
    And I run mvmctl in the scratch directory with "trust audit prove-consistency --old-root old.json --new-root new.json"
    Then the command exits with code 1
    And the error output contains "signature did not verify"

  Scenario: verify-consistency refuses roots checked against another key
    Given an unrelated public key in "other.pub"
    When I run mvmctl in the scratch directory with "trust audit publish-root"
    Then the command exits with code 0
    When the isolated home file "audit/local.root.json" is copied to "old.json"
    And I run mvmctl in the scratch directory with "trust audit publish-root"
    Then the command exits with code 0
    When the isolated home file "audit/local.root.json" is copied to "new.json"
    And I run mvmctl in the scratch directory with "trust audit prove-consistency --old-root old.json --new-root new.json"
    Then the command exits with code 0
    When the output is saved to "consistency.json"
    And I run mvmctl in the scratch directory with "trust audit verify-consistency --proof consistency.json --old-root old.json --new-root new.json --pubkey other.pub"
    Then the command exits with code 1
    And the error output contains "old signed-root verification failed: recorded signer public key does not match verifying key"

  Scenario: verify-consistency refuses a proof presented with its roots swapped
    When I run mvmctl in the scratch directory with "trust audit publish-root"
    Then the command exits with code 0
    When the isolated home file "audit/local.root.json" is copied to "old.json"
    And I run mvmctl in the scratch directory with "trust audit publish-root"
    Then the command exits with code 0
    When the isolated home file "audit/local.root.json" is copied to "new.json"
    And I run mvmctl in the scratch directory with "trust audit prove-consistency --old-root old.json --new-root new.json"
    Then the command exits with code 0
    When the output is saved to "consistency.json"
    And I run mvmctl in the scratch directory with "trust audit verify-consistency --proof consistency.json --old-root new.json --new-root old.json"
    Then the command exits with code 1
    And the error output contains "consistency proof does not bind to the signed roots: old_size"

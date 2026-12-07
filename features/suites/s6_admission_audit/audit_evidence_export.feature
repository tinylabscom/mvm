Feature: Audit evidence leaves the host in forms an outside auditor can check

  `receipts export` writes signed ExecutionReceipts, or a `.mvmev` archive an
  auditor verifies offline with `receipts verify`; `provenance export` renders
  the chain as PROV-O Turtle; `verify-cert` checks a signed destruction
  certificate. Each refuses input it cannot vouch for.

  Background:
    Given an isolated mvm home
    And a scratch working directory
    And a workload plan "bdd-evidence" was admitted in the audit chain

  Scenario: a full-chain evidence archive verifies offline
    When I run mvmctl in the scratch directory with "trust audit receipts export --archive evidence.mvmev --full-chain"
    Then the command exits with code 0
    And the scratch directory contains file "evidence.mvmev"
    When I run mvmctl in the scratch directory with "trust audit receipts verify evidence.mvmev --json"
    Then the command exits with code 0
    And the output contains '"exit_code": 0'
    And the output contains '"result": "derived"'

  Scenario: receipts export refuses a chain whose signed line was altered
    When the audit chain is tampered
    And I run mvmctl in the scratch directory with "trust audit receipts export --json"
    Then the command exits with code 1
    And the error output contains "exporting receipts for tenant 'local'"

  Scenario: receipts verify reports an archive whose chain lines were altered
    When I run mvmctl in the scratch directory with "trust audit receipts export --archive evidence.mvmev --full-chain"
    Then the command exits with code 0
    When the text "bdd-evidence" in "evidence.mvmev" is replaced with "bdd-evidencf"
    And I run mvmctl in the scratch directory with "trust audit receipts verify evidence.mvmev"
    Then the command exits with code 1
    And the error output contains "integrity     FAILED"

  Scenario: receipts verify refuses a file that is not an archive
    When I run mvmctl in the scratch directory with "trust audit receipts verify absent.mvmev"
    Then the command exits with code 1
    And the error output contains "reading archive absent.mvmev"

  Scenario: the chain exports as PROV-O Turtle
    When I run mvmctl in the scratch directory with "trust audit provenance export -o provenance.ttl"
    Then the command exits with code 0
    And the scratch directory contains file "provenance.ttl"

  Scenario: provenance export refuses a tenant with no chain
    When I run mvmctl in the scratch directory with "trust audit provenance export --tenant nobody"
    Then the command exits with code 1
    And the error output contains "opening chain-signed audit log"

  Scenario: a signed destruction certificate verifies
    Given a signed destruction certificate for "build-runner" in "cert.json"
    When I run mvmctl in the scratch directory with "trust audit verify-cert cert.json"
    Then the command exits with code 0
    And the error output contains "1 certificate(s) verified"
    And the error output contains "acme/build-runner: 3 file(s), 4096 byte(s) wiped"

  Scenario: verify-cert refuses a certificate altered after signing
    Given a signed destruction certificate for "build-runner" in "cert.json"
    When the text '"files_wiped":3' in "cert.json" is replaced with '"files_wiped":4'
    And I run mvmctl in the scratch directory with "trust audit verify-cert cert.json"
    Then the command exits with code 1
    And the error output contains "verifying certificate 1 (acme/build-runner)"
    And the error output contains "signature invalid for this receipt + pubkey"

  Scenario: verify-cert refuses a certificate pinned to another host key
    Given a signed destruction certificate for "build-runner" in "cert.json"
    And an unrelated public key in "other.pub"
    When I run mvmctl in the scratch directory with "trust audit verify-cert cert.json --pubkey other.pub"
    Then the command exits with code 1
    And the error output contains "does not match expected"

  Scenario: verify-cert refuses a certificate the audit chain does not record
    Given a signed destruction certificate for "build-runner" in "cert.json"
    When the isolated home file "audit/local.jsonl" is copied to "chain.jsonl"
    And I run mvmctl in the scratch directory with "trust audit verify-cert cert.json --chain chain.jsonl"
    Then the command exits with code 1
    And the error output contains "[chain ✗ MISSING ENTRY]"
    And the error output contains "chain cross-reference failed"

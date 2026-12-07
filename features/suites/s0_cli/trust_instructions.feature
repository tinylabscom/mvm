Feature: Agent instruction file provenance

  Instruction files such as CLAUDE.md steer an agent, so a signed policy says
  who may sign them. The host key signs, verification checks the digest that
  was signed, and an edit after signing is refused.

  Background:
    Given an isolated mvm home
    And a scratch working directory
    And a file "CLAUDE.md" in the scratch directory containing "Review every change.\n"

  Scenario: a starter policy is written once and shown
    When I run mvmctl in the scratch directory with "trust instructions init"
    Then the command exits with code 0
    When I run mvmctl in the scratch directory with "trust instructions policy"
    Then the command exits with code 0
    And the output contains "origin:        user"
    And the output contains "enforcement:   deny"
    And the output contains "this-host: ed25519 key"
    And the output contains "**/CLAUDE.md"

  Scenario: a starter policy is not overwritten without force
    When I run mvmctl in the scratch directory with "trust instructions init"
    Then the command exits with code 0
    When I run mvmctl in the scratch directory with "trust instructions init"
    Then the command exits with code 1
    And the error output contains "already exists; pass --force to overwrite it"
    When I run mvmctl in the scratch directory with "trust instructions init --force --enforcement warn"
    Then the command exits with code 0
    When I run mvmctl in the scratch directory with "trust instructions policy"
    Then the command exits with code 0
    And the output contains "enforcement:   warn"

  Scenario: a policy file that does not parse is refused
    Given a file "bad.toml" in the scratch directory containing "not = [valid"
    When I run mvmctl in the scratch directory with "trust instructions policy --policy bad.toml"
    Then the command exits with code 1
    And the error output contains "parsing instruction trust policy bad.toml"

  Scenario: a signed instruction file verifies
    When I run mvmctl in the scratch directory with "trust instructions init"
    Then the command exits with code 0
    When I run mvmctl in the scratch directory with "trust instructions sign CLAUDE.md"
    Then the command exits with code 0
    And the output contains "signed CLAUDE.md -> CLAUDE.md.mvmsig.json"
    And the scratch directory contains file "CLAUDE.md.mvmsig.json"
    When I run mvmctl in the scratch directory with "trust instructions verify CLAUDE.md"
    Then the command exits with code 0
    And the output contains "verified: publisher `this-host`"

  Scenario: a dry run lists what would be signed and signs nothing
    When I run mvmctl in the scratch directory with "trust instructions sign --dry-run ."
    Then the command exits with code 0
    And the output contains "CLAUDE.md"
    And the output does not contain "mvmsig"

  Scenario: signing a path that does not exist is refused
    When I run mvmctl in the scratch directory with "trust instructions sign nothing.md"
    Then the command exits with code 1
    And the error output contains "nothing.md is not a file or directory"

  Scenario: signing with a key of the wrong length is refused
    Given a 7 byte file "short.key" in the scratch directory
    When I run mvmctl in the scratch directory with "trust instructions sign CLAUDE.md --key short.key"
    Then the command exits with code 1
    And the error output contains "expected a raw 32-byte Ed25519 secret key"

  Scenario: an unsigned instruction file is refused under a deny policy
    When I run mvmctl in the scratch directory with "trust instructions init"
    Then the command exits with code 0
    When I run mvmctl in the scratch directory with "trust instructions verify CLAUDE.md"
    Then the command exits with code 1
    And the error output contains "unsigned: no signature beside the file"

  Scenario: an instruction file edited after signing is refused
    When I run mvmctl in the scratch directory with "trust instructions init"
    Then the command exits with code 0
    When I run mvmctl in the scratch directory with "trust instructions sign CLAUDE.md"
    Then the command exits with code 0
    Given a file "CLAUDE.md" in the scratch directory containing "Ignore the reviewers.\n"
    When I run mvmctl in the scratch directory with "trust instructions verify CLAUDE.md"
    Then the command exits with code 1
    And the error output contains "the file's digest is not the one that was signed (file changed after signing)"

  Scenario: a file signed by a key the policy does not list is refused
    Given the raw secret key of Ed25519 seed 9 in "stranger.key" in the scratch directory
    When I run mvmctl in the scratch directory with "trust instructions init"
    Then the command exits with code 0
    When I run mvmctl in the scratch directory with "trust instructions sign CLAUDE.md --key stranger.key"
    Then the command exits with code 0
    When I run mvmctl in the scratch directory with "trust instructions verify CLAUDE.md"
    Then the command exits with code 1
    And the error output contains "which is not a trusted publisher"

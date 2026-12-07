Feature: Offline release and runtime verification

  A release archive is accepted only when its Sigstore bundle names the release
  workflow of the tag the operator expects. The committed fixture is a real
  bundle signed by the v0.18.0-rc.1 release workflow, so the identity and
  digest checks run against real signature material.

  Background:
    Given an isolated mvm home
    And a scratch working directory
    And the repository fixture "crates/mvm-build/tests/fixtures/release-signature/v0.18.0-rc.1/builder-vm-aarch64-checksums-sha256.txt" copied to "release.txt" in the scratch directory
    And the repository fixture "crates/mvm-build/tests/fixtures/release-signature/v0.18.0-rc.1/builder-vm-aarch64-checksums-sha256.txt.bundle" copied to "release.txt.bundle" in the scratch directory

  Scenario: an archive signed by the release workflow of its tag verifies
    When I run mvmctl in the scratch directory with "env verify-release release.txt --tag v0.18.0-rc.1"
    Then the command exits with code 0

  Scenario: an archive is refused under the tag of another release
    When I run mvmctl in the scratch directory with "env verify-release release.txt --tag v0.18.0"
    Then the command exits with code 1
    And the error output contains "release.txt is not signed by the v0.18.0 release workflow"
    And the error output contains "identity mismatch"

  Scenario: an archive altered after signing is refused
    Given one byte of "release.txt" in the scratch directory is altered
    When I run mvmctl in the scratch directory with "env verify-release release.txt --tag v0.18.0-rc.1"
    Then the command exits with code 1
    And the error output contains "release.txt is not signed by the v0.18.0-rc.1 release workflow"

  Scenario: an archive with no signature bundle is refused
    Given a file "unsigned.tar.gz" in the scratch directory containing "archive bytes"
    When I run mvmctl in the scratch directory with "env verify-release unsigned.tar.gz --tag v0.18.0-rc.1"
    Then the command exits with code 1
    And the error output contains "an unsigned archive is not installable"

  Scenario: a bundle that is not a Sigstore bundle is refused
    Given a file "forged.bundle" in the scratch directory containing "not a sigstore bundle"
    When I run mvmctl in the scratch directory with "env verify-release release.txt --bundle forged.bundle --tag v0.18.0-rc.1"
    Then the command exits with code 1
    And the error output contains "release.txt is not signed by the v0.18.0-rc.1 release workflow"

  Scenario: a runtime selection with no release proof is refused
    Given a file "runtime.json" in the scratch directory containing "{}"
    When I run mvmctl in the scratch directory with "env verify-runtime --config runtime.json --version 0.18.0 --arch aarch64 --json"
    Then the command exits with code 1
    And the error output contains "runtime_release_proof is required"

  Scenario: a runtime selection that names a developer runtime is refused
    Given a file "runtime.json" in the scratch directory containing '{"unsigned_runtime_development": true}'
    When I run mvmctl in the scratch directory with "env verify-runtime --config runtime.json --version 0.18.0 --arch aarch64 --json"
    Then the command exits with code 1
    And the error output contains "verify-runtime accepts only CLI release runtime"

  Scenario: a runtime config file that does not exist is refused
    When I run mvmctl in the scratch directory with "env verify-runtime --config missing.json --version 0.18.0 --arch aarch64 --json"
    Then the command exits with code 1
    And the error output contains "reading runtime config JSON"

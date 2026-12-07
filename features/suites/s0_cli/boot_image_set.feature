Feature: Boot image cache and image set verification

  The boot image cache is read off disk and compared with the image set this
  build locks. Verification and the revocation list are offline checks against
  signed inputs.

  Background:
    Given an isolated mvm home
    And a scratch working directory

  Scenario: an empty cache is reported with nothing to compare
    When I run mvmctl in the scratch directory with "image boot status"
    Then the command exits with code 0
    And the output contains "Boot image cache:"
    And the output contains "(unrecorded)"
    When I run mvmctl in the scratch directory with "image boot check"
    Then the command exits with code 0
    And the output contains "the cache records no image tag, so there is nothing to compare"

  Scenario: a cached image recording this build's locked tag is current
    Given the cached dev boot image records the image set tag this build locks
    When I run mvmctl in the scratch directory with "image boot check"
    Then the command exits with code 0
    And the output contains "matches this build's lock"
    When I run mvmctl in the scratch directory with "image boot status --json"
    Then the command exits with code 0
    And the output contains '"source": "fetched"'

  Scenario: a cached image behind the locked tag fails the check
    Given the cached dev boot image records the image set tag "image-set/v0.0.1"
    When I run mvmctl in the scratch directory with "image boot check"
    Then the command exits with code 1
    And the error output contains "boot image image-set/v0.0.1 is behind locked image set"
    And the error output contains "run `mvmctl image boot update`"
    When I run mvmctl in the scratch directory with "image boot check --json"
    Then the command exits with code 1
    And the output contains '"status": "behind"'

  Scenario: the cache report refuses an unknown option
    When I run mvmctl in the scratch directory with "image boot status --no-such-option"
    Then the command exits with code 2
    And the error output contains "unexpected argument '--no-such-option'"

  Scenario: an image set whose inputs are missing is not verified
    When I run mvmctl in the scratch directory with "image boot verify --manifest missing.json --bundle missing.bundle --artifacts ."
    Then the command exits with code 1
    And the error output contains "cannot read image set manifest missing.json"

  Scenario: an image set with an unsigned manifest is not verified
    Given a file "manifest.json" in the scratch directory containing "{}"
    And a file "manifest.bundle" in the scratch directory containing "not a sigstore bundle"
    When I run mvmctl in the scratch directory with "image boot verify --manifest manifest.json --bundle manifest.bundle --artifacts ."
    Then the command exits with code 1
    And the error output contains "image set refused at the manifest-digest stage"
    And the error output contains "is not the locked"

  Scenario: an image set verification needs an artifact directory
    Given a file "manifest.json" in the scratch directory containing "{}"
    And a file "manifest.bundle" in the scratch directory containing "not a sigstore bundle"
    When I run mvmctl in the scratch directory with "image boot verify --manifest manifest.json --bundle manifest.bundle --artifacts manifest.json"
    Then the command exits with code 1
    And the error output contains "is not a directory"

  Scenario: a host with no applied revocation list is told how to apply one
    When I run mvmctl in the scratch directory with "image revocations status"
    Then the command exits with code 1
    And the error output contains "no image-set revocation list has been applied on this host"
    And the error output contains "mvmctl image revocations update"

  Scenario: a signed revocation list that has expired is refused and not applied
    Given the repository fixture "crates/mvm-core/tests/fixtures/image-set-revocations/revocation-list-v1/revocations.json" copied to "revocations.json" in the scratch directory
    And the repository fixture "crates/mvm-core/tests/fixtures/image-set-revocations/revocation-list-v1/revocations.json.bundle" copied to "revocations.json.bundle" in the scratch directory
    When I run mvmctl in the scratch directory with "image revocations update --document revocations.json --bundle revocations.json.bundle"
    Then the command exits with code 1
    And the error output contains "image-set revocation list expired at 2026-11-08T14:35:03Z"
    When I run mvmctl in the scratch directory with "image revocations status"
    Then the command exits with code 1
    And the error output contains "no image-set revocation list has been applied on this host"

  Scenario: a revocation list altered after signing is refused
    Given the repository fixture "crates/mvm-core/tests/fixtures/image-set-revocations/revocation-list-v1/revocations.json" copied to "revocations.json" in the scratch directory
    And the repository fixture "crates/mvm-core/tests/fixtures/image-set-revocations/revocation-list-v1/revocations.json.bundle" copied to "revocations.json.bundle" in the scratch directory
    And one byte of "revocations.json" in the scratch directory is altered
    When I run mvmctl in the scratch directory with "image revocations update --document revocations.json --bundle revocations.json.bundle"
    Then the command exits with code 1
    And the error output contains "image-set revocation list signature is invalid"
    And the error output contains "message digest in bundle does not match artifact hash"
    And the error output does not contain "expired at"

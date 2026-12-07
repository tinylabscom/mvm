Feature: Named dev networks

  A dev network is a named definition on disk: a bridge name and a subnet
  allocated from the next free slot. The verbs create, list, inspect and remove
  that definition and touch nothing else on the host.

  Background:
    Given an isolated mvm home
    And a scratch working directory

  Scenario: a created network is listed, inspected and removed
    When I run mvmctl in the scratch directory with "network list"
    Then the command exits with code 0
    When I run mvmctl in the scratch directory with "network create dev1"
    Then the command exits with code 0
    When I run mvmctl in the scratch directory with "network create dev2"
    Then the command exits with code 0
    When I run mvmctl in the scratch directory with "network list"
    Then the command exits with code 0
    And the output contains "br-mvm-dev1"
    And the output contains "172.16.1.0/24"
    And the output contains "172.16.2.0/24"
    When I run mvmctl in the scratch directory with "network inspect dev2 --json"
    Then the command exits with code 0
    And the output contains "br-mvm-dev2"
    And the output contains "172.16.2.1"
    When I run mvmctl in the scratch directory with "network remove dev1"
    Then the command exits with code 0
    When I run mvmctl in the scratch directory with "network list --json"
    Then the command exits with code 0
    And the output contains "dev2"
    And the output does not contain "dev1"

  Scenario: a network name cannot be created twice
    When I run mvmctl in the scratch directory with "network create dev1"
    Then the command exits with code 0
    When I run mvmctl in the scratch directory with "network create dev1"
    Then the command exits with code 1
    And the error output contains 'Network "dev1" already exists'

  Scenario: a network name with characters outside the allowed set is refused
    When I run mvmctl in the scratch directory with "network create Bad_Name"
    Then the command exits with code 1
    And the error output contains "network name ID must be lowercase alphanumeric + hyphens"
    When I run mvmctl in the scratch directory with "network list"
    Then the command exits with code 0
    And the output does not contain "Bad_Name"

  Scenario: inspecting a network that does not exist is refused
    When I run mvmctl in the scratch directory with "network inspect absent"
    Then the command exits with code 1
    And the error output contains 'Network "absent" not found'

  Scenario: removing a network that does not exist is refused
    When I run mvmctl in the scratch directory with "network remove absent"
    Then the command exits with code 1
    And the error output contains 'Network "absent" not found'

  Scenario: a networks directory that cannot be read is reported, not listed as empty
    Given a file "share/networks" in the isolated mvm home containing "not a directory"
    When I run mvmctl in the scratch directory with "network list"
    Then the command exits with code 1
    And the error output contains "Not a directory"

  Scenario: the default network cannot be removed
    When I run mvmctl in the scratch directory with "network create default"
    Then the command exits with code 0
    When I run mvmctl in the scratch directory with "network remove default"
    Then the command exits with code 1
    And the error output contains "Cannot remove the default network"

  @wip
  Scenario: a network name that climbs out of the networks directory is refused
    Given a file "state/victim.json" in the isolated mvm home containing "{}"
    When I run mvmctl in the scratch directory with "network inspect ../../state/victim"
    Then the command exits with code 1
    And the error output contains "network name"
    When I run mvmctl in the scratch directory with "network remove ../../state/victim"
    Then the command exits with code 1
    And the error output contains "network name"

  @wip
  Scenario: an explicit subnet is used, and one that is not a subnet is refused
    When I run mvmctl in the scratch directory with "network create dev1 --subnet 10.99.0.0/24"
    Then the command exits with code 0
    When I run mvmctl in the scratch directory with "network list"
    Then the command exits with code 0
    And the output contains "10.99.0.0/24"
    When I run mvmctl in the scratch directory with "network create dev2 --subnet nonsense"
    Then the command exits with code 1

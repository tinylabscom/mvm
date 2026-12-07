Feature: Authored policy profiles and groups

  Policy files are layered, resolved and compared offline. A layer that asks
  for more than a required group allows is cut back, and a malformed file is
  refused before any layer is applied.

  Background:
    Given an isolated mvm home
    And a scratch working directory
    And a file "github.toml" in the scratch directory containing "description = 'Read GitHub'\n[network]\nallow = ['api.github.com:443']\n"
    And a file "pypi.toml" in the scratch directory containing "description = 'Read PyPI'\n[network]\nallow = ['pypi.org:443']\n"

  Scenario: the effective policy is shown as TOML and as JSON
    When I run mvmctl in the scratch directory with "policy show ./github.toml"
    Then the command exits with code 0
    And the output contains "# layer: group ./github.toml (user)"
    And the output contains 'allow = ["api.github.com:443"]'
    When I run mvmctl in the scratch directory with "policy show ./github.toml --format json"
    Then the command exits with code 0
    And the output contains '"provenance"'
    And the output contains "network.allow.api.github.com:443"

  Scenario: showing a profile that does not exist is refused
    When I run mvmctl in the scratch directory with "policy show absent-profile"
    Then the command exits with code 1
    And the error output contains "no profile named `absent-profile`"

  Scenario: a profile resolves into the manifest a plan run accepts
    When I run mvmctl in the scratch directory with "policy resolve ./github.toml -o resolved.json"
    Then the command exits with code 0
    And the scratch directory contains file "resolved.json"
    When I run mvmctl in the scratch directory with "policy resolve ./github.toml"
    Then the command exits with code 0
    And the output contains '"resolved_from"'
    And the output contains "api.github.com:443"

  Scenario: resolving with no profile and no project manifest is refused
    When I run mvmctl in the scratch directory with "policy resolve"
    Then the command exits with code 1
    And the error output contains "no profile named and no mvm.toml in ."

  Scenario: a required offline group cuts back a layer that asks for network
    When I run mvmctl in the scratch directory with "policy show offline ./github.toml"
    Then the command exits with code 0
    And the output contains "block = true"
    And the output contains "is blocked by group `offline`"
    And the output does not contain "api.github.com"

  Scenario: two profiles are compared by what they allow
    When I run mvmctl in the scratch directory with "policy diff ./github.toml ./pypi.toml"
    Then the command exits with code 0
    And the output contains "- network.allow api.github.com:443"
    And the output contains "+ network.allow pypi.org:443"
    When I run mvmctl in the scratch directory with "policy diff ./github.toml ./github.toml"
    Then the command exits with code 0
    And the output contains "resolve to the same policy"

  Scenario: comparing against a profile that does not exist is refused
    When I run mvmctl in the scratch directory with "policy diff ./github.toml absent-profile"
    Then the command exits with code 1
    And the error output contains "no profile named `absent-profile`"

  Scenario: a valid group passes validation and a warning fails it under strict
    When I run mvmctl in the scratch directory with "policy validate ./github.toml"
    Then the command exits with code 0
    When I run mvmctl in the scratch directory with "policy validate offline ./github.toml"
    Then the command exits with code 0
    And the output contains "is blocked by group `offline`"
    When I run mvmctl in the scratch directory with "policy validate offline ./github.toml --strict"
    Then the command exits with code 1
    And the error output contains "policy has 1 warning(s) and --strict refuses them"

  Scenario: a group file that does not parse is refused
    Given a file "broken.toml" in the scratch directory containing "not = ["
    When I run mvmctl in the scratch directory with "policy validate broken.toml"
    Then the command exits with code 1
    And the error output contains "broken.toml: group broken.toml (TOML)"

  Scenario: a group that allows something that is not a host is refused
    Given a file "badnet.toml" in the scratch directory containing "description = 'x'\n[network]\nallow = ['not a hostport']\n"
    When I run mvmctl in the scratch directory with "policy validate badnet.toml"
    Then the command exits with code 1
    And the error output contains '`network.allow`: "not a hostport"'

  Scenario: the built-in and user groups are listed
    Given a file "config/policy/groups/mine.toml" in the isolated mvm home containing "description = 'My group'\n[network]\nallow = ['x.example.com:443']\n"
    When I run mvmctl in the scratch directory with "policy groups"
    Then the command exits with code 0
    And the output contains "offline"
    And the output contains "built-in"
    And the output contains "mine"
    When I run mvmctl in the scratch directory with "policy groups --json"
    Then the command exits with code 0
    And the output contains '"required": true'

  Scenario: a user group file that does not parse stops the listing
    Given a file "config/policy/groups/broken.toml" in the isolated mvm home containing "not = ["
    When I run mvmctl in the scratch directory with "policy groups"
    Then the command exits with code 1
    And the error output contains "broken.toml"
    And the error output contains "TOML parse error"

  Scenario: activating a project directory that does not exist is refused
    When I run mvmctl in the scratch directory with "policy activate no-such-project"
    Then the command exits with code 1
    And the error output contains "canonicalizing project no-such-project"

  Scenario: observing a policy coordinator that is not running is refused
    When I run mvmctl in the scratch directory with "policy coordinator"
    Then the command exits with code 1
    And the error output contains "connecting to coordinator socket"
    When I run mvmctl in the scratch directory with "policy coordinator --json"
    Then the command exits with code 1
    And the error output contains "connecting to coordinator socket"

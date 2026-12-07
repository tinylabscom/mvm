Feature: Local secret store

  A stored secret is write-only from the CLI: its presence can be checked and
  its name listed, and no verb prints the value.

  Background:
    Given an isolated mvm home
    And a scratch working directory

  Scenario: a stored secret is reported present and listed without its value
    When I run mvmctl in the scratch directory with "secret ls"
    Then the command exits with code 0
    When I run mvmctl in the scratch directory with "secret put API_KEY --value hunter2-never-printed"
    Then the command exits with code 0
    When I run mvmctl in the scratch directory with "secret get API_KEY"
    Then the command exits with code 0
    And the output contains "Secret 'API_KEY' is set for tenant 'local'."
    And the output does not contain "hunter2-never-printed"
    When I run mvmctl in the scratch directory with "secret ls"
    Then the command exits with code 0
    And the output contains "API_KEY"
    And the output does not contain "hunter2-never-printed"

  Scenario: a secret read from a file is stored under its tenant
    Given a file "token.txt" in the scratch directory containing "file-sourced-value"
    When I run mvmctl in the scratch directory with "secret put DEPLOY_TOKEN --value-file token.txt --tenant acme"
    Then the command exits with code 0
    When I run mvmctl in the scratch directory with "secret get DEPLOY_TOKEN --tenant acme"
    Then the command exits with code 0
    And the output contains "Secret 'DEPLOY_TOKEN' is set for tenant 'acme'."
    When I run mvmctl in the scratch directory with "secret get DEPLOY_TOKEN"
    Then the command exits with code 1
    And the error output contains "secret 'DEPLOY_TOKEN' is not set for tenant 'local'"

  Scenario: a secret that was never stored is reported missing
    When I run mvmctl in the scratch directory with "secret get API_KEY"
    Then the command exits with code 1
    And the error output contains "secret 'API_KEY' is not set for tenant 'local'"

  Scenario: a secret name that could escape the store is refused
    When I run mvmctl in the scratch directory with "secret put ../escape --value x"
    Then the command exits with code 1
    And the error output contains "identifier contains unsafe character"
    When I run mvmctl in the scratch directory with "secret ls"
    Then the command exits with code 0
    And the output does not contain "escape"

  Scenario: a value file that does not exist stores nothing
    When I run mvmctl in the scratch directory with "secret put API_KEY --value-file missing.txt"
    Then the command exits with code 1
    And the error output contains "reading secret value from missing.txt"
    When I run mvmctl in the scratch directory with "secret get API_KEY"
    Then the command exits with code 1
    And the error output contains "secret 'API_KEY' is not set"

  Scenario: a tenant name that could escape the store is refused
    When I run mvmctl in the scratch directory with "secret ls --tenant ../other"
    Then the command exits with code 1
    And the error output contains "Invalid tenant_id for secret lookup"
    And the error output contains "identifier contains unsafe character '.'"

  Scenario: two value sources at once are refused
    Given a file "token.txt" in the scratch directory containing "x"
    When I run mvmctl in the scratch directory with "secret put API_KEY --value x --value-file token.txt"
    Then the command exits with code 2
    And the error output contains "cannot be used with"

  Scenario: the provider catalog lists the built-in service providers
    When I run mvmctl in the scratch directory with "secret providers"
    Then the command exits with code 0
    And the output contains "anthropic"
    And the output contains "api.anthropic.com"
    When I run mvmctl in the scratch directory with "secret providers --search github"
    Then the command exits with code 0
    And the output contains "api.github.com"
    And the output does not contain "anthropic"

  Scenario: the provider catalog refuses an unknown option
    When I run mvmctl in the scratch directory with "secret providers --no-such-option"
    Then the command exits with code 2
    And the error output contains "unexpected argument '--no-such-option'"

  Scenario: consent for a secret with no egress binding is refused
    Given a file "token.txt" in the scratch directory containing "x"
    When I run mvmctl in the scratch directory with "secret put API_KEY --value-file token.txt"
    Then the command exits with code 0
    When I run mvmctl in the scratch directory with "secret login API_KEY --no-browser"
    Then the command exits with code 1
    And the error output contains "has no egress binding"

  Scenario: consent for a secret that does not exist is refused
    When I run mvmctl in the scratch directory with "secret login absent --no-browser"
    Then the command exits with code 1
    And the error output contains "does not exist in scope 'local'"

  Scenario: an OAuth consent that never arrives is refused and stores no token
    When I run mvmctl in the scratch directory with "secret set GH --provider github --oauth-authorization-url https://127.0.0.1:9/authorize --oauth-token-url https://127.0.0.1:9/token --oauth-client-id bdd-client --oauth-client-secret bdd-client-secret"
    Then the command exits with code 0
    When I run mvmctl in the scratch directory with "secret login GH --no-browser --timeout 1"
    Then the command exits with code 1
    And the error output contains "https://127.0.0.1:9/authorize?response_type=code&client_id=bdd-client"
    And the error output contains "did not complete: no consent arrived within 1s"

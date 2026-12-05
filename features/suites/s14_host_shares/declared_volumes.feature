Feature: Volumes declared in mvm.toml

  An image-backed `mvm.toml` declares persistent volumes as `NAME:/GUEST:SIZE`.
  `machine create` creates each one on the host as the encrypted managed volume
  `<machine>_<name>` and attaches it read-write. The volume outlives the machine:
  `machine rm` detaches it, the same machine created again gets the same volume
  back, and only `machine volume rm` deletes it.

  The hermetic scenarios stop short of a boot. A start with a detached declared
  volume is refused while it resolves volumes, before any kernel or image is
  read, so the direct-boot fixture reaches that refusal without a guest.

  Scenario: machine create creates and attaches the declared volume
    Given an isolated mvm home on encrypted backing storage
    And a project manifest for image "alpine" declaring volume "data:/data:16M"
    When I run mvmctl in the project directory with "machine create web --manifest mvm.toml"
    Then the command exits with code 0
    When I run mvmctl in the isolated mvm home with "machine volume catalog"
    Then the command exits with code 0
    And the output contains "web_data"
    And the output contains "block-16M"
    When I run mvmctl in the isolated mvm home with "machine volume ls web"
    Then the command exits with code 0
    And the output contains "/data"
    And the output contains "web_data"

  Scenario: a declared volume cannot change size
    Given an isolated mvm home on encrypted backing storage
    And a project manifest for image "alpine" declaring volume "data:/data:16M"
    When I run mvmctl in the project directory with "machine create web --manifest mvm.toml"
    Then the command exits with code 0
    When the project manifest declares volume "data:/data:32M" instead
    And I run mvmctl in the project directory with "machine create web --manifest mvm.toml --force"
    Then the command exits with code 1
    And the error output contains "web_data is 16 MiB but the manifest declares 32 MiB"
    And the error output contains "a declared volume cannot change size"

  Scenario: machine rm keeps the volume and a recreated machine reattaches it
    Given an isolated mvm home on encrypted backing storage
    And a project manifest for image "alpine" declaring volume "data:/data:16M"
    When I run mvmctl in the project directory with "machine create web --manifest mvm.toml"
    Then the command exits with code 0
    When I run mvmctl in the isolated mvm home with "machine rm web --yes"
    Then the command exits with code 0
    When I run mvmctl in the isolated mvm home with "machine volume catalog"
    Then the output contains "web_data"
    When I run mvmctl in the project directory with "machine create web --manifest mvm.toml"
    Then the command exits with code 0
    When I run mvmctl in the isolated mvm home with "machine volume ls web"
    Then the command exits with code 0
    And the output contains "web_data"

  Scenario: a detached declared volume refuses start
    Given an isolated mvm home on encrypted backing storage
    And a project manifest for image "alpine" declaring volume "data:/data:16M"
    When I run mvmctl in the project directory with "machine create web --manifest mvm.toml"
    Then the command exits with code 0
    When I run mvmctl in the isolated mvm home with "machine volume unmount web /data"
    Then the command exits with code 0
    When I attempt a direct start of machine "web" with backend "firecracker"
    Then the command exits with code 1
    And the error output contains "but it is not attached"
    And the error output contains "mvmctl machine start web --manifest"

  Scenario: a declared volume is deleted only once no machine declares it
    Given an isolated mvm home on encrypted backing storage
    And a project manifest for image "alpine" declaring volume "data:/data:16M"
    When I run mvmctl in the project directory with "machine create web --manifest mvm.toml"
    Then the command exits with code 0
    When I run mvmctl in the isolated mvm home with "machine volume rm web_data --yes"
    Then the command exits with code 1
    And the error output contains "declares it; remove the machine or the declaration first"
    When I run mvmctl in the isolated mvm home with "machine volume unmount web /data"
    Then the command exits with code 0
    When I run mvmctl in the isolated mvm home with "machine volume rm web_data --yes"
    Then the command exits with code 1
    And the error output contains "declares it; remove the machine or the declaration first"
    When I run mvmctl in the isolated mvm home with "machine rm web --yes"
    Then the command exits with code 0
    When I run mvmctl in the isolated mvm home with "machine volume rm web_data --yes"
    Then the command exits with code 0
    When I run mvmctl in the isolated mvm home with "machine volume catalog"
    Then the output contains "no managed local volumes"

  # Untagged by backend, like the machine journey: it runs on whichever backend
  # the host has. `nginx` because the guest has to stay up for `machine exec`;
  # one vCPU because HVF supports exactly one.
  @live @workload_kernel
  Scenario: guest data in a declared volume survives restart and machine rm
    Given an isolated mvm home on encrypted backing storage
    And the image "nginx" is prepared in the live home
    And a project manifest for image "nginx" declaring volume "data:/data:16M"
    When I run mvmctl in the project directory with "machine create bdd-declared --manifest mvm.toml"
    Then the command exits with code 0
    When I run mvmctl in an isolated live home with "machine start bdd-declared"
    Then the command exits with code 0
    When I execute shell command "printf declared-persisted > /data/marker && sync /data/marker" in machine "bdd-declared"
    Then the command exits with code 0
    When I run mvmctl in the isolated mvm home with "machine stop bdd-declared --yes"
    Then the command exits with code 0
    When I run mvmctl in an isolated live home with "machine start bdd-declared"
    Then the command exits with code 0
    When I execute shell command "cat /data/marker" in machine "bdd-declared"
    Then the command exits with code 0
    And the output contains "declared-persisted"
    When I run mvmctl in the isolated mvm home with "machine stop bdd-declared --yes"
    Then the command exits with code 0
    When I run mvmctl in the isolated mvm home with "machine rm bdd-declared --yes"
    Then the command exits with code 0
    When I run mvmctl in the project directory with "machine create bdd-declared --manifest mvm.toml"
    Then the command exits with code 0
    When I run mvmctl in an isolated live home with "machine start bdd-declared"
    Then the command exits with code 0
    When I execute shell command "cat /data/marker" in machine "bdd-declared"
    Then the command exits with code 0
    And the output contains "declared-persisted"
    When I run mvmctl in the isolated mvm home with "machine stop bdd-declared --yes"
    Then the command exits with code 0
    When I run mvmctl in the isolated mvm home with "machine rm bdd-declared --yes"
    Then the command exits with code 0
    When I run mvmctl in the isolated mvm home with "machine volume rm bdd-declared_data --yes"
    Then the command exits with code 0

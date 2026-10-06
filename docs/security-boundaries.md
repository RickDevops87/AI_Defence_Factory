# Security boundaries

## Allowed by default

- Repositories explicitly selected by the operator
- Local static analysis and dependency checks
- Disposable containers with no host filesystem access beyond the mounted
  target checkout
- Read-only scanner output and generated reports
- Proposed patches in a non-default Git branch

## Requires explicit human approval

- Network access from an analysis container
- Access to private package registries
- Reading any secret or credential
- Creating or updating tickets, pull requests, or comments
- Merging code
- Deploying or verifying changes against a live service
- Any test that could affect a system outside the disposable environment

## Prohibited in the MVP

- Scanning systems without written authorization
- Credential harvesting or secret extraction
- Destructive testing
- Persistence or lateral movement
- Autonomous production changes
- Mounting the host home directory, SSH agent, cloud credentials, or Docker
  socket into an agent container

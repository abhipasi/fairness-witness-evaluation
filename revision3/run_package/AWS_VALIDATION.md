# AWS run-package validation — 12 November 2026

## Delivered

SSH deployment/coordinator, Linux-side bounded supervisor, example inventory, paired-plan preparation, all-host evidence collection, failure recovery and AWS_RUNBOOK.md. No AWS resources were created and no SSH connection to an AWS host was made.

## Checks actually executed

- 93 tests passed, including simulated SSH lifecycle, partial campaign/resume, failure cleanup, archive path rejection, frozen-build checks, supervisor cleanup and real loopback TCP regressions.
- Real seven-process low-delay and paced smoke runs passed at B=1024, one warm-up plus three measured rounds per arm. Every host history verified and agreed; all measured rounds were view zero. These are shared-Windows-computer engineering checks, not independent WAN measurements.
- Both smoke runs' seven source manifests match the delivered Python/config/test build.
- 13 submitted core Python files retain their original SHA-256 hashes.
- The documented inventory/prepare CLI generated four pilot arms without contacting any host.
- The first test invocation had 90 passes and three socket-permission failures. After explicit network permission, the complete suite passed. Both test reports are retained in the evidence ZIP.

## Limits and remaining work

- WSL inspection returned Access Denied. Actual Linux installation, SSH/SCP deployment, remote supervisor execution and multi-region communication still need the short AWS pilot.
- Mocked coordinator tests exercise orchestration logic; they do not prove remote compatibility.
- No full paired scientific campaign has run. No reviewer comment is declared closed.
- The fixed-duration W1024 runner and duration accounting remain unfinished and are not included as a completed capability.
- No AWS provisioning, dollar-cap enforcement, instance shutdown or deletion is implemented. Supervisor exit stops worker processes, not EC2 billing.
- Existing LOCAL_VALIDATION.md and original implementation status refer to the earlier package. This report describes the AWS extension.

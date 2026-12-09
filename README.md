<div align="center">

<img src="docs/assets/wordmark.svg" alt="subenum: every DNS query, accounted for" width="520"/>

<br>

[![Build](https://img.shields.io/github/actions/workflow/status/TMHSDigital/subenum/go.yml?branch=main&style=for-the-badge&label=build&labelColor=0E1726&logo=githubactions&logoColor=E8ECF2)](https://github.com/TMHSDigital/subenum/actions)
[![Release](https://img.shields.io/github/v/release/TMHSDigital/subenum?style=for-the-badge&label=release&labelColor=0E1726&color=F2B441&logo=github&logoColor=E8ECF2)](https://github.com/TMHSDigital/subenum/releases)
[![Go Reference](https://img.shields.io/badge/go-reference-4CC9A0?style=for-the-badge&labelColor=0E1726&logo=go&logoColor=E8ECF2)](https://pkg.go.dev/github.com/TMHSDigital/subenum/pkg/subenum)
[![Container image](https://img.shields.io/badge/image-ghcr.io-F2B441?style=for-the-badge&labelColor=0E1726&logo=docker&logoColor=E8ECF2)](https://github.com/TMHSDigital/subenum/pkgs/container/subenum)
[![OpenSSF Scorecard](https://img.shields.io/ossf-scorecard/github.com/TMHSDigital/subenum?style=for-the-badge&label=scorecard&labelColor=0E1726&color=4CC9A0&logo=openssf&logoColor=E8ECF2)](https://scorecard.dev/viewer/?uri=github.com/TMHSDigital/subenum)
[![OpenSSF Best Practices](https://img.shields.io/cii/level/17878?style=for-the-badge&label=best%20practices&labelColor=0E1726&color=4CC9A0&logo=openssf&logoColor=E8ECF2)](https://www.bestpractices.dev/projects/17878)

<img src="docs/assets/badges.svg" alt="Linux, macOS, Windows, FreeBSD · one static binary · no API keys · GPL-3.0" width="626"/>

### Fast, concurrent subdomain enumeration that tells you how far to trust the result.

Point it at a domain. It brute-forces DNS across a worker pool and tells you which names resolve.<br>
<sub>Built for pentesters, bug-bounty hunters, and operators doing authorized reconnaissance of their own infrastructure.</sub>

<img src="docs/assets/highlights.svg" alt="Every query accounted for: each lookup classified, with a verdict CI can gate on (-stats). Wildcards fingerprinted, not reported: rotating CDN pools too, wildcard branches skipped (-force). A rate limit that holds on the wire: retries, record types and probes all count (-rate). Resolvers that cannot lie to you: every hit re-checked, resolvers hiding names benched (-r)." width="860"/>

<img src="docs/assets/demo.svg" alt="subenum in a terminal: lab 1 lists six hosts with their records and flags blog.lab.example as a dangling CNAME takeover candidate; lab 2 detects a wildcard zone, and with -force keeps only the three real hosts" width="860"/>

<sub>Real output from the built-in labs, no network needed: <code>subenum -simulate-zone lab1 -type A,AAAA,CNAME -show-records lab.example</code>, then <code>subenum -simulate-zone lab2 lab.example</code> with and without <code>-force</code>.</sub>

**[Website](https://tmhsdigital.github.io/subenum/)** &nbsp;·&nbsp; [Quick Start](#quick-start) &nbsp;·&nbsp; [Install](#installation) &nbsp;·&nbsp; [Recipes](#recipes) &nbsp;·&nbsp; [Flags](#cli-flags) &nbsp;·&nbsp; [Benchmark](#benchmark) &nbsp;·&nbsp; [Labs](https://tmhsdigital.github.io/subenum/labs.html) &nbsp;·&nbsp; [MCP](#ai-agents-mcp) &nbsp;·&nbsp; [Changelog](./CHANGELOG.md)

</div>

> [!IMPORTANT]
> **Authorized use only.** Only scan domains you own or have explicit written permission to test. Unauthorized scanning may violate applicable laws. Users are solely responsible for compliance with all applicable laws and regulations.

<details>
<summary><strong>Contents</strong></summary>

<br>

- [Quick Start](#quick-start) · [One result, start to finish](#one-result-start-to-finish) · [Why subenum](#why-subenum) · [Features](#features) · [How it works](#how-it-works)
- [Installation](#installation) · [Recipes](#recipes)
- [Configuration](#configuration): [CLI flags](#cli-flags) · [Defaults, completions and the man page](#defaults-completions-and-the-man-page) · [Exit codes](#exit-codes)
- [Reading the results](#reading-the-results) · [Privacy](#privacy-what-leaves-the-machine) · [Benchmark](#benchmark) · [Limits](#limits) · [Troubleshooting](#troubleshooting)
- [Other interfaces](#other-interfaces): [TUI](#interactive-tui) · [Go library](#go-library) · [AI agents (MCP)](#ai-agents-mcp)
- [Development](#development)

</details>

## Quick Start

```bash
go install github.com/TMHSDigital/subenum@latest
subenum yourdomain.com     # a domain you own or are authorized to test
```

With no `-w`, subenum uses its built-in list of the 5,000 most common subdomain labels (from SecLists, MIT-licensed), so a first scan finds real results without hunting for a wordlist. See [Choosing a wordlist](https://tmhsdigital.github.io/subenum/scanning.html#choosing-a-wordlist) for larger lists.

No network required to try it out. The labs answer from a DNS server on `127.0.0.1`, simulation sends nothing at all, and the terminal UI needs no flags:

```bash
subenum -simulate-zone lab1 -show-records lab.example   # a built-in lab zone, offline
subenum -simulate -hit-rate 20 example.com              # synthetic results, zero DNS queries
subenum -tui
```

## One result, start to finish

This is `blog.lab.example` from lab 1, real output from `subenum -simulate-zone lab1 -type A,AAAA,CNAME -show-records -stats run.json lab.example`.

| Step | What subenum did |
| :--- | :--- |
| **Proposed** | `blog` came from the wordlist (or from `-ct`, `-axfr`, `-permute` and the other [sources](https://tmhsdigital.github.io/subenum/discovery.html)), after `-exclude` and dedupe. |
| **Looked up** | `A` and `AAAA` found no address; `CNAME` answered `ghost-lab.example.net`. Each lookup's outcome was counted for the report, and with `-rate` set each one waits for its slot. |
| **Checked** | The alias target was resolved on the trusted resolver: NXDOMAIN. Nobody owns it. |
| **Marked** | `blog.lab.example CNAME=ghost-lab.example.net TAKEOVER?=dangling`, a DNS-only [takeover hint](https://tmhsdigital.github.io/subenum/results.html#subdomain-takeover-hints) to verify by hand. |
| **Graded** | `run.json`: `"verdict": "complete"`, `"reason": "all 30 lookups got a definitive answer"`, `"queries_sent": 113`. A name the wordlist held and the scan did not report does not exist. |

## Why subenum

- **It accounts for every query.** Each lookup is classified as resolved, nxdomain, timeout, refused or other. `-stats` writes a versioned JSON report with a `complete` / `degraded` / `unreliable` verdict that CI can gate on, and when more than 20% of queries fail the scan stops and blames the resolver instead of returning a quietly incomplete list.
- **It handles wildcards,** including CDN and load-balancer pools that rotate their answers. With `-force`, answers matching the wildcard fingerprint are dropped, inconclusive wildcard checks are reported rather than read as "no wildcard", and recursive scans skip wildcard branches.
- **Its resolver pool cannot lie to you.** `-r resolvers.txt` spreads queries over many resolvers and benches failing ones. Every hit is re-validated against your trusted `-dns-server` before it is reported, and a resolver that hides existing names is caught by canary checks and second opinions, then taken out of rotation.
- **Its rate limit is real.** `-rate` caps DNS packets on the wire, including retries, every record type and wildcard probes, so it can be quoted in rules of engagement.
- **It respects scope.** `-exclude` keeps out-of-scope names from ever being queried.
- **It can be taught and demoed.** Eleven [labs](https://tmhsdigital.github.io/subenum/labs.html) run the real resolver against known zones offline, `-simulate` produces marked output with zero network traffic, and `-tui` gives a form-driven interface for people who don't live in a shell.

| Instead of | The difference |
| :--- | :--- |
| [massdns](https://github.com/blechschmidt/massdns), [puredns](https://github.com/d3mondev/puredns), [shuffledns](https://github.com/projectdiscovery/shuffledns) | Faster at raw mass resolution. subenum trades speed for a quotable rate limit, a verdict on every run, and no massdns install. |
| [dnsx](https://github.com/projectdiscovery/dnsx) | A general DNS toolkit for lists you already have. subenum is the enumeration step, and pipes into dnsx ([Pipelines](https://tmhsdigital.github.io/subenum/pipelines.html)). |
| [subfinder](https://github.com/projectdiscovery/subfinder), [Amass](https://github.com/owasp-amass/amass) | Far more passive sources and, for Amass, a graph of the attack surface. subenum has three keyless sources and takes their output as `-hosts` or `-seeds`. |

What each does better, tool by tool: [Comparison and limits](https://tmhsdigital.github.io/subenum/comparison.html).

## Features

| | |
| :--- | :--- |
| **Find names** | Bundled top-5000 wordlist or your own (`-w`, repeatable) · keyless passive sources: Certificate Transparency (crt.sh and Cert Spotter) and the Wayback Machine (`-sources`, `-ct`) · zone transfers and NSEC walkability (`-axfr`) and NSEC zone walking (`-nsec-walk`) · service names (`-srv`) · names that found records point at (`-follow-records`) · reverse DNS of the addresses found (`-ptr`) · a host list instead of a wordlist (`-hosts`) · permutation second pass (`-permute`) · recursive enumeration (`-recursive`, `-depth`) |
| **Resolve** | Worker pool (`-t`) · UDP with TCP fallback, DNS over TLS and DNS over HTTPS · resolver pools with benching, canaries and re-validation (`-r`) · `A`, `AAAA`, `CNAME`, `NS`, `MX`, `TXT`, `SRV` and `HTTPS` records (`-type`) |
| **Stay polite** | Wire-level rate limit (`-rate`, `-rate-per-resolver`) that adapts under load (`-auto-rate`) · query and time budgets (`-max-queries`, `-max-duration`) · scope exclusions (`-exclude`) · `-dry-run` to see the plan first |
| **Trust the output** | Multi-probe wildcard fingerprinting · per-outcome accounting and a run-quality verdict (`-stats`) · reliability guard · retry of inconclusive names (`-retry-inconclusive`) · resumable runs (`-resume`) |
| **Spot problems** | Dangling CNAME, NS, SRV and HTTPS takeover hints, with a provider list you can extend · internal addresses leaked into public DNS · SARIF for GitHub code scanning (`-sarif`) |
| **Fit your workflow** | `text`, `json`, streaming `jsonl` and `csv` · pipe-clean stdout (`-silent`) · `-diff` monitoring and a GitHub Action · interactive TUI · Go library · MCP server for AI agents |
| **Teach and test** | `-simulate` with zero network I/O · lab scenarios served by a local DNS server (`-simulate-zone`), with [eleven guided exercises](https://tmhsdigital.github.io/subenum/labs.html) |

## How it works

```mermaid
flowchart LR
    subgraph Candidates
        WL["Wordlist<br/>(bundled or -w)"] --> N("Normalize, dedup,<br/>apply -exclude")
        PS["Passive sources<br/>(-sources, -ct)"] --> N
        AX["Zone transfer<br/>(-axfr)"] --> N
    end

    subgraph PreScan ["Pre-scan"]
        PF["Resolver preflight"] --> W{"Wildcard<br/>fingerprint"}
    end

    subgraph Engine
        N --> Q{"Worker pool<br/>(-t goroutines)"}
        W -->|"no wildcard / -force"| Q
        Q --> RL["Rate limiter<br/>(-rate)"]
        RL --> R["Resolver<br/>UDP · DoT · DoH · -r pool"]
        R -->|"pool hit"| V["Re-validate on<br/>-dns-server"]
    end

    subgraph Results
        R --> F["Wildcard filter,<br/>takeover and internal-address hints"]
        V --> F
        F --> O["stdout and -o files"]
        F -->|"-permute seeds"| PM["Permutation pass"]
        Q -->|"outcome counters"| S["Run-quality report<br/>and verdict"]
    end

    PM --> Q
    SIG["SIGINT / SIGTERM"] -->|"drain, save -state"| Q
```

<div align="right"><sub><a href="#readme">↑ back to top</a></sub></div>

## Installation

**Prerequisites:** Go 1.26+ for `go install` and source builds; nothing for the binaries, packages and image.

<details>
<summary><strong>Homebrew (macOS, Linux) and Scoop (Windows)</strong></summary>

```bash
brew tap TMHSDigital/subenum https://github.com/TMHSDigital/subenum
brew install TMHSDigital/subenum/subenum
```

```powershell
scoop bucket add subenum https://github.com/TMHSDigital/subenum
scoop install subenum/subenum
```

Both install the release archive for your platform, checked against its SHA-256 from the signed `checksums.txt`; Homebrew also installs the shell completions and the man page. The formula (`Formula/subenum.rb`) and manifest (`bucket/subenum.json`) are updated by the release job for every stable release, and `brew upgrade` / `scoop update subenum` pick up the new version.

</details>

<details>
<summary><strong>go install</strong></summary>

```bash
go install github.com/TMHSDigital/subenum@latest
```

Requires Go 1.26 or newer; an older 1.26 release fetches the patched toolchain named in `go.mod` automatically (the default `GOTOOLCHAIN=auto`). The binary lands in `$(go env GOPATH)/bin` and reports the installed module version with `-version`.

</details>

<details>
<summary><strong>Build from source</strong></summary>

```bash
git clone https://github.com/TMHSDigital/subenum.git
cd subenum
go build -buildvcs=false -o subenum
./subenum -w examples/sample_wordlist.txt example.com
```

</details>

<details>
<summary><strong>Pre-built binaries, and verifying them</strong></summary>

Download the archive for your platform from the [Releases](https://github.com/TMHSDigital/subenum/releases) page: `subenum_<version>_<os>_<arch>.tar.gz` (`.zip` on Windows). Each archive holds the static binary, `LICENSE`, `THIRD_PARTY_LICENSES` (the licence notices of the Go standard library and the modules linked into the binary; v0.11.0 and later), `README.md`, `CHANGELOG.md`, shell completions (`completions/`) and the man page (`man/`).

Platforms: Linux (amd64, arm64, 386) &middot; macOS (amd64, arm64) &middot; Windows (amd64, arm64) &middot; FreeBSD (amd64, arm64)

Every release also has a `checksums.txt`, a keyless [cosign](https://github.com/sigstore/cosign) signature over it, an SPDX SBOM per archive, and GitHub build-provenance attestations. To verify a download:

```bash
# 1. The archive matches the published checksum.
sha256sum --ignore-missing -c checksums.txt

# 2. checksums.txt was signed by this repository's release workflow.
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp 'https://github.com/TMHSDigital/subenum/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt

# 3. Or check the build provenance with the GitHub CLI.
gh attestation verify subenum_<version>_linux_amd64.tar.gz --owner TMHSDigital

# 3b. The same, offline, against the provenance attached to the release (releases after v0.13.0).
gh attestation verify subenum_<version>_linux_amd64.tar.gz --owner TMHSDigital \
  --bundle subenum_<version>_provenance.intoto.jsonl
```

Releases up to v0.8.0 shipped bare binaries with one `.sha256` file each.

</details>

<details>
<summary><strong>Docker</strong></summary>

Releases from v0.8.0 onward publish a multi-arch image (`linux/amd64`, `linux/arm64`) to GHCR:

```bash
docker run --rm -v "$(pwd)/data:/data" ghcr.io/tmhsdigital/subenum:latest -w /data/wordlist.txt example.com
docker compose run --rm subenum            # simulated demo, no DNS traffic
```

Building the image yourself, volumes and permissions: [Docker guide](https://tmhsdigital.github.io/subenum/docker.html).

</details>

<details>
<summary><strong>Make targets</strong></summary>

```bash
make build          # compile binary
make test           # run test suite (CI also runs it with -race)
make lint           # run golangci-lint
make simulate       # safe run - no DNS queries
make lab-bench      # score the lab zones and update the benchmark tables
make tui            # launch interactive TUI
make help           # list all targets
```

</details>

<div align="right"><sub><a href="#readme">↑ back to top</a></sub></div>

## Recipes

Each one is a command you can paste; the link has the whole walkthrough.

| | Recipe | The command |
| :--- | :--- | :--- |
| <code>REC&nbsp;01</code> | [A first scan, with records](https://tmhsdigital.github.io/subenum/start.html) | `subenum -type A,AAAA,CNAME -show-records example.com` |
| <code>REC&nbsp;02</code> | [Fail a CI job on an untrustworthy run](https://tmhsdigital.github.io/subenum/pipelines.html#gate-the-pipeline-on-the-verdict) | `subenum -stats run.json example.com && jq -e '.verdict == "complete"' run.json` |
| <code>REC&nbsp;03</code> | [Get told only what changed](https://tmhsdigital.github.io/subenum/monitoring.html) | `subenum -format jsonl -diff previous.jsonl -o current.jsonl example.com` |
| <code>REC&nbsp;04</code> | [Feed httpx and nuclei](https://tmhsdigital.github.io/subenum/pipelines.html) | `subenum -silent example.com \| httpx -silent \| nuclei` |
| <code>REC&nbsp;05</code> | [Stay inside a bug-bounty scope](https://tmhsdigital.github.io/subenum/cli.html#flags) | `subenum -exclude-file out-of-scope.txt -rate 50 -dry-run example.com` |
| <code>REC&nbsp;06</code> | [Sweep for takeovers into code scanning](https://tmhsdigital.github.io/subenum/monitoring.html#takeover-candidates-in-code-scanning) | `subenum -type A,AAAA,CNAME,NS,SRV -srv -sarif takeovers.sarif example.com` |
| <code>REC&nbsp;07</code> | [A million-word list over a resolver pool](https://tmhsdigital.github.io/subenum/scanning.html) | `subenum -w big.txt -r resolvers.txt -rate 500 -auto-rate -max-duration 1h example.com` |
| <code>REC&nbsp;08</code> | [Names no wordlist has](https://tmhsdigital.github.io/subenum/discovery.html) | `subenum -sources ct,wayback -axfr -permute example.com` |
| <code>REC&nbsp;09</code> | [Teach it offline](https://tmhsdigital.github.io/subenum/labs.html) | `subenum -simulate-zone lab3 -stats lab3.json lab.example` |
| <code>REC&nbsp;10</code> | [Hand it to an agent](https://tmhsdigital.github.io/subenum/mcp.html) | `claude mcp add subenum -- subenum mcp -allow example.com` |

<div align="right"><sub><a href="#readme">↑ back to top</a></sub></div>

## Configuration

### CLI flags

```bash
subenum [flags] <domain>
subenum [flags] -dL <domains_file>
```

Flags may appear before or after the domain. This table describes `main`, which can be ahead of the latest release; the website's [CLI reference](https://tmhsdigital.github.io/subenum/cli.html) has every flag's full description and tags what is not released yet.

<details>
<summary><strong>All 58 flags</strong>, grouped by purpose</summary>

<br>

| Flag | Default | What it does |
| :--- | :---: | :--- |
| **Targets and scope** | | |
| `-w <file>` | bundled top-5000 | Wordlist, one prefix per line; repeatable; `-` reads stdin |
| `-hosts <file>` | n/a | Full host names to look up instead of a wordlist, such as another tool's output |
| `-dL <file>` | n/a | Apex domains to scan, one per line, each as an independent scan |
| `-type <list>` | `A,AAAA` | Record types: `A`, `AAAA`, `CNAME`, `NS`, `MX`, `TXT`, `SRV`, `HTTPS` |
| `-exclude <list>` | n/a | Out-of-scope names (`vpn.example.com`, `*.parent`); never queried |
| `-exclude-file <file>` | n/a | The same patterns, one per line |
| **Finding more names** | | |
| `-sources <list>` | n/a | Keyless passive sources: `ct`, `wayback`, `certspotter` |
| `-ct` | `false` | Add names from Certificate Transparency (crt.sh) |
| `-axfr` | `false` | Try a zone transfer from each name server; report NSEC walkability |
| `-nsec-walk` | `false` | List a plain-NSEC signed zone by walking its chain |
| `-permute` | `false` | Second pass over permutations of the names found |
| `-seeds <file>` | n/a | Earlier results that also seed `-permute`; implies it |
| `-permute-only` | `false` | Only the permutation pass over the `-seeds` names |
| `-permute-w <file>` | the built-in list | Words `-permute` combines with each seed; repeatable |
| `-recursive` | `false` | Enumerate under each name found |
| `-depth <n>` | `1` | Recursion depth for `-recursive` |
| `-recursive-w <file>` | the `-w` list | Labels tried under each name found, at depth 2 and below |
| `-srv` | `false` | Look up about 50 built-in service names; needs `SRV` in `-type` |
| `-ptr` | `false` | Test the names the found addresses' PTR records give |
| `-follow-records` | `false` | Test the names under the target that found records point at |
| **Resolvers and pacing** | | |
| `-dns-server <addr>` | `8.8.8.8:53` | Trusted resolver: `ip:port`, `tls://host`, or `https://host/path` |
| `-r <file>` | n/a | Resolver pool; every hit is re-validated on `-dns-server` |
| `-t <n>` | `100` | Concurrent workers |
| `-timeout <ms>` | `1000` | Timeout per record-type lookup |
| `-attempts <n>` | `1` | Attempts per name (1 = no retry) |
| `-retries <n>` | n/a | **Deprecated** alias for `-attempts` |
| `-rate <qps>` | `0` | Max DNS packets per second, retries and probes included (0 = unlimited) |
| `-rate-per-resolver <qps>` | `0` | Max per `-r` pool resolver |
| `-auto-rate` | `false` | Halve the rate when over 20% of lookups fail; recover when they succeed |
| `-max-queries <n>` | `0` | Names to test per target, shared with `-permute` and `-ptr` |
| `-max-duration <d>` | `0` | Time budget for the run (`20m`); saves a resume state |
| **Reliability** | | |
| `-force` | `false` | Scan a wildcard zone, filtering the wildcard's answers |
| `-no-abort` | `false` | Keep going past the 20% failure abort |
| `-retry-inconclusive` | `false` | Look up names that failed once more at the end |
| `-inconclusive <file>` | n/a | Write the names still without an answer |
| **Output** | | |
| `-o <file>` | n/a | Also write results to a file; repeatable, format from prefix or extension |
| `-format <fmt>` | `text` | `text`, `json`, `jsonl` or `csv` |
| `-show-records` | `false` | Append each result's records in text |
| `-silent` | `false` | Bare names on stdout, errors only on stderr |
| `-v` | `false` | Verbose per-query detail on stderr |
| `-progress` | `true` | Live progress line on stderr |
| `-log-format <fmt>` | `text` | Diagnostics as `text` or `json` lines |
| `-stats <file>` | n/a | Write the run-quality report |
| `-sarif <file>` | n/a | Write takeover candidates as SARIF 2.1.0 |
| `-takeover-providers <file>` | n/a | Extra takeover-prone services, or `-` to drop a built-in one |
| `-takeover-providers-only` | `false` | Use only that file |
| **Monitoring** | | |
| `-diff <file>` | n/a | Print only names added or removed since a previous run; exit 4 on change |
| `-diff-records` | `false` | Also report names whose records changed |
| **Resuming** | | |
| `-resume <file>` | n/a | Resume an interrupted, timed-out or aborted run |
| `-state <file>` | `subenum-resume.json` | Where such a run saves its state |
| **Simulation and labs** | | |
| `-simulate` | `false` | Synthetic results, no DNS queries |
| `-hit-rate <n>` | `15` | Simulated resolution rate, percent |
| `-seed <n>` | `0` | Simulation seed for reproducible output |
| `-simulate-zone <file>` | n/a | Lab mode: a scenario file or a built-in `lab1`-`lab11`, on `127.0.0.1` |
| **Modes** | | |
| `-tui` | `false` | Interactive terminal UI |
| `-dry-run` | `false` | Print the plan, query and time estimates, and the preflight, then exit |
| `-print-config` | `false` | Print every setting's value and source, then exit |
| `-version` | n/a | Print version and exit |

</details>

Subcommands: `subenum diff` compares two results files, `subenum report` prints a run's report as Markdown, `subenum mcp` serves AI agents, and `subenum completion` / `subenum man` print shell completions and the man page.

### Defaults, completions and the man page

Settings you repeat on every run can live in a config file or the environment. Precedence, highest first: **command-line flag > `SUBENUM_*` environment variable > config file > built-in default.**

```json
{ "dns-server": "1.1.1.1:53", "rate": 200, "t": 50, "r": "/home/me/resolvers.txt" }
```

The config file is `config.json` in your user config directory (`~/.config/subenum/` on Linux, `~/Library/Application Support/subenum/` on macOS, `%AppData%\subenum\` on Windows), or the path in `SUBENUM_CONFIG`. Each flag also reads `SUBENUM_<FLAG>` (`SUBENUM_DNS_SERVER`, `SUBENUM_RATE`). `subenum -print-config` shows every effective setting and where it came from. The [CLI reference](https://tmhsdigital.github.io/subenum/cli.html#defaults-from-the-environment-or-a-file) has the details.

```bash
subenum completion bash > /etc/bash_completion.d/subenum      # or zsh, fish, powershell
subenum man > /usr/local/share/man/man1/subenum.1
```

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | Success |
| `1` | A scan, the wordlist, the domain list or the output file failed |
| `2` | Invalid flags or arguments |
| `3` | `-dL`: some targets failed while others completed |
| `4` | `-diff`: names were added or removed (or, with `-diff-records`, changed); `subenum diff`: the two files differ |
| `130` / `143` | Interrupted by SIGINT (`Ctrl+C`) / SIGTERM; partial results are kept and `-resume` continues ([Resuming](https://tmhsdigital.github.io/subenum/scanning.html#interrupting-and-resuming)) |

<div align="right"><sub><a href="#readme">↑ back to top</a></sub></div>

## Reading the results

Every lookup is accounted for. `-stats run.json` writes a run-quality report, and `-format jsonl` ends with the same object as its last line:

| Verdict | Meaning |
|---------|---------|
| `complete` | Under 1% of lookups failed and nothing was skipped |
| `degraded` | Usable, but some names are unknown: 1-20% of lookups failed, a budget skipped candidates, or the run was interrupted |
| `unreliable` | Over 20% of lookups failed, the reliability guard aborted the scan, or the target could not be scanned |

```bash
subenum -stats run.json example.com > found.txt
jq -e '.verdict == "complete"' run.json > /dev/null || { jq -r .reason run.json; exit 1; }
```

Results can also carry markers: `TAKEOVER?=dangling`, `provider:<name>`, `dangling-ns` and `dangling-srv` for DNS-only [takeover hints](https://tmhsdigital.github.io/subenum/results.html#subdomain-takeover-hints) (scan with `-type A,AAAA,CNAME` to find dangling aliases), `INTERNAL=private` and the like for [internal addresses](https://tmhsdigital.github.io/subenum/results.html#internal-addresses) leaked into public DNS, and `PARTIAL` when one record type failed. Wildcard zones are refused unless you pass `-force`, which filters their answers. [Reading the results](https://tmhsdigital.github.io/subenum/results.html) explains each one, and [Output fields](https://tmhsdigital.github.io/subenum/output.html) lists every JSON, JSONL and CSV field with JSON Schemas.

> [!CAUTION]
> Simulation mode (`-simulate`) generates synthetic results and performs zero network I/O. Simulated output marks itself (`"simulated": true`, a `simulated` CSV column, a `# SIMULATED` line in `-o` text files); bare names piped to stdout stay unmarked so they still pipe cleanly.

## Privacy: what leaves the machine

No telemetry, no update check, no account. Everything subenum sends is a query you asked for:

| Mode | Sent to |
| :--- | :--- |
| `-simulate` | Nothing |
| `-simulate-zone` (labs) | A DNS server on `127.0.0.1`; nothing leaves the machine |
| A scan | `-dns-server` (`8.8.8.8:53` unless set), encrypted with `tls://` or `https://`; with `-r`, a share to each pool resolver |
| `-axfr`, `-nsec-walk`, `NS` parent checks | The target's own name servers, directly |
| `-ct`, `-sources` | crt.sh, the Internet Archive, Cert Spotter: one HTTPS request naming the target (Cert Spotter up to 10) |

`-exclude` names are never queried anywhere. The resume state file holds the full command line, so a credential in a `-dns-server` URL is in it. [Privacy](https://tmhsdigital.github.io/subenum/privacy.html) has the full account, including what is kept on disk.

## Benchmark

Every [lab zone](https://tmhsdigital.github.io/subenum/labs.html) defines its names, so each run can be scored against the complete answer, offline. `make lab-bench` runs them and rewrites this table; it fails on any false positive, and on any run whose lookups failed that calls itself `complete`.

<!-- bench:start -->
Generated by `make lab-bench` with subenum v0.13.0-16-gb8afd4d on 2026-12-09; do not edit by hand.

| Run | Found | False positives | Takeover hints | Verdict | Missed |
| :--- | ---: | ---: | ---: | :--- | :--- |
| lab1: Plain scan | 5 of 6 | 0 | 0 | complete | blog |
| lab1: CNAME lookups find a dangling alias (`-type A,AAAA,CNAME`) | 6 of 6 | 0 | 1 | complete | - |
| lab2: Wildcard zone, filtered (`-force`) | 3 of 3 | 0 | 0 | complete | - |
| lab3: Resolver refusing past 40 qps, 100 workers | 2 of 4 | 0 | 0 | unreliable | mail, test |
| lab3: Same resolver, paced (`-rate 30`) | 4 of 4 | 0 | 0 | complete | - |
| lab4: Names one to three levels down, flat | 3 of 8 | 0 | 0 | complete | api.dev, git.dev, staging.dev, admin.staging.dev, vpn.corp |
| lab4: Same zone, recursive (`-recursive -depth 3`) | 8 of 8 | 0 | 0 | complete | - |
| lab5: Timeouts, SERVFAIL and REFUSED (`-timeout 300`) | 2 of 2 | 0 | 0 | degraded | - |
| lab6: IPv6-only and IPv4-only hosts | 3 of 3 | 0 | 0 | complete | - |
| lab7: Open zone transfer, wordlist only | 3 of 6 | 0 | 0 | complete | ns1, billing-legacy, k8s-ingress-eu2 |
| lab7: Same zone, transfer tried (`-axfr`) | 6 of 6 | 0 | 0 | complete | - |
| lab8: NSEC-signed zone, wordlist only | 3 of 6 | 0 | 0 | complete | ns1, payroll-archive, qa.build-farm |
| lab8: Same zone, walked (`-nsec-walk`) | 6 of 6 | 0 | 0 | complete | - |
| lab9: Dangling delegation (`-type A,NS`) | 3 of 4 | 0 | 1 | complete | ns1 |
| lab10: Dangling CNAMEs on hosting providers (`-type A,CNAME`) | 6 of 6 | 0 | 3 | complete | - |
| lab11: SRV services, wordlist only (`-type A,SRV`) | 1 of 6 | 0 | 0 | complete | sip, dc1, _sip._tcp, _ldap._tcp, _autodiscover._tcp |
| lab11: Same zone, service names tried (`-srv -type A,SRV`) | 4 of 6 | 0 | 1 | complete | sip, dc1 |

17 runs: 68 of 90 zone names found, 0 false positives.
<!-- bench:end -->

Lab zones are small and synthetic: they test correctness, not speed or real-world coverage. [How to read the table](https://tmhsdigital.github.io/subenum/benchmark.html).

## Limits

- **Not the fastest.** Go networking, not raw sockets: for tens of millions of names, massdns-based tools are faster.
- **Few passive sources.** Three keyless ones; no API-key integrations.
- **DNS only.** No HTTP probing or port scanning. Takeover markers are DNS hints: verify each by hand.
- **Bounded by its candidates.** `complete` means every tested name got an answer, not that no other name exists.
- **Wildcard filtering is a fingerprint.** A wildcard that gives every name a unique answer can slip past it.
- **NSEC3 zones cannot be walked.** Plain NSEC only.

## Troubleshooting

- **`Wildcard DNS detected`**: every name resolves. Add `-force` to filter the wildcard's answers.
- **`aborting scan: N% of M queries failed`**: the resolver is rate-limiting you. Add `-rate 100` or `-auto-rate`, spread the load with `-r`, or switch to `-dns-server tls://1.1.1.1`; then `-resume` continues.
- **Verdict `degraded`**: some names could not be checked; the `reason` says why. Retry them before you rule them out (`-retry-inconclusive`).
- **Fewer names than expected**: add `CNAME` to `-type` for dangling aliases, `-srv` for services, and `-sources ct,wayback` for names no wordlist has.

`subenum -print-config` and `-dry-run` show what a run will do before it sends anything. More in [Troubleshooting](https://tmhsdigital.github.io/subenum/troubleshooting.html).

<div align="right"><sub><a href="#readme">↑ back to top</a></sub></div>

## Other interfaces

### Interactive TUI

```bash
subenum -tui
```

No flags required. Fill in the form and press `ctrl+r` to start scanning; flags and a domain given with `-tui` fill the form first. Last-used values are restored on the next launch. `/` filters the results, `t` shows takeover candidates only, `v` shows records, and `s` saves.

<img src="docs/assets/tui-demo.gif" alt="The subenum terminal UI: a scan form prefilled from the command line, then a simulated scan filling in results with a progress bar, ending in the verdict line complete, all 50 lookups got a definitive answer, and each result's records" width="860"/>

<sub>Real recording: <code>subenum -tui -simulate -hit-rate 25 -rate 12 -w examples/sample_wordlist.txt example.com</code>, then <code>ctrl+r</code> and <code>v</code>. Simulated, so no DNS queries were sent.</sub>

Every field and key: [Terminal UI](https://tmhsdigital.github.io/subenum/tui.html).

### Go library

The engine is importable, so a recon pipeline or custom tool can use it without shelling out:

```bash
go get github.com/TMHSDigital/subenum/pkg/subenum
```

```go
results, stats, err := subenum.Scan(ctx, subenum.Config{
    Domain: "example.com",            // URLs, ports and IDNs are normalized
    Rate:   100,                      // queries per second on the wire
    Types:  []string{"A", "AAAA", "CNAME"},
})
```

Every zero value in `Config` takes the same default as the CLI, so `Config{Domain: "example.com"}` is a complete configuration and uses the bundled wordlist. `Scan` returns a finished scan; `Run` returns a channel that streams results, notices and progress and always ends with the final `Stats`. Wildcard filtering, rate limiting, retries, takeover hints, the reliability guard and the per-outcome accounting are all the same code the CLI runs. API reference and runnable examples: [pkg.go.dev](https://pkg.go.dev/github.com/TMHSDigital/subenum/pkg/subenum). The package follows semantic versioning from v1.0.0; until then it may change between minor releases, while the CLI stays stable.

### AI agents (MCP)

`subenum mcp` is a [Model Context Protocol](https://modelcontextprotocol.io) server on stdio, for AI agents and assistants. With `subenum` on your `PATH`:

[![Install in VS Code](https://img.shields.io/badge/VS_Code-install-0098FF?style=for-the-badge&labelColor=0E1726&logo=visualstudiocode&logoColor=E8ECF2)](https://insiders.vscode.dev/redirect/mcp/install?name=subenum&config=%7B%22command%22%3A%22subenum%22%2C%22args%22%3A%5B%22mcp%22%5D%7D)
[![Add to Cursor](https://img.shields.io/badge/Cursor-add-E8ECF2?style=for-the-badge&labelColor=0E1726&logo=cursor&logoColor=E8ECF2)](https://cursor.com/en/install-mcp?name=subenum&config=eyJjb21tYW5kIjoic3ViZW51bSIsImFyZ3MiOlsibWNwIl19)

```bash
claude mcp add subenum -- subenum mcp -allow example.com
```

It offers `lab_scan` (the lab scenarios, on a local DNS server, always safe), `scan` (only for domains in `-allow` and their subdomains), `explain_stats` (reads a `-stats` report back in plain language) and `diff` (compares two result sets without a DNS query). The one-click installs start it without `-allow`, so only the safe tools are offered until you add your domains. The operator sets the resolver, rate and budgets; the model can ask for a smaller `max_queries`, never a larger one, and can never pick a resolver. See the [MCP page](https://tmhsdigital.github.io/subenum/mcp.html).

<div align="right"><sub><a href="#readme">↑ back to top</a></sub></div>

## Development

See [CONTRIBUTING.md](./docs/CONTRIBUTING.md) for the pull request workflow and ethical guidelines, and [DEVELOPER_GUIDE.md](./docs/DEVELOPER_GUIDE.md) for build setup, testing, and project structure. Pull requests are welcome. The dev container gets you a ready toolchain in one click:

[![Open in GitHub Codespaces](https://img.shields.io/badge/Open%20in-Codespaces-4CC9A0?style=for-the-badge&labelColor=0E1726&logo=github&logoColor=E8ECF2)](https://codespaces.new/TMHSDigital/subenum)

<details>
<summary><strong>Tech stack and project structure</strong></summary>

<br>

| Layer | Components |
| :--- | :--- |
| Core Engine | Go 1.26 &middot; `net.Resolver` &middot; `context` &middot; `sync/atomic` |
| Concurrency | goroutines &middot; channels &middot; `sync.WaitGroup` &middot; `sync.Mutex` |
| TUI | Bubble Tea &middot; Bubbles (textinput, viewport, progress) &middot; Lip Gloss |
| Infrastructure | Docker &middot; distroless static nonroot &middot; Make &middot; docker-compose |
| CI/CD | GitHub Actions &middot; CodeQL &middot; OpenSSF Scorecard &middot; golangci-lint v2 |
| Quality | `go test -race` &middot; gosec &middot; govet &middot; staticcheck &middot; lab benchmark |

```
subenum/
├── .devcontainer/              # Dev container, plus a labs container
├── .github/
│   ├── workflows/
│   │   ├── go.yml              # CI: build, test, lint, govulncheck, release
│   │   ├── codeql.yml          # Weekly CodeQL security analysis
│   │   ├── scorecard.yml       # OpenSSF Scorecard
│   │   ├── devcontainer.yml    # Builds the dev container and runs checks in it
│   │   ├── fuzz.yml            # Fuzz tests
│   │   ├── vulncheck.yml       # Weekly govulncheck and pin-freshness report
│   │   └── pages.yml           # GitHub Pages deployment
│   ├── SECURITY.md             # Vulnerability disclosure policy
│   ├── CONTRIBUTING.md, CODE_OF_CONDUCT.md, FUNDING.yml
│   ├── ISSUE_TEMPLATE/         # bug_report.yml, feature_request.yml, config.yml
│   ├── scripts/                # check-links.py, release-notes.sh, package-manifests.sh, pin-freshness.sh
│   └── PULL_REQUEST_TEMPLATE.md
├── data/
│   ├── subdomains-5k.txt       # Bundled default wordlist, embedded by data.go
│   ├── data.go
│   └── wordlist.txt            # Sample wordlist for the Docker examples (mounted at /data)
├── docs/                       # Source of the website (GitHub Pages), llms.txt included
│   ├── assets/                 # Brand, CSS, JS, TUI screenshot and demo GIF, demo clip
│   ├── _config.yml, _data/, _includes/, _layouts/, 404.html, search.json
│   ├── ARCHITECTURE.md, CONTRIBUTING.md, CODE_OF_CONDUCT.md, DEVELOPER_GUIDE.md, ROADMAP.md
│   ├── DOCUMENTATION_STRUCTURE.md  # Where each topic is documented (not published)
│   ├── superpowers/            # Design notes and plans (not published)
│   ├── start.md, cli.md, output.md, results.md, scanning.md, discovery.md, tui.md, ...
│   ├── benchmark.md, comparison.md, privacy.md, troubleshooting.md
│   ├── schemas/                # JSON Schemas of a result and the -stats report
│   └── index.html              # Landing page
├── examples/
│   ├── labs/                   # Lab scenario zones and their wordlist
│   ├── sample_wordlist.txt, sample_domains.txt
│   ├── advanced_usage.md
│   └── demo.sh
├── internal/
│   ├── axfr/                   # -axfr: zone transfer attempts against each name server
│   ├── candidates/             # Gathers a target's candidate names for the command line
│   ├── cli/                    # The command and its subsystems (config, diff, resume, permute, CT, labs, MCP, ...)
│   ├── cliargs/                # Flags anywhere on the command line (subenum and wordlist-gen)
│   ├── ct/                     # Certificate Transparency (crt.sh) client for -ct
│   ├── diff/                   # Result comparison shared by -diff and subenum.Diff
│   ├── dns/                    # Resolution, transports (UDP/TCP, DoT, DoH), resolver pool, wildcard checks
│   ├── dnsserver/              # Scriptable local DNS server (labs, tests)
│   ├── dnstest/                # Runs dnsserver for hermetic tests
│   ├── labzone/                # Lab scenario file parser
│   ├── libhook/                # Library scans with engine settings Config does not expose
│   ├── mcp/                    # Minimal Model Context Protocol server (stdio) behind subenum mcp
│   ├── output/                 # Thread-safe Writer, results file, SARIF and summary writers
│   ├── passive/                # -sources: keyless passive name sources (Wayback Machine, Cert Spotter; crt.sh is in ct/)
│   ├── permute/                # -permute candidate generation
│   ├── report/                 # Run-quality report built from finished scans
│   ├── retryhttp/              # HTTP client with retries for the passive sources
│   ├── scan/                   # Scan engine: Config, Event types, Run()
│   ├── tui/                    # Bubble Tea UI: form, scan view, session config
│   ├── validate/               # Input validators shared by the CLI and the TUI
│   └── wordlist/               # Wordlist reading, sanitizing and dedup
├── pkg/subenum/                # Public Go library API
├── tools/
│   ├── wordlist-gen.go, wordlist-gen_test.go, README.md
│   ├── labbench/               # make lab-bench: scores the lab zones for the benchmark tables
│   ├── demo-svg.py, highlights-svg.py  # Render the README demo and highlight SVGs
│   └── licenses/               # Release-time third-party licence notices
├── main.go                     # Entry point: calls internal/cli
├── action.yml                  # GitHub Action
├── Formula/, bucket/           # Homebrew formula and Scoop manifest, updated on release
├── .goreleaser.yaml            # Release archives, completions, man page
├── go.mod
├── Dockerfile
├── docker-compose.yml
├── Makefile
├── .golangci.yml               # golangci-lint v2 configuration
├── CHANGELOG.md
├── CITATION.cff
└── LICENSE                     # GNU General Public License v3.0
```

</details>

<br>

<div align="center">

[GPL-3.0 License](./LICENSE) &nbsp;&middot;&nbsp; [Security Policy](./.github/SECURITY.md) &nbsp;&middot;&nbsp; [TM Hospitality Strategies](https://github.com/TMHSDigital)

</div>

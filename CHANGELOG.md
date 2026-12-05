# Changelog

All notable changes to this project are in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.3.0] - 2026-12-04

### Added

- A new read-only capability, `prometheus.measure_query`, runs a saved measure: a query text that an admin approved in Tellagen, with the placeholder `{{service}}` where a service name goes. The proxy parses the text and accepts the placeholder only as the whole value of an `=` label matcher. It sets the service as an escaped label value, so a name that holds a quote or a PromQL fragment stays one value, and a placeholder anywhere else is refused. The filled query then runs as an ordinary Prometheus query, an instant query or a range query, under the same guard, datasource rule, range, series and size limits (the `metrics` keys of the policy file). A measure with no placeholder runs as written. The audit line shows the saved text, never the filled query. It is on unless the `capabilities` list of the policy file leaves it out. A proxy that predates this change does not offer it.

## [1.2.0] - 2026-12-03

### Added

- Two optional settings, `GRAFANA_CF_ACCESS_CLIENT_ID` and `GRAFANA_CF_ACCESS_CLIENT_SECRET` (each also as `_FILE`), for a Grafana that you can reach only through Cloudflare Access. The proxy sends them as `CF-Access-Client-Id` and `CF-Access-Client-Secret` on every request to Grafana, from the executor, the hello and `doctor`, and to no other address. Set both or neither: the proxy does not start with only one, or with a plain `http://` Grafana address that is not on the same machine. The values never go to Tellagen, to the log or to an audit line, and a result that holds one is dropped.
- The Helm chart has the matching values: `grafana.cfAccess.clientId` and `grafana.cfAccess.clientSecret` (with `--set-file`), `grafana.cfAccess.enabled` for a Secret you manage, `secretKeys.cfAccessClientId` and `secretKeys.cfAccessClientSecret`, and `secretFiles.cfAccessClientId` and `secretFiles.cfAccessClientSecret`.

## [1.1.0] - 2026-11-21

### Added

- `grafana.list_alert_rules` returns more of each rule when Grafana reports it: the threshold (`gt`, `lt`, `within_range`, `outside_range` or `no_value`), how long the condition must hold (`for`), the labels, when the rule was last saved (`updated`), its `version` and the datasource of its query. The details are read for the first 5 rules of a list, within half of the command's time; a list that came back is never turned into a timeout by them. A threshold is given only with the query it judges, so a rule whose condition passes through a math node gets neither. A field Grafana does not report is left out, and an older reader ignores the new fields.
- A new read-only capability, `grafana.alert_rule_versions`, returns the version history of one alert rule (up to 20 versions, newest first) with the time, the expression and the threshold of each. It needs Grafana 12 or later, and answers with a clear error where the endpoint does not exist or the rule is not found.

## [1.0.0] - 2026-11-15

### Added

- The proxy lives in its own public repository: the Go code, the `protocol` and `redact` packages, the Helm chart, and the release workflow.
- Images for linux/amd64 and linux/arm64 on `ghcr.io/tellagen/tellagen-proxy`, signed with cosign (keyless), with an SBOM and build provenance.
- The Helm chart at `oci://ghcr.io/tellagen/charts` and at the repository `https://charts.tellagen.com`.

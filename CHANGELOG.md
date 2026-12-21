# Changelog

All notable changes to this project are in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.5.0] - 2026-12-21

### Added

- Three new read-only capabilities show which labels and metadata a Prometheus metric has. `prometheus.list_label_names` lists the label names of the matched series. `prometheus.metric_metadata` reads the type, unit and help of named metrics. `prometheus.count_label_values` counts the values of one label. Each call must name its metrics, 40 at most, and the proxy refuses a call that does not before it calls Grafana. The two label calls look back one hour. A count returns the values themselves only for labels that name a service (`service`, `service_name`, `app`, `application`, `workload`, `destination_workload`, `destination_service_name`), and only when the label has fewer values than the item limit. For any other label the answer is the number alone, because a value can hold a customer name. The item limit is `query.maxItems` of the policy file. Its default is `200`, and a count accepts up to `1000`. Help texts and returned values are redacted like any other result. The capabilities use two more Grafana tools, which only read, and need no new permission. They are on unless the `capabilities` list of the policy file leaves them out. A proxy that predates this change does not offer them.

## [1.4.0] - 2026-12-16

### Added

- A new read-only capability, `grafana.list_datasource_alert_rules`, lists the alerting rules that a Prometheus or Loki datasource keeps in its own ruler. `grafana.list_alert_rules` returns only the rules that Grafana manages, so a rule of the Prometheus ruler was not found before. The command names one datasource, and the proxy refuses a datasource that the policy does not allow before it calls Grafana. An optional `query` narrows the list to rules whose name holds that text. Each rule has its title, state, expression, `for`, labels and the datasource of the call. Such a rule has no uid in Grafana, so the proxy reads no further details. When the expression ends in a plain comparison with a number, such as `(...) > 0.01` or `(...) < 5`, the proxy splits it: `expr` is the left side and `threshold` is `gt` or `lt` with the number. Any other form, and a Loki rule that is not PromQL, keeps the whole expression and has no threshold. A ruler that fails gives a failed command, never an empty list. The call uses the same Grafana tool as `grafana.list_alert_rules` and needs the permission `alert.rules.external:read`, which the Viewer role has. It is on unless the `capabilities` list of the policy file leaves it out. A proxy that predates this change does not offer it.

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

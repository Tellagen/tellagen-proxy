# Configuration

The proxy reads its configuration from environment variables and an optional policy file.

Each secret variable `X` can also be set as a file path in `X_FILE`. Set only one of the two. The proxy reads secret files again every minute, so you can rotate a token without a restart. If a value is not usable, the proxy lists every problem and does not start.

| Variable | Default | Meaning |
| --- | --- | --- |
| `TELLAGEN_PROXY_TOKEN` or `_FILE` | required | The proxy token. It starts with `tlg_proxy_`. |
| `GRAFANA_URL` | required | The address the proxy uses to reach Grafana. It never leaves your network. |
| `GRAFANA_SERVICE_ACCOUNT_TOKEN` or `_FILE` | required | A Grafana service account token with the Viewer role. |
| `GRAFANA_CF_ACCESS_CLIENT_ID` or `_FILE` | none | The client ID of a Cloudflare Access service token, for a Grafana that you can reach only through Cloudflare Access. Set it together with the client secret. |
| `GRAFANA_CF_ACCESS_CLIENT_SECRET` or `_FILE` | none | The client secret of that service token. The proxy sends both as `CF-Access-Client-Id` and `CF-Access-Client-Secret` on every request to `GRAFANA_URL`, and to no other address. With them set, `GRAFANA_URL` must start with `https://`, unless it names this machine. |
| `GRAFANA_PUBLIC_URL` | none | The address people open, for links to Grafana. |
| `GRAFANA_ORG_ID` | none | A Grafana organization id above zero. |
| `GRAFANA_ALLOWED_DATASOURCE_UIDS` | none | A comma-separated list of datasource UIDs. Tellagen can only shorten it. |
| `TELLAGEN_URL` | `https://connect.tellagen.com` | The Tellagen address. It must be `https`, except for `localhost`, loopback addresses and `.localhost` and `.test` names. |
| `TELLAGEN_POLICY_FILE` | none | The path of the [policy file](#policy-file). |
| `TELLAGEN_CA_FILE`, `GRAFANA_CA_FILE` | none | A PEM bundle that adds to the system roots for Tellagen and for Grafana. |
| `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY` | none | A corporate proxy for traffic to Tellagen. |
| `GRAFANA_HTTPS_PROXY` | none | A proxy for traffic to Grafana. Without it, the proxy reaches Grafana directly. |
| `TELLAGEN_HEALTH_ADDR` | `:8080` | Where the health and metrics endpoint listens. |
| `TELLAGEN_LABELS` | none | Up to 16 labels shown next to the proxy, such as `env=prod,cluster=prod-eu-1`. |
| `TELLAGEN_INSTANCE_ID` | `tellagen-proxy-<hostname>` | The name of this replica. Without a host name, or on `localhost`, it ends in a random suffix. |
| `TELLAGEN_INSTALL_METHOD` | none | How the proxy was installed (`helm`, `docker`, `compose`). Tellagen shows it. |

## Policy file

The policy file is YAML. The proxy does not start on an unknown key or a bad value, so a typo never loosens a limit. You can raise a value up to the ceiling that is built into the binary. A higher value is cut to the ceiling. Only `logs.maxScanBytes` has no ceiling.

| Key | Default | Ceiling | Meaning |
| --- | --- | --- | --- |
| `datasourceUIDs` | none | | The datasources the proxy can query. |
| `capabilities` | all | | The calls the proxy offers. |
| `query.maxTimeout` | `60s` | `60s` | The longest query. |
| `query.maxPerRun` | `40` | `200` | Data queries in one run. |
| `query.maxListPerRun` | `60` | `60` | List and search calls in one run. |
| `query.maxConcurrent` | `2` | `2` | Queries at the same time. |
| `query.maxResultBytes` | `65536` | `65536` | The size of one result. |
| `query.maxItems` | `200` | `200` (`100` for Grafana lookups, `50` for dashboard search, `40` for metric metadata, `1000` for a count of label values) | Items in a list result, or the values that a count reads. |
| `metrics.maxRange` | `24h` | `7d` | The time range of a Prometheus query. |
| `metrics.maxPoints`, `metrics.maxSeries` | `500`, `20` | `500`, `50` | Points and series of a Prometheus query. |
| `logs.maxRange` | `6h` | `24h` | The time range of a Loki query. |
| `logs.maxPoints`, `logs.maxSeries` | `500`, `20` | `500`, `50` | Points and series of a Loki metric query. |
| `logs.maxLines`, `logs.maxLineChars`, `logs.maxPatterns` | `20`, `500`, `5` | `50`, `500`, `5` | Log lines, their length and patterns in a result. |
| `logs.maxScanBytes` | `10737418240` | none | The most data a Loki query can scan. |
| `logs.enforcedMatchers` | none | | Label matchers added to every Loki selector. |
| `redaction.allowOff` | `false` | | Lets a Tellagen admin turn redaction off for this proxy. |
| `redaction.extraRules` | none | | More rules: `{kind: key, key: ...}` or `{kind: pattern, regex: ...}`. |

The `capabilities` key takes the names of these calls:

| Family | Calls |
| --- | --- |
| Prometheus | `prometheus.query_range`, `prometheus.query_instant`, `prometheus.measure_query`, `prometheus.list_metric_names`, `prometheus.list_label_names`, `prometheus.list_label_values`, `prometheus.count_label_values`, `prometheus.metric_metadata` |
| Loki | `loki.query_range`, `loki.query_patterns`, `loki.list_label_values` |
| Grafana | `grafana.list_datasources`, `grafana.search_dashboards`, `grafana.get_dashboard_panel_queries`, `grafana.list_alert_rules`, `grafana.list_datasource_alert_rules`, `grafana.alert_rule_versions` |

`grafana.list_alert_rules` lists the rules that Grafana manages. `grafana.list_datasource_alert_rules` lists the rules that a Prometheus or Loki datasource keeps in its own ruler. That call needs the permission `alert.rules.external:read` on the datasource. The Viewer role has this permission unless your Grafana removed it.

`prometheus.list_label_names`, `prometheus.metric_metadata` and `prometheus.count_label_values` show which labels and metadata your metrics have. Each call must name its metrics, 40 at most. The two label calls look back one hour. `prometheus.count_label_values` returns the number of values of one label. It returns the values themselves only for `service`, `service_name`, `app`, `application`, `workload`, `destination_workload` and `destination_service_name`, and only when the label has fewer values than `query.maxItems`. For any other label, this call returns only the number. `prometheus.list_label_values` is a separate call, and it returns the values of any label. To turn these calls off, list the calls you want under `capabilities` and leave these out.

Tellagen can lower a limit and pick datasources and a number of log lines, but only inside what the file allows. If a request goes above the file, the proxy caps it and says so in its next hello. With Helm, put the same keys under `policy:` in your values.


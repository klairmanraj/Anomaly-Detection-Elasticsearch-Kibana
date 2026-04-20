# Anomaly Detection with Elasticsearch & Kibana

**Author:** Manraj Singh

## Skills Demonstrated

<table>
  <tr>
    <td>Elasticsearch</td>
    <td>Kibana</td>
    <td>ELK Stack</td>
  </tr>
  <tr>
    <td>Enrich Policies</td>
    <td>Ingest Pipelines</td>
    <td>Reindex API</td>
  </tr>
  <tr>
    <td>Anomaly Detection</td>
    <td>Geospatial Analysis</td>
    <td>Kibana Maps</td>
  </tr>
  <tr>
    <td>Cross-Index Joins</td>
    <td>Kibana Lens</td>
    <td>Insider Threat Detection</td>
  </tr>
  <tr>
    <td>Log Analysis</td>
    <td>Query DSL</td>
    <td>Data Enrichment</td>
  </tr>
</table>

---

## Overview

Detected three categories of security anomalies using employee activity log data (333,577 records) ingested into Elasticsearch and visualized in Kibana. The core technical challenge was that Elasticsearch does not support SQL-style JOIN operations — solved using **Enrich Policies** chained in an ingest pipeline to cross-reference employee details and resource ownership data during a reindex operation, producing a single enriched index for all three tasks.

---

## Dataset

| Index | Description | Records |
|---|---|---|
| datalog | Main activity log | 333,577 |
| employee_details | Employee info (dept, home coords, start/end dates) | 99 |
| dept_resources | Resource ID → department ownership mapping | 79 |
| office_locations | HQ, Paris, London, Luxembourg coordinates | 4 |

---

## Pipeline: Enrich Policies & Reindex

Two enrich policies were created and chained into a single ingest pipeline, then applied via reindex to produce `datalog-enriched`.

**Employee Policy** — attaches department, name, start/end dates, and home coordinates by EmployeeID:
```json
PUT /_enrich/policy/employee-policy
{
  "match": {
    "indices": "employee_details",
    "match_field": "EmployeeID",
    "enrich_fields": ["Department","Name","StartDate","EndDate","HomeLatitude","HomeLongitude"]
  }
}
```

**Resource Policy** — attaches resource-owning department by ResourceID:
```json
PUT /_enrich/policy/resource-policy
{
  "match": {
    "indices": "dept_resources",
    "match_field": "ResourceID",
    "enrich_fields": ["Department"]
  }
}
```

**Ingest Pipeline** — chains both policies:
```json
PUT /_ingest/pipeline/enrich-datalog
{
  "processors": [
    { "enrich": { "policy_name": "employee-policy", "field": "EmployeeID", "target_field": "employee_info" } },
    { "enrich": { "policy_name": "resource-policy", "field": "ResourceID", "target_field": "resource_info" } }
  ]
}
```

**Reindex:**
```json
POST /_reindex?wait_for_completion=false
{ "source": { "index": "datalog" }, "dest": { "index": "datalog-enriched", "pipeline": "enrich-datalog" } }
```

---

## Task 1 — Login Anomaly Detection

### Approach
Employees are permitted to log in within a 10-mile radius of their home address or any of the four office locations. Kibana Maps was used with three layers: login locations (red), office locations (yellow), employee home locations (green). Logins outside any valid radius are flagged as anomalous.

![Figure 1 – Login Anomaly Detection: Kibana Maps Visualization](images/figure_01.png)

*Figure 1 – Three-layer map: red = login locations, yellow = offices, green = employee homes. Isolated red markers in India and Kazakhstan indicate anomalous logins*

### Findings
- ~666,104 clustered login events near HQ — normal
- Logins near Paris, London, Luxembourg — normal
- **Anomalous logins detected in India and Kazakhstan** — far beyond any valid 10-mile radius, indicating potential compromised credentials or unauthorized access

---

## Task 2 — Resource Anomaly Detection

### Approach
Compared `employee_info.Department` against `resource_info.Department` for each access event. A Kibana Lens vertical bar chart plotted employee department (x-axis) broken down by resource-owning department (color). Matching colors = normal access. Mismatched colors = cross-department anomaly.

![Figure 2 – Resource Anomaly Detection: Employee Department vs Resource Department](images/figure_02.png)

*Figure 2 – Bar chart: each department cluster shows same-dept access (dominant) and cross-dept anomalies (small mismatched bars)*

### Findings

| Department | Normal Accesses | Anomalous Cross-Dept Accesses |
|---|---|---|
| Finance | 61,531 | 4 (to Research) |
| IT | 64,506 | 1 (to HR) |

Small absolute numbers but significant — each event warrants investigation for insider threat, compromised credentials, or misconfigured access controls.

---

## Task 3 — Former Employee Activity Detection

### Approach
Aggregation query retrieved all unique `EndDate` values from `datalog-enriched`. Records with `EndDate: 12/30/20` were current employees (excluded via KQL filter `NOT employee_info.EndDate.keyword: 12/30/20`). Remaining five EndDates (all within 2016) identified former employees. Bar chart plotted access count per former employee name.

```json
GET /datalog-enriched/_search
{
  "size": 0,
  "aggs": { "end_dates": { "terms": { "field": "employee_info.EndDate.keyword", "size": 20 } } }
}
```

![Figure 3 – Activity Anomaly Detection: Former Employee Resource Access](images/figure_03.png)

*Figure 3 – Bar chart filtered to former employees only: 6 individuals with 17,406 total post-departure access events*

### Findings
- **17,406 total suspicious access events** across 6 former employees after their departure dates
- Each former employee generated 2,300–3,300 events — consistent distribution across all 6
- Pattern indicates **systemic failure in access deprovisioning**, not isolated oversight
- Recommendation: automated credential revocation tied to HR departure dates + regular access audits

---

## Key Takeaways

- Elasticsearch Enrich Policies replicate SQL JOIN behavior within a NoSQL pipeline
- Geospatial anomaly detection via Kibana Maps enables rapid visual identification of impossible logins
- Cross-department access analysis catches insider threats and misconfigured permissions
- Post-departure activity detection reveals offboarding process failures at scale

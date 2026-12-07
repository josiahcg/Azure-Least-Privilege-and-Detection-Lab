# Azure Least Privilege and Detection Lab: Securing Engineering Design Files

## Goal
Protect an engineering firm's files in Azure Blob Storage by giving each role only the access it needs, then log storage activity and create alert for restricted file access requests 

## Part 1: Least privilege access

### Setup
- One resource group (`least-privilege-rg-lab`) containing one storage account (`jcglab2`) in UK South.
- Two containers, `designs` and `test-results`, each with a dummy text file.
- Anonymous blob access and storage account key access disabled.
- Users sign in to storage with Microsoft Entra ID.
### Roles and assignments

| User | Group | Role | Scope |
|---|---|---|---|
| eng-jane (design engineer) | engineer-group | Reader | Storage account |
| eng-jane (design engineer) | engineer-group | [Engineer Design Contributor](roles/EngineerDesignContributor.json)| `designs` container |
| audit-john (quality auditor) | audit-group | Reader | Storage account |
| audit-john (quality auditor) | audit-group | Storage Blob Data Reader | Storage account |

### Custom role
The built-in Storage Blob Data Contributor role allows deleting files, so I created a custom role with two data actions:

- `blobs/read`: open and download files.
- `blobs/add/action`: add new files.

It leaves out `blobs/write` and `blobs/delete`, with the aim of preventing earlier design revisions from being overwritten or deleted.

### Test results

| Test | Engineer expected | Engineer actual | Auditor expected | Auditor actual |
|---|---|---|---|---|
| Open a file in `designs` | Allowed | Denied initially, allowed after fix | Allowed | Allowed |
| Upload a new file to `designs` | Allowed | Allowed | Denied | Denied |
| Overwrite a file in `designs` | Denied | Denied | Denied | Denied |
| Delete a file in `designs` | Denied | Denied | Denied | Denied |
| List files in `test-results` | Denied | Denied  | Allowed | Allowed |
| Open a file in `test-results` | Denied | Denied | Allowed | Allowed |
| Upload to `test-results` | Denied | Denied | Denied | Denied |
| Delete in `test-results` | Denied | Denied | Denied | Denied |


### Evidence
- [Engineer screenshots](screenshots/eng-jane-access.md)
- [Auditor screenshots](screenshots/audit-john-access.md)


### Troubleshooting and refinements
**Issue:** The engineer could not list files in `designs`, despite using Microsoft Entra authentication.

**Changes:** I had assigned the data roles at resource group level, which was broader than needed. I moved the engineer's role to the `designs` container and the auditor's role to the storage account. I also corrected an extra `/` in the custom role's assignable scope.

**Result:** The engineer can now access `designs`, which is shown in the [screenshots.](screenshots/eng-jane-access.md)

### Observation: different denial errors
Both users were blocked from overwriting `sample-design.txt`, but with different errors:

- **Engineer:** `Unauthorized Blob Overwrite`. The custom role allows adding new files, but not replacing existing ones.
- **Auditor:** `Authorization Permission Mismatch`. The Storage Blob Data Reader role does not permit writing files.


## Comparison with my AWS lab
In my [AWS lab](https://github.com/josiahcg/aws-iam-least-privilege-lab), `s3:PutObject` let the developer both upload and overwrite files. This custom role separates adding a file (`add/action`) from replacing it (`write`).

## Part 2: Detection and monitoring

### Goal
Log activity on the storage account, make sure only the right people can read those logs, then detect and alert on denied requests.


### Setup
- Registered the `Microsoft.Insights` resource provider on the subscription. Logs and diagnostic settings failed until this was done.
- Created a Log Analytics workspace, `least-privilege-rg-log-analytics-workspace`, in the `least-privilege-rg-lab` resource group.
- Added a diagnostic setting on the storage account's **blob** service, sending `StorageRead`, `StorageWrite` and `StorageDelete` to the workspace.

### Refinement: log access gap
**Issue:** With the workspace in "Use resource or workspace permissions" mode, anyone with `Reader` on the storage account could also read its logs. `eng-jane` could see requests, including denied ones and the caller IP addresses.

**Fix:** I changed the workspace's access control mode to **Require workspace permissions**, so log access depends on roles on the workspace only.

**Result:** After the change, the same query returned no results for `eng-jane`. It still returned rows for the admin account, which confirms the logs were still being collected and that the engineer was blocked.

**Evidence:** [Log access screenshots](screenshots/log-access.md)

| Check | User | Result |
|---|---|---|
| Before the change | `eng-jane` | Could read storage logs |
| Control | Admin | Query returned rows |
| After the change | `eng-jane` | No results |

### Security analyst

**What a security analyst needs:** A security analyst watches for suspicious activity, so they need to read the storage logs and see which requests were denied. They does not need to open or change the storage account.

**Setup:** I created a custom role, [Lab Storage Log Reader](roles/LabStorageLogReader.json), with three permissions:

- `workspaces/read`: find and open the workspace.
- `workspaces/query/read`: run queries.
- `workspaces/query/StorageBlobLogs/read`: read the storage blob logs table.

I assigned it to `security-analyst-group` on the Log Analytics workspace only. The group's member is `sec-james`.

**Test results**

| Test | Result |
|---|---|
| Open the storage account `jcglab2` | Denied (error 401, no permission for `Microsoft.Storage/storageAccounts/read`) |
| Find the workspace under **Log Analytics workspaces** | Allowed |
| Run a query in the workspace | Allowed, after the delay described below |
| Query denied requests (`StatusCode == "403"`, last 7 days) | Allowed, returned the `DeleteBlob`, `GetBlobTags` and `GetUserDelegationKey` denials from earlier testing |

**Issue 1: role assigned too broadly**
I first assigned the role on the resource group, which was broader than needed. I removed it and assigned it on the workspace only. I did not test the analyst's access with the resource group assignment in place.

**Issue 2: could not run queries straight after assignment**
Soon after assigning the role, `sec-james` could open the workspace but the **Logs** page showed "You don't have access". It worked after I waited and signed in again. I did not change the role, so I believe the cause was the assignment taking time to apply, but I did not confirm this.

**Evidence:** [Analyst screenshots](screenshots/analyst-access.md)

**Denied-requests query**
```kusto
StorageBlobLogs
| where TimeGenerated > ago(7d)
| where StatusCode == "403"
| project TimeGenerated, RequesterUpn, RequesterObjectId, OperationName, StatusText, Uri, CallerIpAddress
| order by TimeGenerated desc
```
### Detection and alerting
I created a log search alert rule, `alert-repeated-denied-requests`, on the Log Analytics workspace. It emails me when one user has three or more denied storage requests.

```kusto
StorageBlobLogs
| where StatusCode == "403"
| summarize Denied = count() by RequesterObjectId
| where Denied >= 3
```

| Setting | Value |
|---|---|
| Measure | Table rows |
| Threshold | Greater than 0 |
| Aggregation granularity | 5 minutes |
| Frequency of evaluation | 5 minutes |
| Severity | 2 (Warning) |
| Action | Email through the action group `ag-denied-requests` |

**Test:** As `eng-jane`, I tried to delete a file in `designs` several times. The logs recorded four denied `DeleteBlob` requests within about seven seconds. The alert fired about three minutes after the first attempt and sent an email.

**Evidence:** [Alert screenshots](screenshots/alert-evidence.md)

| Step | Result |
|---|---|
| Denied delete attempts by `eng-jane` | Recorded in the logs |
| Alert rule evaluated | Fired |
| Email notification | Received |

## Conclusion
In this lab I secured an engineering firm's design files in Azure using least privilege. I built a custom role that lets an engineer read and add files but not overwrite or delete them, and gave an auditor read-only access. I then logged storage activity to a Log Analytics workspace, restricted who could read those logs, gave a security analyst access to the logs only, and set up an email alert for repeated denied requests.

Testing found problems I had to fix: roles assigned too broadly, an engineer who could read the logs through a `Reader` role, and delays after role changes. The main lesson was to assign access at the narrowest scope, and to test each user's access rather than assume it.

With more time, I would:

- Test the analyst's access before and after each change.
- Deploy the lab with Terraform so it can be rebuilt and cleaned up easily.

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

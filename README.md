# Azure Least Privilege and Detection Lab: Securing Engineering Design Files

## Goal
Protect an engineering firm's files in Azure Blob Storage by giving each role only the access it needs, then log storage activity and create alert for restricted file access requests 

## Part 1: Least privilege access

## Setup
- One resource group (`least-privilege-rg-lab`) containing one storage account (`jcglab2`) in UK South.
- Two containers, `designs` and `test-results`, each with a dummy text file.
- Anonymous blob access and storage account key access disabled.
- Users sign in to storage with Microsoft Entra ID.
### Roles and assignments

| User | Group | Role | Scope |
|---|---|---|---|
| eng-jane (design engineer) | engineer-group | Reader | Storage account |
| eng-jane (design engineer) | engineer-group | [Engineer Design Contributor](roles/EngineerDesignContributor.json) (custom) | `designs` container |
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
| Open a file in `designs` | Allowed | | Allowed | |
| Upload a new file to `designs` | Allowed | | Denied | |
| Overwrite a file in `designs` | Denied | | Denied | |
| Delete a file in `designs` | Denied | | Denied | |
| List files in `test-results` | Denied | | Allowed | |
| Open a file in `test-results` | Denied | | Allowed | |
| Upload to `test-results` | Denied | | Denied | |
| Delete in `test-results` | Denied | | Denied | |

### Troubleshooting and refinements
**Issue:** The engineer could not list files in `designs`, despite using Microsoft Entra authentication.

**Changes:** I had assigned the data roles at resource group level, which was broader than needed. I moved the engineer's role to the `designs` container and the auditor's role to the storage account. I also corrected an extra `/` in the custom role's assignable scope.

**Result:** The engineer can now access `designs`. I did not isolate which change, or delay in permissions applying, caused the issue.



## Comparison with my AWS lab
In my [AWS lab](https://github.com/josiahcg/aws-iam-least-privilege-lab), `s3:PutObject` let the developer both upload and overwrite files. This custom role separates adding a file (`add/action`) from replacing it (`write`).

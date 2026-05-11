# FINOS CCC Object Storage — Azure Policy Implementation

Azure Policy definitions implementing the [FINOS Common Cloud Controls (CCC) Object Storage](https://ccc.finos.org/ccc/CCC.ObjStor/DEV) security controls for **Azure Blob Storage**.

## Overview

The CCC Object Storage specification defines 15 controls across data protection, identity & access management, logging, and monitoring. This implementation maps each control to Azure Policy rules where possible, and documents where supplementary measures are required.

## Control Mapping Summary

| CCC Control | Title | Azure Policy | Effect | Coverage |
|---|---|---|---|---|
| CCC.Core.CN01 | Encrypt Data for Transmission | ✅ `ccc-core-cn01-enforce-https-tls` | Deny | **Full** |
| CCC.Core.CN02 | Encrypt Data for Storage | ✅ `ccc-core-cn02-encryption-at-rest` | Deny | **Full** |
| CCC.Core.CN03 | Implement MFA for Access | ❌ Not enforceable | — | **Manual** |
| CCC.Core.CN04 | Log All Access and Changes | ✅ `ccc-core-cn04-diagnostic-settings` | AuditIfNotExists | **Partial** |
| CCC.Core.CN05 | Prevent Access from Untrusted Entities | ✅ `ccc-core-cn05-network-access` | Deny | **Full** |
| CCC.Core.CN06 | Restrict Deployments to Trust Perimeter | ✅ `ccc-core-cn06-allowed-locations` | Deny | **Full** |
| CCC.Core.CN07 | Alert on Unusual Enumeration Activity | ❌ Not enforceable | — | **Manual** |
| CCC.Core.CN09 | Ensure Integrity of Access Logs | ✅ `ccc-core-cn09-log-integrity` | AuditIfNotExists | **Partial** |
| CCC.Core.CN10 | Restrict Data Replication to Trust Perimeter | ✅ `ccc-core-cn10-replication-restriction` | Deny | **Full** |
| CCC.ObjStor.CN01 | Prevent Requests with Untrusted KMS Keys | ✅ `ccc-objstor-cn01-cmk-encryption` | Deny | **Partial** |
| CCC.ObjStor.CN02 | Enforce Uniform Bucket-level Access | ✅ `ccc-objstor-cn02-uniform-access` | Deny | **Full** |
| CCC.ObjStor.CN03 | Prevent Bucket Deletion (Irrevocable Retention) | ✅ `ccc-objstor-cn03-deletion-protection` | AuditIfNotExists | **Partial** |
| CCC.ObjStor.CN04 | Objects Have Effective Retention Policy | ✅ `ccc-objstor-cn04-immutability` | Deny | **Full** |
| CCC.ObjStor.CN05 | Versioning Enabled for All Objects | ✅ `ccc-objstor-cn05-versioning` | AuditIfNotExists | **Full** |
| CCC.ObjStor.CN07 | MFA Required for Object Deletion | ✅ `ccc-objstor-cn07-soft-delete` | AuditIfNotExists | **Compensating** |

**Coverage Legend:**
- **Full** — Azure Policy can fully enforce the control intent
- **Partial** — Azure Policy can enforce part of the control; supplementary measures required
- **Compensating** — Azure Policy enforces a compensating control; the exact CCC requirement needs other tooling
- **Manual** — Cannot be enforced by Azure Policy; requires other Azure services or manual configuration

---

## Controls NOT Enforceable by Azure Policy

### CCC.Core.CN03 — Implement Multi-factor Authentication (MFA) for Access

**Why:** MFA is an identity-layer concern managed by Microsoft Entra ID (Azure AD), not a storage account resource property. Azure Policy operates on ARM resource properties and cannot enforce authentication requirements.

**Required supplementary measures:**
1. **Entra ID Conditional Access Policy** — Create a Conditional Access policy requiring MFA for access to the "Microsoft Azure Management" and "Azure Storage" cloud apps
2. **Disable Shared Key access** — Set `allowSharedKeyAccess = false` on storage accounts (enforced by CCC.ObjStor.CN02 policy in this set) to prevent bypassing Conditional Access via storage account keys
3. **Restrict SAS tokens** — Prefer user-delegation SAS over account/service SAS, as only user-delegation SAS respects Entra ID authentication requirements
4. **Monitor for non-MFA access** — Use Azure Monitor and Log Analytics to detect access patterns that bypass MFA

### CCC.Core.CN07 — Alert on Unusual Enumeration Activity

**Why:** Alerting and anomaly detection are runtime monitoring capabilities, not resource configuration properties. Azure Policy cannot create or manage alert rules.

**Required supplementary measures:**
1. **Microsoft Defender for Storage** — Enable Defender for Storage to get built-in threat detection for anomalous access patterns, enumeration attempts, and reconnaissance activity
2. **Azure Monitor Alert Rules** — Create alert rules on storage diagnostic logs for patterns such as high-volume `ListBlobs`/`ListContainers` operations from unknown IPs
3. **Microsoft Sentinel** — Deploy Sentinel analytics rules for storage-specific threat detection and automated response playbooks
4. **Custom KQL queries** — Example query for Log Analytics:
   ```kql
   StorageBlobLogs
   | where OperationName in ("ListBlobs", "ListContainers", "GetBlobServiceProperties")
   | summarize RequestCount = count() by CallerIpAddress, bin(TimeGenerated, 5m)
   | where RequestCount > 100
   ```

---

## Controls with Partial Azure Policy Coverage

### CCC.Core.CN04 — Log All Access and Changes

**What the policy does:** Audits that blob service diagnostic settings exist with `StorageRead`, `StorageWrite`, and `StorageDelete` log categories enabled.

**What it does NOT cover:**
- **Management-plane logging** — ARM Activity Log must be exported separately at the subscription level. This is outside the scope of resource-level Azure Policy.
- **Automatic remediation** — The policy uses `AuditIfNotExists` (reports non-compliance). Use `DeployIfNotExists` if you want automatic remediation.
- **Queue/Table/File logs** — This policy targets blob services only. Add similar policies for other storage services if needed.

**Supplementary measures:**
1. Export Azure Activity Log to Log Analytics at the subscription level
2. Consider using `DeployIfNotExists` effect with a managed identity for automatic diagnostic settings deployment

### CCC.Core.CN09 — Ensure Integrity of Access Logs

**What the policy does:** Audits that diagnostic logs are being sent to a Log Analytics workspace, optionally verifying a specific workspace ID.

**What it does NOT cover:**
- **Log immutability** — Sending logs to Log Analytics does not inherently make them tamper-proof. True immutability requires additional controls on the destination.
- **Log redirection prevention** — Azure Policy cannot prevent someone with sufficient permissions from changing diagnostic settings at runtime.

**Supplementary measures:**
1. Apply RBAC on the Log Analytics workspace restricting `Microsoft.Insights/diagnosticSettings/write` permissions
2. Deploy resource locks on the Log Analytics workspace (CanNotDelete)
3. Enable data export from Log Analytics to an immutable storage account
4. Use Azure Monitor diagnostic settings with dedicated resource provider locks
5. Monitor for diagnostic setting changes via Activity Log alerts

### CCC.ObjStor.CN01 — Prevent Requests with Untrusted KMS Keys

**What the policy does:** Enforces that the storage account uses a customer-managed key (CMK) from Azure Key Vault (`encryption.keySource = Microsoft.Keyvault`).

**What it does NOT cover:**
- **Per-object customer-provided keys (CPK)** — Azure Policy cannot inspect data-plane HTTP headers, so it cannot block requests using customer-provided encryption keys at the request level
- **Specific Key Vault allowlisting** — The policy enforces CMK but does not restrict which Key Vault is used. For Key Vault restrictions, use a separate policy on the `encryption.keyvaultproperties.keyvaulturi` field.
- **Encryption scope overrides** — Containers should have `denyEncryptionScopeOverride = true` to prevent per-blob encryption scope changes

**Supplementary measures:**
1. Deploy a separate policy to allowlist specific Key Vault URIs
2. Set `denyEncryptionScopeOverride = true` on all containers
3. Use Azure Key Vault access policies or RBAC to restrict which identities can use encryption keys

### CCC.ObjStor.CN03 — Prevent Bucket Deletion (Irrevocable Retention)

**What the policy does:** Audits that container soft-delete is enabled with a minimum retention period, ensuring containers are recoverable after deletion.

**What it does NOT cover:**
- **Irrevocable protection** — Soft-delete is reversible and can be disabled by someone with sufficient permissions. For true irrevocability, use immutability policies with `Locked` state.
- **Storage account deletion** — Container soft-delete does not prevent the storage account itself from being deleted.

**Supplementary measures:**
1. Deploy `CanNotDelete` resource locks on storage accounts (via ARM/Bicep, not Azure Policy)
2. Use account-level immutability with `Locked` state for irrevocable retention
3. Restrict `Microsoft.Storage/storageAccounts/delete` permissions via Azure RBAC
4. Enable Azure Resource Graph change tracking for deletion monitoring

### CCC.ObjStor.CN07 — MFA Required for Object Deletion (Compensating Control)

**What the policy does:** Enforces blob soft-delete as a compensating control, since Azure does not have a direct equivalent of AWS S3 MFA Delete.

**Azure's gap:** Azure Blob Storage has no native "MFA Delete" feature. MFA enforcement for destructive operations must be implemented at the identity layer.

**Supplementary measures:**
1. **Entra ID Conditional Access** — Require MFA via Conditional Access policies targeting storage operations
2. **Privileged Identity Management (PIM)** — Require just-in-time activation with MFA for roles that can delete blobs (e.g., Storage Blob Data Contributor)
3. **Immutability policies** — Use time-based retention policies or legal holds to prevent deletion entirely
4. **Blob versioning** — Ensures previous versions survive even if the current version is deleted
5. Enforce `deleteRetentionPolicy.allowPermanentDelete != true` to prevent permanent deletion of soft-deleted blobs

---

## Detailed Policy Definitions

### CCC.Core.CN01 — Enforce HTTPS and TLS 1.2

| Property | Value |
|---|---|
| **File** | `policy-definitions/ccc-core-cn01-enforce-https-tls.json` |
| **Effect** | Deny (default) |
| **Targets** | `Microsoft.Storage/storageAccounts` |
| **Checks** | `supportsHttpsTrafficOnly = true`, `minimumTlsVersion = TLS1_2` |

**Note:** The CCC control (CN01.AR01) specifies TLS 1.3. Azure Storage supports TLS 1.3 negotiation but does not currently support enforcing TLS 1.3 as the _minimum_ version at the storage account level. TLS 1.2 is the highest enforceable minimum.

### CCC.Core.CN02 — Infrastructure Double Encryption

| Property | Value |
|---|---|
| **File** | `policy-definitions/ccc-core-cn02-encryption-at-rest.json` |
| **Effect** | Deny (default) |
| **Targets** | `Microsoft.Storage/storageAccounts` |
| **Checks** | `encryption.requireInfrastructureEncryption = true` |

**Note:** Azure Storage always encrypts data at rest with SSE (256-bit AES). This policy additionally requires infrastructure encryption (double encryption) for defence-in-depth. Infrastructure encryption must be enabled at account creation.

### CCC.Core.CN04 — Blob Diagnostic Settings

| Property | Value |
|---|---|
| **File** | `policy-definitions/ccc-core-cn04-diagnostic-settings.json` |
| **Effect** | AuditIfNotExists (default) |
| **Targets** | `Microsoft.Storage/storageAccounts/blobServices` |
| **Checks** | Diagnostic settings with StorageRead, StorageWrite, StorageDelete enabled |

### CCC.Core.CN05 — Network Access Restrictions

| Property | Value |
|---|---|
| **File** | `policy-definitions/ccc-core-cn05-network-access.json` |
| **Effect** | Deny (default) |
| **Targets** | `Microsoft.Storage/storageAccounts` |
| **Checks** | `networkAcls.defaultAction = Deny`, `allowBlobPublicAccess = false`, `publicNetworkAccess = Disabled` |

**Note:** This is the strictest network configuration requiring private endpoints. Adjust `publicNetworkAccess` to `Enabled` if firewall rules are acceptable in your environment.

### CCC.Core.CN06 — Allowed Locations

| Property | Value |
|---|---|
| **File** | `policy-definitions/ccc-core-cn06-allowed-locations.json` |
| **Effect** | Deny (default) |
| **Targets** | `Microsoft.Storage/storageAccounts` |
| **Parameters** | `allowedLocations` (required) |

### CCC.Core.CN09 — Log Integrity

| Property | Value |
|---|---|
| **File** | `policy-definitions/ccc-core-cn09-log-integrity.json` |
| **Effect** | AuditIfNotExists (default) |
| **Targets** | `Microsoft.Storage/storageAccounts/blobServices` |
| **Parameters** | `logAnalyticsWorkspaceId` (optional — restricts to specific workspace) |

### CCC.Core.CN10 — Replication Restriction

| Property | Value |
|---|---|
| **File** | `policy-definitions/ccc-core-cn10-replication-restriction.json` |
| **Effect** | Deny (default) |
| **Targets** | `Microsoft.Storage/storageAccounts` |
| **Checks** | `sku.name` in allowed list, `allowCrossTenantReplication = false` |
| **Parameters** | `allowedSkus` (defaults to LRS/ZRS only) |

**Note:** Also consider restricting Object Replication Policies to approved destination accounts. This requires a separate policy or manual governance.

### CCC.ObjStor.CN01 — Customer-Managed Key Encryption

| Property | Value |
|---|---|
| **File** | `policy-definitions/ccc-objstor-cn01-cmk-encryption.json` |
| **Effect** | Deny (default) |
| **Targets** | `Microsoft.Storage/storageAccounts` |
| **Checks** | `encryption.keySource = Microsoft.Keyvault` |

### CCC.ObjStor.CN02 — Uniform Access (Entra ID Only)

| Property | Value |
|---|---|
| **File** | `policy-definitions/ccc-objstor-cn02-uniform-access.json` |
| **Effect** | Deny (default) |
| **Targets** | `Microsoft.Storage/storageAccounts` |
| **Checks** | `allowBlobPublicAccess = false`, `allowSharedKeyAccess = false` |

### CCC.ObjStor.CN03 — Container Deletion Protection

| Property | Value |
|---|---|
| **File** | `policy-definitions/ccc-objstor-cn03-deletion-protection.json` |
| **Effect** | AuditIfNotExists (default) |
| **Targets** | `Microsoft.Storage/storageAccounts/blobServices` |
| **Checks** | Container soft-delete enabled with minimum retention days |
| **Parameters** | `minRetentionDays` (default: 7) |

### CCC.ObjStor.CN04 — Account-Level Immutability

| Property | Value |
|---|---|
| **File** | `policy-definitions/ccc-objstor-cn04-immutability.json` |
| **Effect** | Deny (default) |
| **Targets** | `Microsoft.Storage/storageAccounts` |
| **Checks** | `immutableStorageWithVersioning.enabled = true`, minimum retention period |
| **Parameters** | `minRetentionDays` (default: 30) |

**Note:** Account-level immutability must be enabled at creation and cannot be added to existing accounts. It is not supported on accounts with hierarchical namespace (ADLS Gen2).

### CCC.ObjStor.CN05 — Blob Versioning

| Property | Value |
|---|---|
| **File** | `policy-definitions/ccc-objstor-cn05-versioning.json` |
| **Effect** | AuditIfNotExists (default) |
| **Targets** | `Microsoft.Storage/storageAccounts/blobServices` |
| **Checks** | `isVersioningEnabled = true` |

### CCC.ObjStor.CN07 — Blob Soft-Delete (Compensating Control)

| Property | Value |
|---|---|
| **File** | `policy-definitions/ccc-objstor-cn07-soft-delete.json` |
| **Effect** | AuditIfNotExists (default) |
| **Targets** | `Microsoft.Storage/storageAccounts/blobServices` |
| **Checks** | Blob soft-delete enabled with minimum retention days |
| **Parameters** | `minRetentionDays` (default: 14) |

---

## Deployment

### Prerequisites

- Azure CLI 2.x+ or Azure PowerShell
- `Owner` or `Resource Policy Contributor` role at the target scope (management group or subscription)

### Deploy with Azure CLI

```bash
# Set your scope (subscription or management group)
SCOPE="/subscriptions/<subscription-id>"
# Or for management group:
# SCOPE="/providers/Microsoft.Management/managementGroups/<mg-name>"

# Deploy each policy definition
for file in policies/policy-definitions/*.json; do
  name=$(basename "$file" .json)
  az policy definition create \
    --name "$name" \
    --display-name "$(jq -r '.properties.displayName' "$file")" \
    --description "$(jq -r '.properties.description' "$file")" \
    --rules "$(jq '.properties.policyRule' "$file")" \
    --params "$(jq '.properties.parameters' "$file")" \
    --mode "$(jq -r '.properties.mode' "$file")" \
    --metadata "$(jq '.properties.metadata' "$file")" \
    --subscription "<subscription-id>"
done

# Deploy the initiative (update policyDefinitionId references first)
# Replace ${policyDefinitionScope} in initiative-definition.json with your scope
az policy set-definition create \
  --name "ccc-objstor-initiative" \
  --display-name "FINOS CCC Object Storage Controls" \
  --definitions "$(jq '.properties.policyDefinitions' initiative-definition.json)" \
  --params "$(jq '.properties.parameters' initiative-definition.json)" \
  --subscription "<subscription-id>"

# Assign the initiative
az policy assignment create \
  --name "ccc-objstor-assignment" \
  --policy-set-definition "ccc-objstor-initiative" \
  --scope "$SCOPE" \
  --params '{
    "allowedLocations": { "value": ["uksouth", "ukwest", "northeurope", "westeurope"] },
    "logAnalyticsWorkspaceId": { "value": "/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.OperationalInsights/workspaces/<ws>" }
  }'
```

### Deploy with PowerShell

```powershell
$scope = "/subscriptions/<subscription-id>"

# Deploy each policy definition
Get-ChildItem -Path "policies/policy-definitions/*.json" | ForEach-Object {
    $policy = Get-Content $_.FullName | ConvertFrom-Json
    New-AzPolicyDefinition `
        -Name $_.BaseName `
        -DisplayName $policy.properties.displayName `
        -Description $policy.properties.description `
        -Policy ($policy.properties.policyRule | ConvertTo-Json -Depth 20) `
        -Parameter ($policy.properties.parameters | ConvertTo-Json -Depth 20) `
        -Mode $policy.properties.mode `
        -Metadata ($policy.properties.metadata | ConvertTo-Json -Depth 10)
}
```

---

## Important Notes

### Account-Level vs. Sub-Resource Policies

Some policies target `Microsoft.Storage/storageAccounts` (account level) while others target `Microsoft.Storage/storageAccounts/blobServices` (sub-resource level). The initiative includes both types. Sub-resource policies use `AuditIfNotExists` because the blob service configuration is a child resource that may not exist at account creation time.

### Creating Compliant Storage Accounts

To create a storage account that passes all policies, it must have these properties at creation time:

```json
{
  "kind": "StorageV2",
  "sku": { "name": "Standard_ZRS" },
  "location": "<allowed-location>",
  "properties": {
    "supportsHttpsTrafficOnly": true,
    "minimumTlsVersion": "TLS1_2",
    "allowBlobPublicAccess": false,
    "allowSharedKeyAccess": false,
    "publicNetworkAccess": "Disabled",
    "allowCrossTenantReplication": false,
    "defaultToOAuthAuthentication": true,
    "encryption": {
      "keySource": "Microsoft.Keyvault",
      "requireInfrastructureEncryption": true,
      "keyvaultproperties": {
        "keyvaulturi": "https://<your-keyvault>.vault.azure.net",
        "keyname": "<your-key-name>"
      }
    },
    "immutableStorageWithVersioning": {
      "enabled": true,
      "immutabilityPolicy": {
        "immutabilityPeriodSinceCreationInDays": 30,
        "allowProtectedAppendWrites": true
      }
    },
    "networkAcls": {
      "defaultAction": "Deny",
      "bypass": "None"
    }
  }
}
```

After creation, configure:
- Private endpoints
- Blob service diagnostic settings (StorageRead/Write/Delete → Log Analytics)
- Blob versioning
- Blob soft-delete (14+ days)
- Container soft-delete (7+ days)

### Threat-to-Control Mapping

| Threat | Controls |
|---|---|
| CCC.Core.TH01 — Unauthorized Access | CN02, CN03, CN04, CN05, ObjStor.CN01, ObjStor.CN02, ObjStor.CN07 |
| CCC.Core.TH02 — Data Intercepted in Transit | CN01 |
| CCC.Core.TH03 — Untrusted Deployment Region | CN06 |
| CCC.Core.TH04 — Untrusted Replication Locations | CN09, CN10 |
| CCC.Core.TH06 — Data Lost or Corrupted | ObjStor.CN01, ObjStor.CN03, ObjStor.CN04, ObjStor.CN05, ObjStor.CN07 |
| CCC.Core.TH07 — Logs Tampered With | CN09 |
| CCC.Core.TH09 — Logs Read by Unauthorized Entities | CN09 |
| CCC.Core.TH15 — Automated Enumeration | CN07 |
| CCC.ObjStor.TH01 — Insecure Lifecycle Policies | _(no controls mapped in CCC spec)_ |

## License

Apache-2.0

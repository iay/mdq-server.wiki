# Background

Microsoft Active Directory Federation Services (AD FS) version 2.0 and 3.0 cannot read the federation metadata aggregates published by InCommon, eduGAIN, and others, as it expects claims provider or relying party trust relationships to be configured singly.  In order to load (or update) federation metadata into AD FS, one generally downloads a suitable aggregate, verifies it somehow, extracts the desired `EntityDescriptor` elements, and creates the appropriate trust relationships using the extracted metadata.  However, tools like [sila](http://sila.codeplex.com/) and [pysFemma](https://github.com/rohe/pysfemma) partially duplicate AD FS functionality in that AD FS can monitor (and automatically update) an entity's metadata if it's published singly over HTTPS---AD FS relies on X.509 PKI to bootstrap trust.  Given a mdq-server deployment accessible over HTTPS, one can synchronize AD FS trust relationships with the parent identity federation by walking the `/x-entity-list` endpoint, creating claims provider or relying party trust relationships for each of the listed entities.

# Caveats

The mdq-server instance must be accessible over HTTPS using a certificate trusted by the service account under which AD FS runs.  This may be accomplished using a proxy server to bridge requests made over HTTPS to an mdq-server instance.  For stunnel, assuming that the mdq-server instance is accessible via `http://192.0.2.100/global`, one could use a configuration similar to the following:

```
cert = /path/to/certificate
key = /path/to/private-key
 
[https]
accept = 443
connect = 192.0.2.100:80
```

For Apache httpd 2.4, that configuration would look something like the following:

```
<IfModule ssl_module>
  <VirtualHost _default_:443>
    SSLEngine on
    SSLCertificateFile /path/to/certificate
    SSLCertificatekeyFile /path/to/private-key

    <IfModule proxy_http_module>
      ProxyPassReverse "/global" http://192.0.2.100/global
      ProxyPass "/global" http://192.0.20.100/global
    </IfModule>
  </VirtualHost>
</IfModule>
```

Given an mdq-server deployment accessible over HTTPS, Active Directory Federation Services versions 2.0 and 3.0 cannot download metadata for entities with the `/` (forward slash) character in their entity IDs.  This happens because AD FS converts all occurrences of `%2F` in the URL-encoded (a/k/a percent-encoded) entity ID back into the `/` character, causing mdq-server to reject the entity metadata query with a HTTP 404 (not found) response.  As a workaround, encode the entity ID using SHA-1 and use that in the metadata URL, e.g., `http://md.iay.org.uk/static/entities/%7Bsha1%7D8dceff94e7b25f33596fe33e6e1543387bd373b0` for entity ID `https://idp2.iay.org.uk/idp/shibboleth`.

# Implementation

The below PowerShell script adds claims provider trusts based on data provided by mdq-server.  Extending it to relying parties is left as an exercise left to the reader.  Key features:
- uses SHA-1 encoded entity IDs to form the metadata URLs, as discussed
- will add or remove trusts based on changes to the metadata feed presented by mdq-server (using the `Notes` field to track this)
- adds claim acceptance transform rules, e.g., for converting ePPN and mail attributes into AD FS claims

```powershell
## uncomment the following if using AD FS 2.0
#Add-PSSnapin Microsoft.Adfs.PowerShell

## base URL of MDQ service
$mdqBaseUri = "https://mdq.example.com/global"

## acceptance transform rules
$rules = '
@RuleName = "Transform ePPN to UPN"
c:[Type == "urn:oid:1.3.6.1.4.1.5923.1.1.1.6"] => issue(Type = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn", Issuer = c.Issuer, OriginalIssuer = c.OriginalIssuer, Value = c.Value, ValueType = c.ValueType);

@RuleName = "Transform mail to mail"
c:[Type == "urn:oid:0.9.2342.19200300.100.1.3"] => issue(Type = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress", Issuer = c.Issuer, OriginalIssuer = c.OriginalIssuer, Value = c.Value, ValueType = c.ValueType);
'

## tag federated claims providers by putting the following in the
## `Notes` field
$notes = "DO NOT CHANGE THIS TEXT - Federated IdP - C992C076-D84D-11E5-ACFB-F6D137852114"

## get list of existing claims providers
$existing_cp_trusts = @(Get-ADFSClaimsProviderTrust | ForEach-Object { $_.Identifier } )

$federated_entities = @()
$count = -1
$sha1 = New-Object -TypeName System.Security.Cryptography.SHA1CryptoServiceProvider
$utf8enc = New-Object -TypeName System.Text.UTF8Encoding
$entities = Invoke-RestMethod -Uri "$mdqBaseUri/x-entity-list" -Method Get
foreach ($entity in $entities)
{
  ## uncomment the following for some debugging output
  #$count++
  #Write-Host $entity.entityID
  #Write-Host $count

  ## make list of federated entity IDs (used later to remove
  ## decommissioned IdPs)
  $federated_entities += $entity.entityID

  ## skip entity if already configured
  if ($existing_cp_trusts -contains $entity.entityID) { continue }

  ## display name defaults to entity ID
  $displayName = $entity.entityID

  ## must be an identity provider
  $not_idp = $true
  foreach ($role in $entity.roles)
  {
    if ($role.type -eq 'IDPSSODescriptor')
    {
      $not_idp = $false
      if ($role.displayName -ne $null)
      {
        ## assumes that this is the display name in the home
        ## system's language
        $displayName = $role.displayName
      }
      break
    }
  }
  if ($not_idp) { continue }

  ## compute the SHA-1 hash of the entity ID
  $hashedEntityId = [System.BitConverter]::ToString(
    $sha1.ComputeHash(
      $utf8enc.GetBytes($entity.entityID))).Replace("-", "").ToLower()

  ## download the entity's metadata
  $metadataUrl = "$mdqBaseUri/entities/{sha1}$hashedEntityId"
  $metadata = Invoke-RestMethod -Uri $metadataUrl -Method Get

  ## must not be blacklisted
  ## https://spaces.internet2.edu/display/InCFederation/Hide+From+Discovery+Category
  $blacklisted = $false
  foreach ($entityAttribute in $metadata.EntityDescriptor.Extensions.EntityAttributes.Attribute)
  {
    if ($entityAttribute.Name -eq 'http://macedir.org/entity-category' `
        -and $entityAttribute.NameFormat -eq 'urn:oasis:names:tc:SAML:2.0:attrname-format:uri' `
        -and $entityAttribute.AttributeValue -eq 'http://refeds.org/category/hide-from-discovery')
    {
      $blacklisted = $true
      break
    }
  }
  if ($blacklisted) { continue }

  ## must release REFEDS R&S attributes
  ## https://spaces.internet2.edu/display/InCFederation/Research+and+Scholarship+Category
  $not_rs = $true
  foreach ($entityAttribute in $metadata.EntityDescriptor.Extensions.EntityAttributes.Attribute)
  {
    if ($entityAttribute.Name -eq 'http://macedir.org/entity-category-support' `
        -and $entityAttribute.NameFormat -eq 'urn:oasis:names:tc:SAML:2.0:attrname-format:uri' `
        -and ($entityAttribute.AttributeValue -eq 'http://id.incommon.org/category/research-and-scholarship' `
              -or $entityAttribute.AttributeValue -eq 'http://refeds.org/category/research-and-scholarship'))
    {
      $not_rs = $false
      break
    }
  }
  if ($not_rs) { continue }

  ## create a new claims provider trust
  Add-AdfsClaimsProviderTrust -Name $displayName -MetadataUrl $metadataUrl -MonitoringEnabled:$true -AutoUpdateEnabled:$true -AcceptanceTransformRules $rules -Notes $notes
}

## get list of federation members' CP trusts
$federated_cp_trusts = @(Get-ADFSClaimsProviderTrust | ForEach-Object {
  if ($_.Notes -eq $notes) { $_.Identifier } } )

## remove any that aren't listed in the metadata feed
foreach ($cptrust in $federated_cp_trusts)
{
  if ($federated_entities -notcontains $cptrust)
  {
    Remove-AdfsClaimsProviderTrust -TargetIdentifier $entity
  }
}
```
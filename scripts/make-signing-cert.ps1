# Creates a self-signed code-signing certificate "ProElectricCoder" so every release is signed with the
# SAME identity. Run once in PowerShell on Windows, then add the two printed values as repository secrets
# (Settings > Secrets and variables > Actions): SIGN_PFX_BASE64 and SIGN_PFX_PASSWORD.
# Keep the .pfx private. Share only ProElectricCoder.cer.
$pw = [Guid]::NewGuid().ToString()
$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=ProElectricCoder" -KeyAlgorithm RSA -KeyLength 3072 `
    -HashAlgorithm SHA256 -NotAfter (Get-Date).AddYears(10) -CertStoreLocation Cert:\CurrentUser\My
Export-PfxCertificate -Cert $cert -FilePath ProElectricCoder.pfx -Password (ConvertTo-SecureString $pw -AsPlainText -Force) | Out-Null
Export-Certificate -Cert $cert -FilePath ProElectricCoder.cer | Out-Null
Write-Host "SIGN_PFX_PASSWORD = $pw"
Write-Host "SIGN_PFX_BASE64 (copy everything below this line) :"
[Convert]::ToBase64String([IO.File]::ReadAllBytes("ProElectricCoder.pfx"))

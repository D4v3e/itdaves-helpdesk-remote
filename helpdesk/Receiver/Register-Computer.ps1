# Registration only. No listener, service change, password handling or desktop session.
#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Provision','Fingerprint','Enrol')][string]$Action,
    [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z0-9-]{1,15}$')][string]$Computer
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if ($env:COMPUTERNAME -ine $Computer) { throw 'Wrong receiver' }
$name='ITDave.Helpdesk.Pilot.Registration.v1'
$provider=[Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider
$machine=[Security.Cryptography.CngKeyOpenOptions]::MachineKey
$origin='https://helpdesk-account.home.lab:48733'
function Send-Registration([string]$Step, $Body) {
    $request=[Net.HttpWebRequest]::Create("$origin/receiver/$Step")
    $request.AllowAutoRedirect=$false
    $request.Proxy=$null
    $request.Timeout=8000
    $request.ReadWriteTimeout=8000
    $request.Method='POST'
    $request.ContentType='application/json'
    $request.Headers['Origin']=$origin
    $request.Headers['X-Helpdesk']='1'
    $payload=[Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Compress))
    $request.ContentLength=$payload.Length
    $stream=$request.GetRequestStream()
    try { $stream.Write($payload,0,$payload.Length) } finally { $stream.Dispose() }
    $response=$request.GetResponse()
    try {
        if($Step -eq 'begin' -and $response.StatusCode -eq 200){
            $reader=[IO.StreamReader]::new($response.GetResponseStream())
            try { return ($reader.ReadToEnd() | ConvertFrom-Json).nonce } finally { $reader.Dispose() }
        }
        if($Step -ne 'enrol' -or $response.StatusCode -ne 204){throw 'Registration not confirmed'}
    } finally { $response.Dispose() }
}
if($Action -eq 'Provision'){
    if([Security.Cryptography.CngKey]::Exists($name,$provider,$machine)){throw 'Registration key exists. Use Fingerprint.'}
    $settings=[Security.Cryptography.CngKeyCreationParameters]::new()
    $settings.Provider=$provider
    $settings.ExportPolicy=[Security.Cryptography.CngExportPolicies]::None
    $settings.KeyUsage=[Security.Cryptography.CngKeyUsages]::Signing
    $settings.KeyCreationOptions=[Security.Cryptography.CngKeyCreationOptions]::MachineKey
    $key=[Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::ECDsaP256,$name,$settings)
}else{
    $key=[Security.Cryptography.CngKey]::Open($name,$provider,$machine)
}
try {
    if(!$key.IsMachineKey -or $key.Algorithm.Algorithm -cne 'ECDSA_P256' -or
        $key.ExportPolicy -ne 0 -or $key.KeyUsage -ne [Security.Cryptography.CngKeyUsages]::Signing){
        throw 'Unexpected registration key settings'
    }
    $signer=[Security.Cryptography.ECDsaCng]::new($key)
    try {
        $q=$signer.ExportParameters($false).Q
        [byte[]]$point=@(4)+$q.X+$q.Y
        if($point.Length -ne 65){throw 'Unexpected point'}
        if($Action -ne 'Enrol'){
            $sha=[Security.Cryptography.SHA256]::Create()
            try { [BitConverter]::ToString($sha.ComputeHash($point)).Replace('-','') } finally { $sha.Dispose() }
            return
        }
        $nonce=[Convert]::FromBase64String((Send-Registration 'begin' @{}))
        if($nonce.Length -ne 32){throw 'Invalid registration challenge'}
        $prefix=[Text.Encoding]::ASCII.GetBytes("ITD enrol v1"+[char]10+$origin+[char]10)
        $signature=$signer.SignData([byte[]]($prefix+$nonce), [Security.Cryptography.HashAlgorithmName]::SHA256)
        Send-Registration 'enrol' @{ publicPoint=[Convert]::ToBase64String($point); signature=[Convert]::ToBase64String($signature) }
        'Computer verified. Existing permissions unchanged.'
    } finally { $signer.Dispose() }
} finally { $key.Dispose() }

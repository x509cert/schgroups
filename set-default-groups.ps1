$ErrorActionPreference = 'Stop'
$want = 'SecP384r1_MLKEM1024','X25519_MLKEM768','curve25519','MLKEM1024',
        'NistP384','NistP256','NistP521'

function Get-GroupOrder {
    foreach ($item in Get-TlsEccCurve) {
        foreach ($name in $item) { $name }
    }
}

function Set-GroupOrder([string[]] $Order) {
    $current = @(Get-GroupOrder)
    # Install missing groups before moving or removing any existing group.
    foreach ($name in $Order) {
        if ($name -notin $current) { Enable-TlsEccCurve -Name $name }
    }
    for ($i = 0; $i -lt $Order.Count; ++$i) {
        $current = @(Get-GroupOrder)
        if ($current[$i] -eq $Order[$i]) { continue }
        if ($current.Count -lt 2 -or $Order[$i] -notin $current) {
            throw "Cannot safely reposition $($Order[$i])."
        }
        Disable-TlsEccCurve -Name $Order[$i]
        Enable-TlsEccCurve -Name $Order[$i] -Position $i
    }
    foreach ($name in @(Get-GroupOrder)) {
        if ($name -notin $Order) { Disable-TlsEccCurve -Name $name }
    }
    $actual = @(Get-GroupOrder)
    if (($actual -join ',') -ne ($Order -join ',')) {
        throw "TLS group order verification failed: $($actual -join ', ')."
    }
}

$original = @(Get-GroupOrder)
if ($original.Count -eq 0) { throw 'Cannot save the original TLS group order; no changes made.' }
try {
    Set-GroupOrder $want
} catch {
    $failure = $_
    try {
        Set-GroupOrder $original
    } catch {
        throw "TLS group update failed: $failure. Restore failed: $_. Original order: $($original -join ', ')."
    }
    throw "TLS group update failed; original order restored: $failure"
}

"Now:"; Get-GroupOrder

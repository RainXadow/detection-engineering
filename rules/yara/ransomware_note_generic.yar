rule Ransomware_Note_Generic
{
    meta:
        description = "Generic ransom note: text that combines encryption claims, a payment or contact instruction and a threat. Meant for scanning file shares and endpoints during an incident, not as a family signature"
        author = "Jesus Luna Garcia"
        date = "2026-12-03"
        attack = "T1486"
        reference = "https://attack.mitre.org/techniques/T1486/"
        falsepositives = "Security awareness material and incident reports that quote ransom notes"
        severity = "high"

    strings:
        $enc1 = "files have been encrypted" ascii wide nocase
        $enc2 = "files are encrypted" ascii wide nocase
        $enc3 = "network has been penetrated" ascii wide nocase
        $enc4 = "your data has been stolen" ascii wide nocase
        $enc5 = "all your files" ascii wide nocase
        $pay1 = "bitcoin" ascii wide nocase
        $pay2 = "BTC" ascii wide
        $pay3 = "monero" ascii wide nocase
        $pay4 = ".onion" ascii wide nocase
        $pay5 = "tor browser" ascii wide nocase
        $pay6 = "decryption key" ascii wide nocase
        $pay7 = "decryptor" ascii wide nocase
        $thr1 = "do not rename" ascii wide nocase
        $thr2 = "do not try to" ascii wide nocase
        $thr3 = "will be published" ascii wide nocase
        $thr4 = "permanently lost" ascii wide nocase
        $thr5 = "leak" ascii wide nocase

    condition:
        filesize < 100KB and 1 of ($enc*) and 2 of ($pay*) and 1 of ($thr*)
}

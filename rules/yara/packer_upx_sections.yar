import "pe"

rule Packer_UPX_Sections
{
    meta:
        description = "PE file packed with UPX, recognised by its UPX0/UPX1 section names. Packing is not malicious on its own; use it to prioritise files for review or combine it with other rules"
        author = "Jesus Luna Garcia"
        date = "2026-12-03"
        attack = "T1027.002"
        reference = "https://attack.mitre.org/techniques/T1027/002/"
        falsepositives = "Legitimate open source tools distributed UPX-packed"
        severity = "low"

    condition:
        pe.is_pe and
        for any section in pe.sections : ( section.name == "UPX0" ) and
        for any section in pe.sections : ( section.name == "UPX1" )
}
